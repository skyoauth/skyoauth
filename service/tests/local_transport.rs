//! The deployment-local bootstrap and recovery transport
//! (`crate::local_transport`; T13.4, T13.5, T13.6; OQ-TM-9) over a real
//! Unix socket in a temporary directory:
//!
//! - the socket file: owned by the service UID with mode 0600, no private
//!   directory left behind (a leftover one is cleared), removed on
//!   shutdown, its lock file kept; another service UID (root only: a process
//!   that is not root is refused before anything is created); an unsafe
//!   parent directory, or an unsafe directory above it, refuses to
//!   start, and so does a directory of the service UID when root binds for
//!   it, or one of the service UID above it; a rename of the private
//!   directory during binds (by the process, and by the service UID as the
//!   peer user), and a swap of a directory above the socket's by the
//!   service UID, change no file outside the socket's directory; a path
//!   held by a file, a directory, a symbolic link, another UID's socket or
//!   a live listener refuses to start, and a stale socket of the service
//!   UID is replaced; simultaneous binds, first binds and an overlapping
//!   restart, serialized by the lock file; a bind killed while creating the
//!   lock file leaves no lock file; a directory the service UID cannot list
//!   (as the peer user); paths up to the platform's limit (107 bytes on
//!   Linux), one more refused, and without `/proc` (root, in a mount
//!   namespace); relative paths, from the working directory of a child
//!   process; a path ending in `/` or `/.` refused;
//! - the peer check: the process's own UID passes; another UID, run as a
//!   real second user through `runuser` and `python3`, is `forbidden`
//!   (before any read) when the service UID is a third one and passes when
//!   it is the service UID (only with `SKYOAUTH_IT_PEER_USER`, see
//!   [`a_peer_of_another_uid_is_refused`]);
//! - the protocol: one line and the end of the stream, however the bytes
//!   arrive; the 64 KiB limit, exactly; the idle timeout and the deadline
//!   close a silent or slow client without a response, and a silent client
//!   delays no other; connections past the limit wait; malformed, non-object
//!   and unknown-member requests are `invalid_request` before the store;
//! - the operations, on a database (`#[ignore]`d, `SKYOAUTH_IT_DATABASE_URL`,
//!   see `common/mod.rs`): bootstrap and its closure, durable across a new
//!   transport; concurrent bootstraps on two transports with exactly one
//!   winner; `status` before bootstrap, reporting the policy row's
//!   instance ID, which a bootstrap must name; issue, preview, restore and
//!   a refused replay; an issue for a registered key; the trust anchor
//!   check against the database's; a wrong signature, an expired challenge, a missing store, a failed audit
//!   append, an ID generator failure and an unframed request, each writing
//!   nothing; a database whose default isolation is `SERIALIZABLE`;
//!   requests serialized per transport; the deadline covering the wait for
//!   a connection but not a transaction; a database that stops answering
//!   (through a proxy) inside the transaction, at the commit (an unknown
//!   outcome), at the `BEGIN` and at a rollback, each closed without a
//!   response and discarding its connection, and shutdown cutting such a
//!   request within its grace.
//!
//! The tests sign with fixed test keys, as `registry_recovery.rs` does, and
//! check `M` as the workstation would. No test name here may match the
//! scenario pattern `(^|::)a[0-9]{2}(_[0-9]{2})?_(pos|neg)_`.

#![cfg(unix)]

mod common;

use std::{
    collections::BTreeMap,
    env, fs,
    io::{self, Read as _, Write as _},
    os::unix::{
        fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _},
        net::{UnixListener as StdListener, UnixStream as StdStream},
    },
    path::{Path, PathBuf},
    process::Command,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use common::TestDb;
use ed25519_dalek::{Signer as _, SigningKey};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use skyoauth_service::{
    identity::canonical_public_identity,
    ids::{IdError, IdGenerator, IdKind, test_support::SequentialIds},
    local_transport::{
        BindError, LocalListener, LocalTransport, MAX_REQUEST_BYTES, MAX_SOCKET_PATH_BYTES,
        SHUTDOWN_GRACE, Settings,
    },
    operation::Clock,
    persistence::{
        self, PgPool,
        registry::{
            self, AdminRole, AuditActor, ChainVerdict, NewAuditEvent, NewTenant, OperatorRequest,
            OperatorScope, StatusError, authorize_operator, get_recovery_state,
            revoked_by_restoration, verify_audit_chain,
        },
    },
};
use sqlx::{
    AssertSqlSafe, Connection, PgConnection,
    postgres::{PgConnectOptions, PgPoolOptions, PgSslMode},
};
use tokio::{sync::oneshot, task::JoinHandle};

const INSTANCE: &str = "019a9f3c-5b2e-7c41-9d8e-0123456789ab";
/// The seed of the bootstrap recovery key, a test key.
const SEED: [u8; 32] = [0x51; 32];
/// The seed of the key a restore rotates to.
const NEW_SEED: [u8; 32] = [0x52; 32];
/// The seed of a key that is never enrolled.
const THIRD_SEED: [u8; 32] = [0x53; 32];
/// The prefix of `M` (the recovery module, "What is signed").
const CHALLENGE_PREFIX: &str = "skyoauth.recovery_challenge.v2\n";
const ANCHOR: &str = "deployment/operator-ca";
/// The DER prefix of an Ed25519 `SubjectPublicKeyInfo`.
const ED25519_SPKI_PREFIX: &str = "302a300506032b6570032100";
/// The client's wait for a response.
const CLIENT_WAIT: Duration = Duration::from_secs(20);
const T0: Duration = Duration::from_secs(1_790_000_000);

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

fn public_key(seed: &[u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(seed).verifying_key().to_bytes()
}

fn sign(seed: &[u8; 32], message: &[u8]) -> Vec<u8> {
    SigningKey::from_bytes(seed)
        .sign(message)
        .to_bytes()
        .to_vec()
}

/// The hex DER `SubjectPublicKeyInfo` of the operator key numbered `n`:
/// the Ed25519 public key of the seed of 32 bytes `n`, a valid point, since
/// the service refuses a key that is not one
/// (`identity::canonical_public_identity`, "Key validity").
fn spki(n: u8) -> String {
    format!("{ED25519_SPKI_PREFIX}{}", hex(&public_key(&[n; 32])))
}

fn identity_of(n: u8) -> String {
    canonical_public_identity(&unhex(&spki(n))).unwrap()
}

/// A clock the tests move.
struct TestClock(Mutex<SystemTime>);

impl TestClock {
    fn new() -> Arc<Self> {
        Arc::new(Self(Mutex::new(UNIX_EPOCH + T0)))
    }

    fn advance(&self, by: Duration) {
        *self.0.lock().unwrap() += by;
    }
}

impl Clock for TestClock {
    fn now(&self) -> SystemTime {
        *self.0.lock().unwrap()
    }
}

/// The process's effective UID: the owner of a file it creates.
fn effective_uid(dir: &Path) -> u32 {
    let probe = dir.join("uid-probe");
    fs::write(&probe, b"").unwrap();
    let uid = fs::metadata(&probe).unwrap().uid();
    fs::remove_file(&probe).unwrap();
    uid
}

/// A fresh directory under the system's temporary directory, mode 0755 so
/// that another UID can reach a socket in it, removed when dropped.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        Self::in_dir(&env::temp_dir())
    }

    /// A fresh directory directly in `/tmp` (root's, sticky), whose
    /// ancestors are all root's: a bind for another service UID trusts no
    /// other owner above the socket's directory, wherever the temporary
    /// directory is.
    fn in_tmp() -> Self {
        Self::in_dir(Path::new("/tmp"))
    }

    fn in_dir(base: &Path) -> Self {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let path = base.join(format!(
            "skyoauth-local-transport-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        Self(path)
    }

    fn socket(&self) -> PathBuf {
        self.0.join("local.sock")
    }

    /// The names in the directory.
    fn entries(&self) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(&self.0)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A pool that never connects (port 1), failing fast: the tests that use
/// it must not reach the store, or see `auth_unavailable` when they do.
fn unreachable_pool() -> PgPool {
    let options = PgConnectOptions::new().host("127.0.0.1").port(1);
    PgPoolOptions::new()
        .acquire_timeout(Duration::from_millis(300))
        .connect_lazy_with(options)
}

fn transport(pool: &PgPool, clock: Arc<TestClock>, seed: u64, uid: Option<u32>) -> LocalTransport {
    LocalTransport::new(
        pool.clone(),
        clock,
        Arc::new(SequentialIds::with_seed(seed)),
        uid,
    )
}

/// A transport being served on its own task.
struct Server {
    path: PathBuf,
    service_uid: u32,
    shutdown: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<()>>,
}

impl Server {
    fn start(listener: LocalListener) -> Self {
        let path = listener.path().to_path_buf();
        let service_uid = listener.service_uid();
        let (shutdown, stopped) = oneshot::channel::<()>();
        let task = tokio::spawn(listener.serve(async move {
            let _ = stopped.await;
        }));
        Self {
            path,
            service_uid,
            shutdown: Some(shutdown),
            task: Some(task),
        }
    }

    async fn bind(transport: LocalTransport, path: &Path) -> Self {
        Self::start(transport.bind(path).await.unwrap())
    }

    /// [`Server::bind`] at a path whose previous listener was dropped or
    /// stopped ([`rebind`]).
    async fn rebind(make: impl Fn() -> LocalTransport, path: &Path) -> Self {
        Self::start(rebind(make, path).await)
    }

    async fn stop(mut self) {
        let _ = self.shutdown.take().unwrap().send(());
        tokio::time::timeout(Duration::from_secs(30), self.task.take().unwrap())
            .await
            .unwrap()
            .unwrap();
    }

    /// Sends `bytes` and returns everything the server sent back.
    async fn raw(&self, bytes: Vec<u8>) -> io::Result<Vec<u8>> {
        let path = self.path.clone();
        tokio::task::spawn_blocking(move || exchange(&path, &bytes, false))
            .await
            .unwrap()
    }

    /// Sends `request` as one line and returns the response object.
    async fn call(&self, request: Value) -> Value {
        let mut line = serde_json::to_vec(&request).unwrap();
        line.push(b'\n');
        parse_reply(&self.raw(line).await.unwrap())
    }
}

/// How long [`rebind`] retries a bind refused as [`BindError::InUse`].
const REBIND_WAIT: Duration = Duration::from_secs(5);

/// Binds a transport made by `make` at `path`, where the bind must not be
/// `InUse` although a listener or an earlier bind held the path a moment
/// ago (dropped, its server stopped, a stale socket's listener closed, or
/// a refused bind that took the lock): [`BindError::InUse`] is retried until
/// `wait` has passed, any other result is returned at once.
///
/// This is the tests' own race, not the transport's. Another test of this
/// binary that runs a child process (`Command`: `id`, `runuser`, `unshare`,
/// `mkfifo`, this binary) forks, and the child holds a duplicate of every
/// descriptor the process had open at the fork until it executes its
/// program, when `O_CLOEXEC` closes them. The old listener's lock file and
/// listening socket are among them: its `flock` ends only when the last
/// descriptor of the open file is closed, and its socket still accepts a
/// connection, so for that moment the bind is `InUse`. The service runs no
/// child process (and opens its lock file `O_CLOEXEC`, as `std` always
/// does). A bind that must be `InUse` (a live listener holds the path) is
/// never retried.
async fn try_rebind(
    make: impl Fn() -> LocalTransport,
    path: &Path,
    wait: Duration,
) -> Result<LocalListener, BindError> {
    let started = Instant::now();
    loop {
        match make().bind(path).await {
            Err(BindError::InUse) if started.elapsed() < wait => {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            result => return result,
        }
    }
}

/// [`try_rebind`] for [`REBIND_WAIT`], which must bind.
async fn rebind(make: impl Fn() -> LocalTransport, path: &Path) -> LocalListener {
    try_rebind(make, path, REBIND_WAIT)
        .await
        .unwrap_or_else(|err| panic!("{}: {err:?}", path.display()))
}

/// The bind number `index` (from 0) of a series at `path`, each right after
/// the previous one's listener is dropped: the first one binds directly (no
/// listener held the path before it, so `InUse` there fails the test), a
/// later one through [`rebind`].
async fn nth_bind(index: usize, make: impl Fn() -> LocalTransport, path: &Path) -> LocalListener {
    if index == 0 {
        make()
            .bind(path)
            .await
            .unwrap_or_else(|err| panic!("{}: {err:?}", path.display()))
    } else {
        rebind(make, path).await
    }
}

/// Connects, writes `bytes` (a failed write is ignored: the server may
/// close before reading all of them), ends the stream unless `keep_open`,
/// and reads until the server closes.
fn exchange(path: &Path, bytes: &[u8], keep_open: bool) -> io::Result<Vec<u8>> {
    let mut stream = StdStream::connect(path)?;
    stream.set_read_timeout(Some(CLIENT_WAIT))?;
    stream.set_write_timeout(Some(CLIENT_WAIT))?;
    if stream.write_all(bytes).is_ok() && !keep_open {
        let _ = stream.shutdown(std::net::Shutdown::Write);
    }
    let mut received = Vec::new();
    let mut chunk = [0; 4096];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => return Ok(received),
            Ok(read) => received.extend_from_slice(&chunk[..read]),
            // The server closed with bytes of the request unread.
            Err(err) if err.kind() == io::ErrorKind::ConnectionReset => return Ok(received),
            Err(err) => return Err(err),
        }
    }
}

/// One response line: the JSON object and its newline, nothing else.
fn parse_reply(bytes: &[u8]) -> Value {
    let text = std::str::from_utf8(bytes).unwrap();
    let body = text
        .strip_suffix('\n')
        .unwrap_or_else(|| panic!("no newline: {text:?}"));
    assert!(!body.contains('\n'), "{text:?}");
    serde_json::from_str(body).unwrap()
}

fn error(code: &str) -> Value {
    json!({ "error": code })
}

fn bootstrap_request(credential: u8, recovery_key: &[u8]) -> Value {
    json!({
        "op": "bootstrap",
        "instance_id": INSTANCE,
        "credential_spki": spki(credential),
        "trust_anchor_ref": ANCHOR,
        "recovery_key_algorithm": algorithm_of(recovery_key),
        "recovery_public_key": hex(recovery_key),
    })
}

/// The algorithm a key of `key`'s length is sent under: the pair's 2695
/// bytes, else Ed25519 (a malformed key included, which the transport
/// refuses by its algorithm's checks).
fn algorithm_of(key: &[u8]) -> &'static str {
    if key.len() == 2695 {
        "mldsa87+p384"
    } else {
        "ed25519"
    }
}

fn issue_request(credential: u8, new_key: &[u8]) -> Value {
    json!({
        "op": "issue_challenge",
        "credential_spki": spki(credential),
        "trust_anchor_ref": ANCHOR,
        "new_recovery_key_algorithm": algorithm_of(new_key),
        "new_recovery_public_key": hex(new_key),
    })
}

fn signed(op: &str, operation_id: &str, signature: &[u8]) -> Value {
    json!({ "op": op, "operation_id": operation_id, "signature": hex(signature) })
}

/// The settings of the tests that do not test the limits.
fn settings() -> Settings {
    Settings {
        idle_timeout: Duration::from_secs(10),
        deadline: Duration::from_secs(30),
        statement_timeout: Duration::from_secs(10),
        ..Settings::default()
    }
}

// ---------------------------------------------------------------------------
// The socket file

#[tokio::test]
async fn the_socket_is_owned_by_the_service_uid_with_mode_0600() {
    let dir = TempDir::new();
    let uid = effective_uid(&dir.0);
    let path = dir.socket();
    // Private directories a killed bind left behind, cleared under the
    // lock: one with its staged socket, one with its staged lock file (as a
    // bind leaves them: mode 0700, and an empty `l` with mode 0600).
    let leftover = dir.0.join(".local.sock.4194305.0.bind");
    fs::create_dir(&leftover).unwrap();
    fs::set_permissions(&leftover, fs::Permissions::from_mode(0o700)).unwrap();
    drop(StdListener::bind(leftover.join("s")).unwrap());
    let staged_lock = dir.0.join(".local.sock.4194305.1.bind");
    fs::create_dir(&staged_lock).unwrap();
    fs::set_permissions(&staged_lock, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(staged_lock.join("l"), b"").unwrap();
    fs::set_permissions(staged_lock.join("l"), fs::Permissions::from_mode(0o600)).unwrap();
    let listener = transport(&unreachable_pool(), TestClock::new(), 1, None)
        .bind(&path)
        .await
        .unwrap();
    assert_eq!(listener.service_uid(), uid);
    assert_eq!(listener.path(), path);
    let metadata = fs::symlink_metadata(&path).unwrap();
    assert!(metadata.file_type().is_socket());
    assert_eq!(metadata.uid(), uid);
    assert_eq!(metadata.mode() & 0o7777, 0o600);
    assert_eq!(metadata.nlink(), 1, "the private directory's link is gone");
    // The socket and its lock file: the private directories are removed.
    assert_eq!(dir.entries(), ["local.sock", "local.sock.lock"]);
    let lock = fs::symlink_metadata(dir.0.join("local.sock.lock")).unwrap();
    assert!(lock.is_file());
    assert_eq!((lock.uid(), lock.mode() & 0o7777), (uid, 0o600));

    let server = Server::start(listener);
    // The process's own UID passes the peer check.
    assert_eq!(
        server.call(json!({"op": "nothing"})).await,
        error("invalid_request")
    );
    server.stop().await;
    // The lock file stays (see the module docs, "The socket file").
    assert_eq!(dir.entries(), ["local.sock.lock"]);

    // Dropped without serving, the listener removes its socket too.
    let own = || transport(&unreachable_pool(), TestClock::new(), 1, None);
    let listener = rebind(own, &path).await;
    drop(listener);
    assert_eq!(dir.entries(), ["local.sock.lock"]);

    // A path that is no longer its socket is left alone.
    let listener = rebind(own, &path).await;
    fs::remove_file(&path).unwrap();
    fs::write(&path, b"replaced").unwrap();
    drop(listener);
    assert_eq!(fs::read(&path).unwrap(), b"replaced");
}

/// The UID of the local user `name`.
fn uid_of(name: &str) -> u32 {
    let output = Command::new("id").args(["-u", name]).output().unwrap();
    assert!(output.status.success(), "id -u {name}: {output:?}");
    String::from_utf8(output.stdout)
        .unwrap()
        .trim()
        .parse()
        .unwrap()
}

/// Copies this test binary to `to`, mode 0755, for a child process to run
/// as another user or under another root directory. `cp` writes the copy,
/// so it is never open for writing in this process: a child that another
/// test forks meanwhile would hold that descriptor until it executes its
/// program (see [`try_rebind`]), and running the copy until then fails with
/// `ETXTBSY` ("Text file busy"). `to`'s directory must be root's (or this
/// process's) while it runs: a test gives a directory to the peer user only
/// after the copy, so the peer cannot turn the write or the `chmod`
/// elsewhere.
fn copy_of_this_binary(to: &Path) {
    let status = Command::new("cp")
        .arg(env::current_exe().unwrap())
        .arg(to)
        .status()
        .unwrap();
    assert!(status.success(), "cp: {status}");
    fs::set_permissions(to, fs::Permissions::from_mode(0o755)).unwrap();
}

/// Another service UID: as root the socket and its lock file are given to
/// it; a process that is not root is refused ([`BindError::NotRoot`])
/// before anything is created.
#[tokio::test]
async fn another_service_uid_needs_root() {
    let dir = TempDir::in_tmp();
    let uid = effective_uid(&dir.0);
    let other = if uid == 0 { 65_534 } else { uid + 1 };
    let result = transport(&unreachable_pool(), TestClock::new(), 1, Some(other))
        .bind(&dir.socket())
        .await;
    if uid == 0 {
        let listener = result.unwrap();
        assert_eq!(listener.service_uid(), other);
        let metadata = fs::symlink_metadata(dir.socket()).unwrap();
        assert_eq!(metadata.uid(), other);
        assert_eq!(metadata.mode() & 0o7777, 0o600);
        let lock = fs::symlink_metadata(dir.0.join("local.sock.lock")).unwrap();
        assert_eq!((lock.uid(), lock.mode() & 0o7777), (other, 0o600));
        drop(listener);
        assert_eq!(dir.entries(), ["local.sock.lock"]);
    } else {
        assert!(matches!(&result, Err(BindError::NotRoot)), "{result:?}");
        assert!(dir.entries().is_empty(), "{:?}", dir.entries());
    }
}

/// The variable that hands [`a_bind_by_a_process_that_is_not_root`] its
/// directory.
const NOT_ROOT_DIR_VAR: &str = "SKYOAUTH_IT_NOT_ROOT_DIR";

/// Binding for another UID requires root; a service that is not root binds
/// as its own UID: a process that is not root, with another service UID
/// (root's included), is refused ([`BindError::NotRoot`]) before anything
/// is created, in a directory it owns and in `/tmp`, while the same bind
/// for its own UID serves ([`binds_of_a_process_that_is_not_root`]). Not
/// root, this test binds itself; as root with `SKYOAUTH_IT_PEER_USER` set,
/// it runs [`a_bind_by_a_process_that_is_not_root`] from a copy of this
/// test binary as the peer user; as root without it, it prints a notice
/// and passes.
#[test]
fn a_process_that_is_not_root_binds_as_its_own_uid_only() {
    let dir = TempDir::in_tmp();
    if effective_uid(&dir.0) != 0 {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(binds_of_a_process_that_is_not_root(&dir.0));
        return;
    }
    let Ok(user) = env::var(PEER_USER_VAR) else {
        eprintln!(
            "NOTICE: {PEER_USER_VAR} is not set: the refusal of a bind for another UID by a \
             process that is not root was NOT tested as root (it needs a second local user; \
             set {PEER_USER_VAR}=<user> to run it)"
        );
        return;
    };
    let peer = uid_of(&user);
    // The copy is written and its mode set while the directory is still
    // root's: in a directory the peer user owned, the peer could put a
    // symbolic link at the path and lead root's write or `chmod` to another
    // file. Only then is the directory given to the peer user.
    let binary = dir.0.join("tests");
    copy_of_this_binary(&binary);
    std::os::unix::fs::lchown(&dir.0, Some(peer), Some(peer)).unwrap();
    let output = Command::new("runuser")
        .args(["-u", &user, "--", "env"])
        .arg(format!("{NOT_ROOT_DIR_VAR}={}", dir.0.display()))
        .arg(&binary)
        .args([
            "--exact",
            "a_bind_by_a_process_that_is_not_root",
            "--nocapture",
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{output:?}");
    assert!(stdout.contains("1 passed"), "{stdout}");
    // The own-UID bind's lock file, and nothing else.
    assert_eq!(dir.entries(), ["local.sock.lock", "tests"]);
}

/// The binds of [`a_process_that_is_not_root_binds_as_its_own_uid_only`],
/// run as the peer user; without `SKYOAUTH_IT_NOT_ROOT_DIR` it does
/// nothing.
#[tokio::test]
async fn a_bind_by_a_process_that_is_not_root() {
    let Some(dir) = env::var_os(NOT_ROOT_DIR_VAR) else {
        return;
    };
    binds_of_a_process_that_is_not_root(Path::new(&dir)).await;
}

/// A process that is not root binds in `dir`, a directory it owns: for
/// another UID, refused before anything is created (in `/tmp` too); for
/// its own UID, served.
async fn binds_of_a_process_that_is_not_root(dir: &Path) {
    let uid = effective_uid(dir);
    assert_ne!(uid, 0, "not root");
    let names = |at: &Path, part: &str| {
        let mut names: Vec<String> = fs::read_dir(at)
            .unwrap()
            .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
            .filter(|name| name.contains(part))
            .collect();
        names.sort();
        names
    };
    let before = names(dir, "");
    let shared = format!("skyoauth-lt-{}-not-root.sock", std::process::id());
    for other in [uid + 1, 0] {
        for path in [dir.join("local.sock"), Path::new("/tmp").join(&shared)] {
            let result = transport(&unreachable_pool(), TestClock::new(), 1, Some(other))
                .bind(&path)
                .await;
            assert!(
                matches!(result, Err(BindError::NotRoot)),
                "{other}: {result:?}"
            );
            assert_eq!(
                result.unwrap_err().to_string(),
                "the local socket can be bound for another service UID by root only; a \
                 service that is not root binds as its own UID"
            );
        }
        assert_eq!(names(dir, ""), before, "{other}");
        assert!(names(Path::new("/tmp"), &shared).is_empty(), "{other}");
    }
    // Its own UID, given or the default: served (the second bind right
    // after the first one's drop).
    for (index, service) in [Some(uid), None].into_iter().enumerate() {
        let path = dir.join("local.sock");
        let listener = nth_bind(
            index,
            || transport(&unreachable_pool(), TestClock::new(), 1, service),
            &path,
        )
        .await;
        assert_eq!(listener.service_uid(), uid);
        let metadata = fs::symlink_metadata(&path).unwrap();
        assert_eq!((metadata.uid(), metadata.mode() & 0o7777), (uid, 0o600));
        drop(listener);
        assert!(fs::symlink_metadata(&path).is_err());
    }
}

/// A socket path that ends in `/` or `/.` names a directory (`Path`'s
/// accessors drop the ending, so `local.sock/` would bind `local.sock`):
/// refused ([`BindError::InvalidPath`]) before anything is created.
#[tokio::test]
async fn a_path_that_names_a_directory_is_refused() {
    let dir = TempDir::new();
    let base = dir.socket().into_os_string().into_string().unwrap();
    for ending in ["/", "/.", "//", "/./"] {
        let path = PathBuf::from(format!("{base}{ending}"));
        for service in [None, Some(65_534)] {
            let result = transport(&unreachable_pool(), TestClock::new(), 1, service)
                .bind(&path)
                .await;
            assert!(
                matches!(result, Err(BindError::InvalidPath)),
                "{ending}: {result:?}"
            );
        }
        assert!(dir.entries().is_empty(), "{ending}: {:?}", dir.entries());
    }
}

/// The socket's directory: owned by the service UID or root, not a
/// symbolic link, and not writable by group or others unless sticky.
#[tokio::test]
async fn the_socket_directory_must_be_safe() {
    let dir = TempDir::new();
    let bind = |path: PathBuf| async move {
        transport(&unreachable_pool(), TestClock::new(), 1, None)
            .bind(&path)
            .await
    };
    let sub = dir.0.join("sub");
    fs::create_dir(&sub).unwrap();
    for mode in [0o775, 0o757, 0o777, 0o722] {
        fs::set_permissions(&sub, fs::Permissions::from_mode(mode)).unwrap();
        let result = bind(sub.join("a.sock")).await;
        assert!(
            matches!(result, Err(BindError::UnsafeDirectory)),
            "{mode:o}: {result:?}"
        );
        assert_eq!(fs::read_dir(&sub).unwrap().count(), 0, "{mode:o}");
    }
    for (index, mode) in [0o1777, 0o755, 0o700, 0o1775].into_iter().enumerate() {
        fs::set_permissions(&sub, fs::Permissions::from_mode(mode)).unwrap();
        // Each bind after the first right after the previous one's drop.
        drop(
            nth_bind(
                index,
                || transport(&unreachable_pool(), TestClock::new(), 1, None),
                &sub.join("a.sock"),
            )
            .await,
        );
    }
    // A symbolic link as the directory.
    let link = dir.0.join("link");
    std::os::unix::fs::symlink(&sub, &link).unwrap();
    let result = bind(link.join("b.sock")).await;
    // `link/b.sock`'s parent is `link`, a symbolic link.
    assert!(
        matches!(result, Err(BindError::UnsafeDirectory)),
        "{result:?}"
    );
    assert!(!sub.join("b.sock.lock").exists());
    // Another owner (root only: the owner of a directory can be changed by
    // root alone).
    if effective_uid(&dir.0) == 0 {
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::lchown(&sub, Some(65_534), None).unwrap();
        let result = bind(sub.join("c.sock")).await;
        assert!(
            matches!(result, Err(BindError::UnsafeDirectory)),
            "{result:?}"
        );
        // The service UID's own directory, when root binds for it: refused
        // (the service UID could rename what the bind creates there), and
        // nothing is created.
        let own = dir.0.join("own");
        fs::create_dir(&own).unwrap();
        std::os::unix::fs::lchown(&own, Some(65_534), None).unwrap();
        let result = transport(&unreachable_pool(), TestClock::new(), 1, Some(65_534))
            .bind(&own.join("d.sock"))
            .await;
        assert!(
            matches!(result, Err(BindError::UnsafeDirectory)),
            "{result:?}"
        );
        assert_eq!(fs::read_dir(&own).unwrap().count(), 0);
        // Root's: served.
        std::os::unix::fs::lchown(&own, Some(0), None).unwrap();
        drop(
            transport(&unreachable_pool(), TestClock::new(), 1, Some(65_534))
                .bind(&own.join("d.sock"))
                .await
                .unwrap(),
        );
    }
}

/// Every directory above the socket's is checked too: a grandparent
/// writable by group or others (not sticky), or a writable directory that
/// holds a symbolic link on the way, refuses to start
/// ([`BindError::UnsafeAncestor`], by depth) and nothing is created; a
/// sticky one is safe. One of another owner (root only) is refused, also
/// when that owner is the service UID root binds for: a bind for another
/// UID trusts no one but root with the path.
#[tokio::test]
async fn an_unsafe_directory_above_the_socket_refuses_to_start() {
    let dir = TempDir::new();
    let bind = |path: PathBuf, uid: Option<u32>| async move {
        transport(&unreachable_pool(), TestClock::new(), 1, uid)
            .bind(&path)
            .await
    };
    let depth = dir.0.components().count();
    let grandparent = dir.0.join("g");
    let parent = grandparent.join("p");
    fs::create_dir_all(&parent).unwrap();
    for mode in [0o777, 0o775, 0o757] {
        fs::set_permissions(&grandparent, fs::Permissions::from_mode(mode)).unwrap();
        let result = bind(parent.join("a.sock"), None).await;
        assert!(
            matches!(result, Err(BindError::UnsafeAncestor { depth: d }) if d == depth),
            "{mode:o}: {result:?}"
        );
        assert_eq!(fs::read_dir(&parent).unwrap().count(), 0, "{mode:o}");
    }
    for (index, mode) in [0o1777, 0o755].into_iter().enumerate() {
        fs::set_permissions(&grandparent, fs::Permissions::from_mode(mode)).unwrap();
        // The second bind right after the first one's drop.
        drop(
            nth_bind(
                index,
                || transport(&unreachable_pool(), TestClock::new(), 1, None),
                &parent.join("a.sock"),
            )
            .await,
        );
    }
    // A symbolic link on the way, in a writable directory.
    let open = dir.0.join("open");
    fs::create_dir(&open).unwrap();
    fs::set_permissions(&open, fs::Permissions::from_mode(0o777)).unwrap();
    std::os::unix::fs::symlink(&grandparent, open.join("link")).unwrap();
    let result = bind(open.join("link").join("p").join("b.sock"), None).await;
    assert!(
        matches!(result, Err(BindError::UnsafeAncestor { depth: d }) if d == depth),
        "{result:?}"
    );
    assert!(!parent.join("b.sock.lock").exists());
    if effective_uid(&dir.0) == 0 {
        // Owned by another UID: refused, the service UID's included.
        std::os::unix::fs::lchown(&grandparent, Some(65_534), None).unwrap();
        for uid in [None, Some(65_534)] {
            let result = bind(parent.join("c.sock"), uid).await;
            assert!(
                matches!(result, Err(BindError::UnsafeAncestor { depth: d }) if d == depth),
                "{uid:?}: {result:?}"
            );
            assert!(!parent.join("c.sock.lock").exists(), "{uid:?}");
        }
        // Root's again: served for the service UID.
        std::os::unix::fs::lchown(&grandparent, Some(0), None).unwrap();
        drop(bind(parent.join("c.sock"), Some(65_534)).await.unwrap());
    }
}

#[tokio::test]
async fn an_occupied_socket_path_refuses_to_start() {
    let dir = TempDir::new();
    let path = dir.socket();
    let bind = || {
        let path = path.clone();
        async move {
            transport(&unreachable_pool(), TestClock::new(), 1, None)
                .bind(&path)
                .await
        }
    };
    // A bind right after an earlier one at the path released the lock, which
    // must not be `InUse` ([`try_rebind`]).
    let bind_again = || {
        let path = path.clone();
        async move {
            try_rebind(
                || transport(&unreachable_pool(), TestClock::new(), 1, None),
                &path,
                REBIND_WAIT,
            )
            .await
        }
    };

    // A regular file, a directory, a symbolic link (to nothing, and to a
    // socket): left in place.
    fs::write(&path, b"data").unwrap();
    assert!(matches!(bind().await, Err(BindError::PathOccupied)));
    assert_eq!(fs::read(&path).unwrap(), b"data");
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    assert!(matches!(bind_again().await, Err(BindError::PathOccupied)));
    assert!(path.is_dir());
    fs::remove_dir(&path).unwrap();
    std::os::unix::fs::symlink(dir.0.join("nowhere"), &path).unwrap();
    assert!(matches!(bind_again().await, Err(BindError::PathOccupied)));
    let elsewhere = dir.0.join("elsewhere.sock");
    drop(StdListener::bind(&elsewhere).unwrap());
    fs::remove_file(&path).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &path).unwrap();
    assert!(matches!(bind_again().await, Err(BindError::PathOccupied)));
    assert!(
        fs::symlink_metadata(&path)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    fs::remove_file(&path).unwrap();
    fs::remove_file(&elsewhere).unwrap();

    // A live listener of the service UID that takes no lock file: in use,
    // left in place.
    let live = StdListener::bind(&path).unwrap();
    assert!(matches!(bind().await, Err(BindError::InUse)));
    assert!(fs::symlink_metadata(&path).unwrap().file_type().is_socket());
    drop(live);

    // The same socket, now stale, owned by another UID (root only):
    // occupied, left in place.
    let stale = fs::symlink_metadata(&path).unwrap();
    assert!(stale.file_type().is_socket());
    if effective_uid(&dir.0) == 0 {
        std::os::unix::fs::lchown(&path, Some(65_534), None).unwrap();
        assert!(matches!(bind_again().await, Err(BindError::PathOccupied)));
        assert_eq!(fs::symlink_metadata(&path).unwrap().uid(), 65_534);
        std::os::unix::fs::lchown(&path, Some(0), None).unwrap();
    }

    // Stale and the service UID's: replaced (right after its listener's
    // drop).
    let listener = bind_again().await.unwrap();
    // (The inode number may be reused: the mode and a live listener show
    // the replacement.)
    assert_ne!(stale.mode() & 0o7777, 0o600);
    let bound = fs::symlink_metadata(&path).unwrap();
    assert_eq!(bound.mode() & 0o7777, 0o600);
    drop(StdStream::connect(&path).unwrap());
    // No private directory left by the refusals.
    assert_eq!(dir.entries(), ["local.sock", "local.sock.lock"]);
    // A second transport on the same path: in use (the lock).
    assert!(matches!(bind().await, Err(BindError::InUse)));
    drop(listener);
    assert_eq!(dir.entries(), ["local.sock.lock"]);

    // A lock path that is not a 0600 regular file of the service UID:
    // occupied, left in place, and nothing is bound.
    let lock = dir.0.join("local.sock.lock");
    fs::set_permissions(&lock, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(bind().await, Err(BindError::PathOccupied)));
    assert_eq!(fs::symlink_metadata(&lock).unwrap().mode() & 0o7777, 0o644);
    fs::remove_file(&lock).unwrap();
    fs::create_dir(&lock).unwrap();
    assert!(matches!(bind().await, Err(BindError::PathOccupied)));
    fs::remove_dir(&lock).unwrap();
    let target = dir.0.join("target");
    fs::write(&target, b"").unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
    std::os::unix::fs::symlink(&target, &lock).unwrap();
    assert!(matches!(bind().await, Err(BindError::PathOccupied)));
    assert!(
        fs::symlink_metadata(&lock)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    // A link to nothing: never followed (no file is created through it).
    fs::remove_file(&lock).unwrap();
    std::os::unix::fs::symlink(dir.0.join("absent"), &lock).unwrap();
    let result = bind().await;
    assert!(matches!(result, Err(BindError::PathOccupied)), "{result:?}");
    assert!(!dir.0.join("absent").exists());
    fs::remove_file(&lock).unwrap();
    // A FIFO, mode 0600: opened without blocking, and refused (not a
    // regular file).
    let fifo = Command::new("mkfifo")
        .args(["-m", "600"])
        .arg(&lock)
        .status()
        .unwrap();
    assert!(fifo.success());
    let result = tokio::time::timeout(Duration::from_secs(5), bind())
        .await
        .unwrap();
    assert!(matches!(result, Err(BindError::PathOccupied)), "{result:?}");
    assert!(fs::symlink_metadata(&lock).unwrap().file_type().is_fifo());
    assert!(!path.exists());
}

/// The variable that hands [`simultaneous_binds_in_a_process_of_their_own`]
/// its directory, and tells it it runs alone in its process.
const SIMULTANEOUS_VAR: &str = "SKYOAUTH_IT_SIMULTANEOUS";

/// The rounds of [`simultaneous_binds_in_a_process_of_their_own`].
const SIMULTANEOUS_ROUNDS: usize = 20;

/// The file in which [`simultaneous_binds_in_a_process_of_their_own`]
/// records its rounds and their winners once every round has passed.
const SIMULTANEOUS_RECORD: &str = "simultaneous-binds";

/// Binds of one stale path started together: exactly one wins, every other
/// is `InUse` (the lock file), and the winner's socket stays in place. They
/// run in a child process, alone ([`simultaneous_binds_in_a_process_of_their_own`]):
/// a child that another test of this process forked would hold the previous
/// round's lock, or the stale socket's listener, until it executes its
/// program (see [`try_rebind`]), and every bind of a round would be `InUse`.
/// The child binds in this test's directory and records its rounds there:
/// a child that did nothing (one not handed the directory) passes too, but
/// leaves no record.
#[test]
fn simultaneous_binds_have_exactly_one_winner() {
    let dir = TempDir::new();
    let output = Command::new(env::current_exe().unwrap())
        .args([
            "--exact",
            "simultaneous_binds_in_a_process_of_their_own",
            "--nocapture",
        ])
        .env(SIMULTANEOUS_VAR, &dir.0)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{output:?}");
    assert!(stdout.contains("1 passed"), "{stdout}");
    let record = fs::read_to_string(dir.0.join(SIMULTANEOUS_RECORD))
        .unwrap_or_else(|err| panic!("no record of the binds ({err}): {output:?}"));
    assert_eq!(
        record,
        format!("{SIMULTANEOUS_ROUNDS} rounds, {SIMULTANEOUS_ROUNDS} winners\n")
    );
    // The last winner's lock file, and the record.
    assert_eq!(dir.entries(), ["local.sock.lock", SIMULTANEOUS_RECORD]);
}

/// The binds of [`simultaneous_binds_have_exactly_one_winner`], the only
/// test of their process, in the directory `SKYOAUTH_IT_SIMULTANEOUS`
/// names: exactly one winner in every round's first and only batch, then
/// the record of the rounds. Without the variable it does nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn simultaneous_binds_in_a_process_of_their_own() {
    let Some(dir) = env::var_os(SIMULTANEOUS_VAR) else {
        return;
    };
    let dir = PathBuf::from(dir);
    let path = dir.join("local.sock");
    let mut won = 0;
    for round in 0..SIMULTANEOUS_ROUNDS {
        drop(StdListener::bind(&path).unwrap());
        let start = Arc::new(tokio::sync::Barrier::new(8));
        let attempts: Vec<_> = (0..8)
            .map(|_| {
                let start = Arc::clone(&start);
                let path = path.clone();
                tokio::spawn(async move {
                    start.wait().await;
                    transport(&unreachable_pool(), TestClock::new(), 1, None)
                        .bind(&path)
                        .await
                })
            })
            .collect();
        let mut winners = Vec::new();
        for attempt in attempts {
            match attempt.await.unwrap() {
                Ok(listener) => winners.push(listener),
                Err(BindError::InUse) => {}
                Err(err) => panic!("round {round}: {err:?}"),
            }
        }
        assert_eq!(winners.len(), 1, "round {round}");
        won += winners.len();
        let metadata = fs::symlink_metadata(&path).unwrap();
        assert_eq!(metadata.mode() & 0o7777, 0o600, "round {round}");
        drop(StdStream::connect(&path).unwrap());
        drop(winners);
        assert!(!path.exists(), "round {round}");
    }
    fs::write(
        dir.join(SIMULTANEOUS_RECORD),
        format!("{SIMULTANEOUS_ROUNDS} rounds, {won} winners\n"),
    )
    .unwrap();
}

/// Binds of a path with no lock file yet, started together in their own
/// threads: exactly one wins, every other is `InUse`. The winner clears,
/// under the lock, the private directories it finds, empty ones of the
/// other binds included, which may lose theirs between creating and
/// checking it: that is a retry, never an error.
#[test]
fn simultaneous_first_binds_have_exactly_one_winner() {
    const BINDS: usize = 8;
    for round in 0..100 {
        let dir = TempDir::new();
        let path = dir.socket();
        // Every bind waits for the others to end before it drops its
        // listener: the winner holds the lock until then.
        let (start, done) = (
            Arc::new(std::sync::Barrier::new(BINDS)),
            Arc::new(std::sync::Barrier::new(BINDS)),
        );
        let attempts: Vec<_> = (0..BINDS)
            .map(|_| {
                let (start, done) = (Arc::clone(&start), Arc::clone(&done));
                let path = path.clone();
                std::thread::spawn(move || {
                    let runtime = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .unwrap();
                    start.wait();
                    runtime.block_on(async {
                        let result = transport(&unreachable_pool(), TestClock::new(), 1, None)
                            .bind(&path)
                            .await;
                        done.wait();
                        result.map(drop)
                    })
                })
            })
            .collect();
        let mut winners = 0;
        for attempt in attempts {
            match attempt.join().unwrap() {
                Ok(()) => winners += 1,
                Err(BindError::InUse) => {}
                Err(err) => panic!("round {round}: {err:?}"),
            }
        }
        assert_eq!(winners, 1, "round {round}");
        assert_eq!(dir.entries(), ["local.sock.lock"], "round {round}");
    }
}

/// A new transport started while the old one shuts down: it is `InUse`
/// until the old one has removed its socket, then binds, and its socket is
/// never removed by the old one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_overlapping_restart_keeps_the_new_socket() {
    let dir = TempDir::new();
    let path = dir.socket();
    let mut old = transport(&unreachable_pool(), TestClock::new(), 1, None)
        .bind(&path)
        .await
        .unwrap();
    for round in 0..20 {
        let dropping = tokio::task::spawn_blocking(move || drop(old));
        let started = Instant::now();
        let new = loop {
            match transport(&unreachable_pool(), TestClock::new(), 1, None)
                .bind(&path)
                .await
            {
                Ok(listener) => break listener,
                Err(BindError::InUse) => {
                    assert!(started.elapsed() < Duration::from_secs(10), "round {round}");
                    tokio::task::yield_now().await;
                }
                Err(err) => panic!("round {round}: {err:?}"),
            }
        };
        dropping.await.unwrap();
        // The old transport is gone; the new socket is in place and live.
        let metadata = fs::symlink_metadata(&path).unwrap();
        assert!(metadata.file_type().is_socket(), "round {round}");
        drop(StdStream::connect(&path).unwrap());
        old = new;
    }
    drop(old);
    assert!(!path.exists());
}

/// The tests' [`try_rebind`] retries `InUse` only, and only for its wait:
/// another error is returned from the first bind, never retried; a
/// listener held past the wait is `InUse` at its end, not before; one
/// dropped during the wait gives way; and one dropped as the third bind
/// starts is bound by that bind, after two `InUse`.
#[tokio::test]
async fn a_rebind_retries_only_in_use() {
    let dir = TempDir::new();
    let path = dir.socket();
    // The transports made: one per bind.
    let made = AtomicU32::new(0);
    let own = || {
        made.fetch_add(1, Ordering::SeqCst);
        transport(&unreachable_pool(), TestClock::new(), 1, None)
    };
    fs::write(&path, b"data").unwrap();
    let result = try_rebind(own, &path, REBIND_WAIT).await;
    assert!(matches!(result, Err(BindError::PathOccupied)), "{result:?}");
    assert_eq!(made.load(Ordering::SeqCst), 1, "bound once, never retried");
    fs::remove_file(&path).unwrap();

    // The refusal above took the lock and released it: [`rebind`].
    let held = rebind(own, &path).await;
    // Held past the wait: `InUse`, and only once the wait has passed (how
    // many binds that took depends on the scheduler: a pause may take the
    // whole wait in the first one).
    let wait = Duration::from_millis(300);
    let started = Instant::now();
    let result = try_rebind(own, &path, wait).await;
    assert!(matches!(result, Err(BindError::InUse)), "{result:?}");
    assert!(started.elapsed() >= wait, "{:?}", started.elapsed());

    let (listener, ()) = tokio::join!(try_rebind(own, &path, REBIND_WAIT), async {
        tokio::time::sleep(Duration::from_millis(200)).await;
        drop(held);
    });
    drop(listener.unwrap());
    assert_eq!(dir.entries(), ["local.sock.lock"]);

    // Dropped by the factory as it makes the third transport: the first
    // two binds are `InUse`, the third binds (so a single retry is not
    // enough). A bind after that one would only be another test's fork
    // still holding the dropped listener's lock (see [`try_rebind`]), so
    // the count is at least three, not exactly three.
    let held = Mutex::new(Some(rebind(own, &path).await));
    let calls = AtomicU32::new(0);
    let releasing = || {
        if calls.fetch_add(1, Ordering::SeqCst) + 1 == 3 {
            drop(held.lock().unwrap().take().unwrap());
        }
        transport(&unreachable_pool(), TestClock::new(), 1, None)
    };
    let listener = try_rebind(releasing, &path, REBIND_WAIT).await;
    let calls = calls.load(Ordering::SeqCst);
    assert!(listener.is_ok(), "{listener:?}");
    assert!(calls >= 3, "bound after {calls} binds");
    drop(listener);
    assert_eq!(dir.entries(), ["local.sock.lock"]);
}

/// On Linux a socket path that fits a Unix socket address works whatever
/// its length, up to [`MAX_SOCKET_PATH_BYTES`], 107 bytes (`sun_path` is 108
/// bytes with the terminating NUL): the socket is bound through the private
/// directory's descriptor, `/proc/self/fd/<fd>/s`, not at a longer staging
/// path. Where `/proc/self/fd` is missing (no `/proc` mounted), the
/// staging path of one near the limit does not fit: refused
/// ([`BindError::StagingPathTooLong`], only the lock file left). Linux
/// only: the BSDs and macOS have a 104-byte `sun_path` and no
/// `/proc/self/fd`, where a path near the limit has a staging path that
/// does not fit (see the unit test
/// `local_transport::socket::tests::the_staging_address_fits_or_is_refused`
/// and [`a_socket_path_over_the_limit_is_refused`]).
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_socket_path_up_to_the_limit_works() {
    assert_eq!(MAX_SOCKET_PATH_BYTES, 107);
    let dir = TempDir::new();
    let base = dir.0.as_os_str().len() + 1;
    let path_of = |length: usize| {
        assert!(length > base + 8, "the temporary directory is too long");
        dir.0.join("p".repeat(length - base))
    };
    // The outcome near the limit depends on the descriptor paths.
    let descriptor_paths = Path::new("/proc/self/fd").is_dir();
    if !descriptor_paths {
        eprintln!(
            "NOTICE: /proc/self/fd is missing: socket paths near the limit are expected to be \
             refused (their staging paths do not fit)"
        );
    }
    for length in [90, 100, MAX_SOCKET_PATH_BYTES] {
        let path = path_of(length);
        assert_eq!(path.as_os_str().len(), length);
        if !descriptor_paths {
            // 90 bytes may fit or not, with the process ID's length.
            if length > 90 {
                let result = transport(&unreachable_pool(), TestClock::new(), 1, None)
                    .bind(&path)
                    .await;
                assert!(
                    matches!(result, Err(BindError::StagingPathTooLong)),
                    "{length}: {result:?}"
                );
                assert!(!path.exists());
            }
            continue;
        }
        let server = Server::bind(
            transport(&unreachable_pool(), TestClock::new(), 1, None),
            &path,
        )
        .await;
        assert_eq!(
            server.call(json!({"op": "nothing"})).await,
            error("invalid_request"),
            "{length}"
        );
        server.stop().await;
        assert!(!path.exists());
    }
    let path = path_of(MAX_SOCKET_PATH_BYTES + 1);
    let result = transport(&unreachable_pool(), TestClock::new(), 1, None)
        .bind(&path)
        .await;
    assert!(matches!(result, Err(BindError::PathTooLong)), "{result:?}");
    assert_eq!(
        result.unwrap_err().to_string(),
        "the local socket path is too long for a Unix socket address (108 bytes on Linux, \
         104 on the BSDs and macOS, its terminating NUL included)"
    );
    // Nothing was created for it.
    let mut lock = path.into_os_string();
    lock.push(".lock");
    assert!(!Path::new(&lock).exists());
}

/// On the other Unix systems a socket path over [`MAX_SOCKET_PATH_BYTES`],
/// the platform's `sun_path` size less its NUL (103 bytes on the BSDs and
/// macOS), is `PathTooLong` before anything is created; a short one is
/// refused too, when the bind opens the lock file ([`BindError::Io`] of kind
/// [`io::ErrorKind::Unsupported`]: the open flags are known only for Linux),
/// and nothing is created for it either.
#[cfg(not(target_os = "linux"))]
#[tokio::test]
async fn a_socket_path_over_the_limit_is_refused() {
    let dir = TempDir::new();
    let base = dir.0.as_os_str().len() + 1;
    assert!(
        base + 8 < MAX_SOCKET_PATH_BYTES,
        "the temporary directory is too long"
    );
    let path = dir.0.join("p".repeat(MAX_SOCKET_PATH_BYTES + 1 - base));
    assert_eq!(path.as_os_str().len(), MAX_SOCKET_PATH_BYTES + 1);
    let result = transport(&unreachable_pool(), TestClock::new(), 1, None)
        .bind(&path)
        .await;
    assert!(matches!(result, Err(BindError::PathTooLong)), "{result:?}");
    assert!(dir.entries().is_empty(), "{:?}", dir.entries());
    let result = transport(&unreachable_pool(), TestClock::new(), 1, None)
        .bind(&dir.0.join("s"))
        .await;
    assert!(
        matches!(&result, Err(BindError::Io(err)) if err.kind() == io::ErrorKind::Unsupported),
        "{result:?}"
    );
    assert!(dir.entries().is_empty(), "{:?}", dir.entries());
}

/// The variable that tells [`a_bind_without_proc_in_its_namespace`] it runs
/// without `/proc`.
const NO_PROC_VAR: &str = "SKYOAUTH_IT_NO_PROC";

/// Without `/proc/self/fd` (Linux with no `/proc` mounted): a bind for the
/// process's own UID reaches the socket's directory by its path, so a
/// socket path near the limit has a staging path that does not fit
/// (`StagingPathTooLong`, only the lock file left), and a short one binds
/// and serves; a bind for another UID is refused before anything is created
/// (`NoDescriptorPaths`). As root with `unshare` available, this test runs
/// [`a_bind_without_proc_in_its_namespace`] in a new mount namespace with an
/// empty file system mounted on `/proc`, and fails on any failure there;
/// otherwise, or when the namespace or the mount is denied (a container
/// that does not give root the privilege), it prints a notice and passes.
#[cfg(target_os = "linux")]
#[test]
fn without_proc_only_a_short_path_of_the_own_uid_binds() {
    let probe = TempDir::new();
    let unshare = Command::new("unshare").arg("--help").output();
    if effective_uid(&probe.0) != 0 || !unshare.is_ok_and(|output| output.status.success()) {
        eprintln!(
            "NOTICE: a bind without /proc was NOT tested (it needs root and unshare to mount \
             an empty /proc in a new mount namespace)"
        );
        return;
    }
    // The namespace and the mount alone: refused in a container that does
    // not give root the privilege, which is no failure of the transport.
    let namespace = Command::new("unshare")
        .args(["--mount", "--propagation", "private", "sh", "-c"])
        .arg("mount -t tmpfs tmpfs /proc")
        .output()
        .unwrap();
    if !namespace.status.success() {
        eprintln!(
            "NOTICE: a bind without /proc was NOT tested: the mount namespace or the mount on \
             /proc was denied ({})",
            String::from_utf8_lossy(&namespace.stderr).trim()
        );
        return;
    }
    // From here on, any failure is one inside the namespace.
    let output = Command::new("unshare")
        .args(["--mount", "--propagation", "private", "sh", "-c"])
        .arg("mount -t tmpfs tmpfs /proc && exec \"$0\" \"$@\"")
        .arg(env::current_exe().unwrap())
        .args([
            "--exact",
            "a_bind_without_proc_in_its_namespace",
            "--nocapture",
        ])
        .env(NO_PROC_VAR, "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{output:?}");
    assert!(stdout.contains("1 passed"), "{stdout}");
}

/// The binds of [`without_proc_only_a_short_path_of_the_own_uid_binds`], in
/// a mount namespace without `/proc`; without `SKYOAUTH_IT_NO_PROC` it does
/// nothing.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_bind_without_proc_in_its_namespace() {
    if env::var_os(NO_PROC_VAR).is_none() {
        return;
    }
    assert!(!Path::new("/proc/self/fd").exists());
    let dir = TempDir::new();
    let bind = |path: PathBuf, uid: Option<u32>| async move {
        transport(&unreachable_pool(), TestClock::new(), 1, uid)
            .bind(&path)
            .await
    };
    // Near the limit: the socket path fits, its staging path does not.
    let base = dir.0.as_os_str().len() + 1;
    assert!(
        base + 8 < MAX_SOCKET_PATH_BYTES,
        "the temporary directory is too long"
    );
    let long = dir.0.join("p".repeat(MAX_SOCKET_PATH_BYTES - base));
    assert_eq!(long.as_os_str().len(), MAX_SOCKET_PATH_BYTES);
    let result = bind(long.clone(), None).await;
    assert!(
        matches!(result, Err(BindError::StagingPathTooLong)),
        "{result:?}"
    );
    let mut lock = long.file_name().unwrap().to_os_string();
    lock.push(".lock");
    assert_eq!(dir.entries(), [lock.into_string().unwrap()]);
    // For another UID: refused, nothing created.
    let other = dir.0.join("other");
    fs::create_dir(&other).unwrap();
    let result = bind(other.join("s.sock"), Some(65_534)).await;
    assert!(
        matches!(result, Err(BindError::NoDescriptorPaths)),
        "{result:?}"
    );
    assert_eq!(fs::read_dir(&other).unwrap().count(), 0);
    // A short path of the process's own UID: bound and served.
    let short = dir.0.join("s.sock");
    let server = Server::start(bind(short.clone(), None).await.unwrap());
    assert_eq!(
        server.call(json!({"op": "nothing"})).await,
        error("invalid_request")
    );
    server.stop().await;
    assert!(!short.exists());
}

/// The variable that tells [`a_bind_for_another_uid_in_a_user_namespace`]
/// it runs in a user namespace without `/proc`.
const USERNS_VAR: &str = "SKYOAUTH_IT_USERNS";

/// The script that runs a copy of this test binary, `$0/tests`, in a new
/// user and mount namespace (the process's UID mapped to root), with `$0`
/// as its root directory: `/usr` and `/etc` bound in (the binary's
/// libraries), `/bin`, `/lib`, `/lib64` and `/sbin` as on the host (links,
/// or bound in), an empty `/tmp`, and an empty file system on `/proc`.
const USERNS_SCRIPT: &str = r#"set -e
for d in usr etc; do mkdir -p "$0/$d"; mount --rbind "/$d" "$0/$d"; done
for d in bin lib lib64 sbin; do
  if [ -L "/$d" ]; then ln -s "$(readlink "/$d")" "$0/$d"
  elif [ -d "/$d" ]; then mkdir -p "$0/$d"; mount --rbind "/$d" "$0/$d"; fi
done
mkdir -p "$0/proc" "$0/tmp"
mount -t tmpfs tmpfs "$0/proc"
exec chroot "$0" /tests "$@""#;

/// Without `/proc/self/fd`, a bind for another UID is refused
/// ([`BindError::NoDescriptorPaths`]) before anything is created, also
/// without privileges: a process that is not root runs
/// [`a_bind_for_another_uid_in_a_user_namespace`] as root in a user
/// namespace of its own ([`USERNS_SCRIPT`]), where the root directory is
/// its own (mapped to root), so every check before that refusal passes.
/// Where user namespaces are not allowed to the process (a kernel or
/// security module setting), it prints a notice and passes; any failure
/// once the namespace exists fails the test.
#[cfg(target_os = "linux")]
#[test]
fn without_proc_a_bind_for_another_uid_is_refused_in_a_user_namespace() {
    let allowed = Command::new("unshare")
        .args(["--user", "--map-root-user", "--mount", "true"])
        .output();
    match allowed {
        Ok(output) if output.status.success() => {}
        other => {
            eprintln!(
                "NOTICE: a user namespace was denied: a bind for another UID without /proc was \
                 NOT tested without privileges ({other:?})"
            );
            return;
        }
    }
    let root = TempDir::new();
    let binary = root.0.join("tests");
    copy_of_this_binary(&binary);
    let output = Command::new("unshare")
        .args([
            "--user",
            "--map-root-user",
            "--mount",
            "--propagation",
            "private",
            "sh",
            "-c",
            USERNS_SCRIPT,
        ])
        .arg(&root.0)
        .args([
            "--exact",
            "a_bind_for_another_uid_in_a_user_namespace",
            "--nocapture",
        ])
        .env(USERNS_VAR, "1")
        .env_remove("TMPDIR")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{output:?}");
    assert!(stdout.contains("1 passed"), "{stdout}");
}

/// The binds of
/// [`without_proc_a_bind_for_another_uid_is_refused_in_a_user_namespace`],
/// as root in a user namespace with no `/proc`; without
/// `SKYOAUTH_IT_USERNS` it does nothing.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_bind_for_another_uid_in_a_user_namespace() {
    if env::var_os(USERNS_VAR).is_none() {
        return;
    }
    assert!(!Path::new("/proc/self/fd").exists());
    let socket_dir = Path::new("/tmp/s");
    fs::create_dir(socket_dir).unwrap();
    fs::set_permissions(socket_dir, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(effective_uid(socket_dir), 0, "root in the namespace");
    let result = transport(&unreachable_pool(), TestClock::new(), 1, Some(65_534))
        .bind(&socket_dir.join("local.sock"))
        .await;
    assert!(
        matches!(result, Err(BindError::NoDescriptorPaths)),
        "{result:?}"
    );
    assert_eq!(fs::read_dir(socket_dir).unwrap().count(), 0);
    // Its own UID: bound at the full staging path, and removed.
    let path = socket_dir.join("local.sock");
    drop(
        transport(&unreachable_pool(), TestClock::new(), 1, None)
            .bind(&path)
            .await
            .unwrap(),
    );
    assert!(!path.exists());
}

/// The variable that tells [`relative_paths_in_the_working_directory`] it
/// runs in its own working directory.
const RELATIVE_VAR: &str = "SKYOAUTH_IT_RELATIVE";

/// A relative socket path is taken from the working directory, read once:
/// the bind joins it to the relative path and checks and uses that one
/// absolute path, `..` and symbolic links resolved as the kernel resolves
/// them. The working directory is the process's, so the binds run in a
/// child process ([`relative_paths_in_the_working_directory`]) started in a
/// fresh directory.
#[test]
fn a_relative_socket_path_is_taken_from_the_working_directory() {
    let dir = TempDir::new();
    let output = Command::new(env::current_exe().unwrap())
        .args([
            "--exact",
            "relative_paths_in_the_working_directory",
            "--nocapture",
        ])
        .env(RELATIVE_VAR, "1")
        .current_dir(&dir.0)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{output:?}");
    assert!(stdout.contains("1 passed"), "{stdout}");
    // Each socket was removed; its lock file stays, where the path led.
    for lock in [
        "state/admin.sock.lock",
        "state/b.sock.lock",
        "state/d.sock.lock",
        "deep/state/c.sock.lock",
        "e.sock.lock",
    ] {
        assert!(dir.0.join(lock).is_file(), "{lock}");
    }
    assert!(!dir.0.join("state/admin.sock").exists());
}

/// The binds of [`a_relative_socket_path_is_taken_from_the_working_directory`],
/// in the working directory it gives; without `SKYOAUTH_IT_RELATIVE` it
/// does nothing.
#[tokio::test]
async fn relative_paths_in_the_working_directory() {
    if env::var_os(RELATIVE_VAR).is_none() {
        return;
    }
    let cwd = env::current_dir().unwrap();
    for sub in ["state", "sub", "deep/x", "deep/state"] {
        fs::create_dir_all(cwd.join(sub)).unwrap();
    }
    // `via` is the working directory itself; `link` leads to `deep/x`, so
    // `link/..` is `deep`; `slink` is a link as the socket's directory.
    std::os::unix::fs::symlink(".", cwd.join("via")).unwrap();
    std::os::unix::fs::symlink("deep/x", cwd.join("link")).unwrap();
    std::os::unix::fs::symlink("state", cwd.join("slink")).unwrap();
    for (path, at) in [
        ("state/admin.sock", "state/admin.sock"),
        ("sub/../state/b.sock", "state/b.sock"),
        ("via/state/d.sock", "state/d.sock"),
        ("link/../state/c.sock", "deep/state/c.sock"),
        ("e.sock", "e.sock"),
    ] {
        let server = Server::bind(
            transport(&unreachable_pool(), TestClock::new(), 1, None),
            Path::new(path),
        )
        .await;
        let metadata = fs::symlink_metadata(cwd.join(at)).unwrap();
        assert!(metadata.file_type().is_socket(), "{path}");
        assert_eq!(metadata.mode() & 0o7777, 0o600, "{path}");
        assert_eq!(
            server.call(json!({"op": "nothing"})).await,
            error("invalid_request"),
            "{path}"
        );
        server.stop().await;
        assert!(!cwd.join(at).exists(), "{path}");
    }
    let result = transport(&unreachable_pool(), TestClock::new(), 1, None)
        .bind(Path::new("slink/f.sock"))
        .await;
    assert!(
        matches!(result, Err(BindError::UnsafeDirectory)),
        "{result:?}"
    );
    assert!(!cwd.join("state/f.sock.lock").exists());
}

/// A bind killed while creating the lock file leaves no lock file, only
/// its private directory with the new inode `l` in it, already given to the
/// service UID: the next start creates the lock file and clears the
/// directory. A lock file of another owner is still refused (root only:
/// only root can make one of another owner).
#[tokio::test]
async fn a_bind_killed_while_creating_the_lock_file_leaves_no_lock_file() {
    let dir = TempDir::new();
    let uid = effective_uid(&dir.0);
    // As root, for another service UID: the case the private inode is for.
    let service = if uid == 0 { 65_534 } else { uid };
    let leftover = dir.0.join(".local.sock.4194305.3.bind");
    fs::create_dir(&leftover).unwrap();
    fs::set_permissions(&leftover, fs::Permissions::from_mode(0o700)).unwrap();
    let staged = leftover.join("l");
    fs::write(&staged, b"").unwrap();
    fs::set_permissions(&staged, fs::Permissions::from_mode(0o600)).unwrap();
    std::os::unix::fs::lchown(&staged, Some(service), None).unwrap();

    let listener = transport(&unreachable_pool(), TestClock::new(), 1, Some(service))
        .bind(&dir.socket())
        .await
        .unwrap();
    let lock = fs::symlink_metadata(dir.0.join("local.sock.lock")).unwrap();
    assert_eq!((lock.uid(), lock.mode() & 0o7777), (service, 0o600));
    assert_eq!(lock.nlink(), 1, "the private inode's link is gone");
    assert_eq!(dir.entries(), ["local.sock", "local.sock.lock"]);
    drop(listener);

    if uid == 0 {
        // A root-owned lock file, not the service UID's: occupied, left.
        let lock = dir.0.join("local.sock.lock");
        std::os::unix::fs::lchown(&lock, Some(0), None).unwrap();
        let result = transport(&unreachable_pool(), TestClock::new(), 1, Some(service))
            .bind(&dir.socket())
            .await;
        assert!(matches!(result, Err(BindError::PathOccupied)), "{result:?}");
        assert_eq!(fs::symlink_metadata(&lock).unwrap().uid(), 0);
        assert_eq!(dir.entries(), ["local.sock.lock"]);
        // It is root's own: served when root is the service UID (right
        // after the first listener's drop).
        drop(
            rebind(
                || transport(&unreachable_pool(), TestClock::new(), 1, None),
                &dir.socket(),
            )
            .await,
        );
    }
}

// ---------------------------------------------------------------------------
// The peer check

/// The variable that names a local user for the cross-UID peer test.
const PEER_USER_VAR: &str = "SKYOAUTH_IT_PEER_USER";

/// A client run as `user` (through `runuser` and `python3`): connects to
/// `path`, sends `line` and closes its write half (or, for `None`, sends
/// nothing and keeps the connection open), and prints what it receives, or
/// `connect-error <errno>`.
fn client_as(user: &str, path: &Path, line: Option<&str>) -> String {
    const CLIENT: &str = "import socket, sys
s = socket.socket(socket.AF_UNIX)
try:
    s.connect(sys.argv[1])
except OSError as e:
    print('connect-error', e.errno)
    sys.exit(0)
if sys.argv[2] == 'send':
    try:
        s.sendall(sys.argv[3].encode() + b'\\n')
        s.shutdown(socket.SHUT_WR)
    except OSError:
        pass
s.settimeout(20)
data = b''
while True:
    try:
        chunk = s.recv(4096)
    except ConnectionResetError:
        break
    if not chunk:
        break
    data += chunk
sys.stdout.write(data.decode())
";
    let mut command = Command::new("runuser");
    command
        .args(["-u", user, "--", "python3", "-I", "-c", CLIENT])
        .arg(path);
    match line {
        Some(line) => command.args(["send", line]),
        None => command.args(["silent", ""]),
    };
    let output = command.output().unwrap();
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout).unwrap()
}

/// A peer whose UID is neither the service UID nor root is `forbidden`,
/// also once the socket's mode lets it connect, and at once, before any
/// read (a refused peer that sends nothing is answered well within the idle
/// timeout); with the service UID set to the peer's, it passes the check.
///
/// It needs a second local user and root (to run a client as that user
/// and to give the socket to another UID): set `SKYOAUTH_IT_PEER_USER` to
/// the user's name, and have `runuser` and `python3`. Without the variable
/// only the process's own UID is checked (by
/// `the_socket_is_owned_by_the_service_uid_with_mode_0600`, and, when the
/// tests do not run as root, by the unit test
/// `local_transport::connection::tests::a_refused_peer_is_answered_before_any_read`),
/// and this test prints a notice on stderr and passes; with it, a missing
/// prerequisite fails the test.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_peer_of_another_uid_is_refused() {
    let Ok(user) = env::var(PEER_USER_VAR) else {
        eprintln!(
            "NOTICE: {PEER_USER_VAR} is not set: the cross-UID peer check was NOT run \
             (it needs root and a second local user; set {PEER_USER_VAR}=<user> to run it)"
        );
        return;
    };
    let dir = TempDir::new();
    assert_eq!(effective_uid(&dir.0), 0, "{PEER_USER_VAR} needs root");
    let peer = uid_of(&user);
    assert_ne!(peer, 0);
    let third = if peer == 65_534 { 65_533 } else { 65_534 };
    let malformed = r#"{"op":"nothing"}"#;

    // The service UID is a third UID: the file mode stops the peer at
    // `connect`; loosened, the peer check refuses it, before any read.
    let server = Server::bind(
        transport(&unreachable_pool(), TestClock::new(), 1, Some(third))
            .with_settings(Settings {
                idle_timeout: Duration::from_secs(10),
                ..settings()
            })
            .unwrap(),
        &dir.0.join("third.sock"),
    )
    .await;
    assert_eq!(server.service_uid, third);
    assert_eq!(
        client_as(&user, &server.path, Some(malformed)),
        "connect-error 13\n"
    );
    fs::set_permissions(&server.path, fs::Permissions::from_mode(0o666)).unwrap();
    assert_eq!(
        client_as(&user, &server.path, Some(malformed)),
        "{\"error\":\"forbidden\"}\n"
    );
    let started = Instant::now();
    assert_eq!(
        client_as(&user, &server.path, None),
        "{\"error\":\"forbidden\"}\n"
    );
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    // Root passes whatever the service UID.
    assert_eq!(
        server.call(serde_json::from_str(malformed).unwrap()).await,
        error("invalid_request")
    );
    server.stop().await;

    // The service UID is the peer's: the socket is its, mode 0600, and the
    // peer passes the check (its malformed request is answered as such).
    let server = Server::bind(
        transport(&unreachable_pool(), TestClock::new(), 1, Some(peer)),
        &dir.0.join("peer.sock"),
    )
    .await;
    let metadata = fs::symlink_metadata(&server.path).unwrap();
    assert_eq!((metadata.uid(), metadata.mode() & 0o7777), (peer, 0o600));
    assert_eq!(
        client_as(&user, &server.path, Some(malformed)),
        "{\"error\":\"invalid_request\"}\n"
    );
    server.stop().await;
}

/// The variable that hands [`the_unlistable_directory_as_the_peer_user`]
/// its directory.
const UNLISTABLE_DIR_VAR: &str = "SKYOAUTH_IT_UNLISTABLE_DIR";

/// A root-owned sticky directory that the service UID may write but not
/// list (mode 01733): the bind does not scan it for leftovers (listing it
/// fails) and starts. Root lists any directory, so the bind runs as the
/// peer user: as root with `SKYOAUTH_IT_PEER_USER` set, this test creates
/// the directory and runs [`the_unlistable_directory_as_the_peer_user`]
/// from a copy of this test binary as that user (through `runuser`);
/// otherwise it prints a notice and passes.
#[test]
fn a_directory_the_service_uid_cannot_list_takes_a_socket() {
    let Ok(user) = env::var(PEER_USER_VAR) else {
        eprintln!(
            "NOTICE: {PEER_USER_VAR} is not set: the unlistable socket directory was NOT tested \
             (it needs root and a second local user; set {PEER_USER_VAR}=<user> to run it)"
        );
        return;
    };
    let dir = TempDir::new();
    assert_eq!(effective_uid(&dir.0), 0, "{PEER_USER_VAR} needs root");
    let unlistable = dir.0.join("unlistable");
    fs::create_dir(&unlistable).unwrap();
    fs::set_permissions(&unlistable, fs::Permissions::from_mode(0o1733)).unwrap();
    let binary = dir.0.join("tests");
    copy_of_this_binary(&binary);
    let output = Command::new("runuser")
        .args(["-u", &user, "--", "env"])
        .arg(format!("{UNLISTABLE_DIR_VAR}={}", unlistable.display()))
        .arg(&binary)
        .args(["--exact", "the_unlistable_directory_as_the_peer_user"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{output:?}");
    assert!(stdout.contains("1 passed"), "{stdout}");
    // What the bind left: its lock file, and nothing else.
    let mut names: Vec<String> = fs::read_dir(&unlistable)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(names, ["local.sock.lock"]);
}

/// The bind in an unlistable directory, run as the peer user by
/// [`a_directory_the_service_uid_cannot_list_takes_a_socket`]; without
/// `SKYOAUTH_IT_UNLISTABLE_DIR` it does nothing.
#[tokio::test]
async fn the_unlistable_directory_as_the_peer_user() {
    let Ok(dir) = env::var(UNLISTABLE_DIR_VAR) else {
        return;
    };
    let dir = PathBuf::from(dir);
    assert_eq!(
        fs::read_dir(&dir).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    let path = dir.join("local.sock");
    let server = Server::bind(
        transport(&unreachable_pool(), TestClock::new(), 1, None),
        &path,
    )
    .await;
    assert_eq!(
        server.call(json!({"op": "nothing"})).await,
        error("invalid_request")
    );
    server.stop().await;
    assert!(fs::symlink_metadata(&path).is_err());
}

/// The variables that hand [`the_renamer_as_the_peer_user`] the socket's
/// directory and the file to aim at.
const RACE_DIR_VAR: &str = "SKYOAUTH_IT_RACE_DIR";
const RACE_TARGET_VAR: &str = "SKYOAUTH_IT_RACE_TARGET";

/// How many binds race the renamer, at least.
const RACE_BINDS: usize = 400;

/// How long binds go on racing the renamer, after [`RACE_BINDS`], while no
/// directory was swapped during one of them.
const RACE_LIMIT: Duration = Duration::from_secs(60);

/// Whether the binds of the race go on: until [`RACE_BINDS`] were made, and
/// then, while the renamer has swapped no directory, until `retrying_for`
/// (how long they have gone on past [`RACE_BINDS`]) reaches [`RACE_LIMIT`].
fn race_goes_on(binds: usize, swaps: u32, retrying_for: Duration) -> bool {
    binds < RACE_BINDS || (swaps == 0 && retrying_for < RACE_LIMIT)
}

#[test]
fn the_race_binds_go_on_until_a_swap_or_the_limit() {
    let none = Duration::ZERO;
    assert!(race_goes_on(0, 0, none));
    assert!(race_goes_on(RACE_BINDS - 1, 5, none));
    // The first binds, however long they took, leave the whole limit.
    assert!(race_goes_on(RACE_BINDS, 0, none));
    assert!(race_goes_on(
        RACE_BINDS,
        0,
        RACE_LIMIT - Duration::from_nanos(1)
    ));
    assert!(!race_goes_on(RACE_BINDS, 0, RACE_LIMIT));
    // One swap, counted whenever, ends the retries.
    assert!(!race_goes_on(RACE_BINDS, 1, none));
}

/// The in-process renamer's pause between two scans of the directory once
/// the binds go on past [`RACE_BINDS`].
const RACE_PAUSE: Duration = Duration::from_micros(50);

/// Until `stop` says so (asked before every scan of `dir`), renames every
/// private directory of `local.sock` that appears in `dir` out of the way
/// and puts a directory of its own in its place, with a symbolic link to
/// `target` where the staged socket would be: a bind that changed the
/// staged socket by its path would change `target`'s mode. It adds one to
/// `swaps` for every directory it renamed, as soon as it renamed it.
fn rename_private_dirs(dir: &Path, target: &Path, swaps: &AtomicU32, stop: &dyn Fn() -> bool) {
    while !stop() {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().into_string().unwrap_or_default();
            if !(name.starts_with(".local.sock.") && name.ends_with(".bind")) {
                continue;
            }
            let path = entry.path();
            // One of its own already.
            if fs::symlink_metadata(path.join("s")).is_ok_and(|m| m.file_type().is_symlink()) {
                continue;
            }
            let away = dir.join(format!("away.{}", swaps.load(Ordering::SeqCst)));
            if fs::rename(&path, away).is_ok() {
                swaps.fetch_add(1, Ordering::SeqCst);
                let _ = fs::create_dir(&path);
                let _ = std::os::unix::fs::symlink(target, path.join("s"));
            }
        }
    }
}

/// The private directory renamed while binds run, and a directory with a
/// symbolic link at `s` put in its place: every call on the staged socket
/// (the bind, the change of owner, the mode, the check, the link) goes
/// through the open directory, so the file the link points to, outside the
/// socket's directory, never changes; and the lock file, created anew by
/// every bind here, is staged in the open directory too, never in the one
/// put in its place. Here the renamer is a thread of the process itself
/// (any UID); [`the_service_uid_cannot_redirect_a_bind`] runs it as the
/// service UID.
///
/// A private directory exists only while a bind runs, so every swap lands
/// in one; when no swap was counted during any of the first [`RACE_BINDS`]
/// binds, the binds go on until one was (at most [`RACE_LIMIT`]), and the
/// renamer, which scans without a break during the first ones, pauses
/// between its scans ([`RACE_PAUSE`]): on a CPU it shares with the binds, a
/// renamer that never sleeps gets the CPU only when the binding thread
/// waits on the runtime, which it does outside a bind's private
/// directories, and so may never see one; a renamer woken from a pause can
/// take the CPU wherever the bind is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_renamed_private_directory_redirects_nothing() {
    let dir = TempDir::new();
    let socket_dir = dir.0.join("sockets");
    fs::create_dir(&socket_dir).unwrap();
    fs::set_permissions(&socket_dir, fs::Permissions::from_mode(0o755)).unwrap();
    let target = dir.0.join("target");
    fs::write(&target, b"keep").unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    // Set when the binds go on past `RACE_BINDS`.
    let pause = Arc::new(AtomicBool::new(false));
    let swaps = Arc::new(AtomicU32::new(0));
    let renamer = {
        let (socket_dir, target) = (socket_dir.clone(), target.clone());
        let (stop, pause, swaps) = (Arc::clone(&stop), Arc::clone(&pause), Arc::clone(&swaps));
        std::thread::spawn(move || {
            rename_private_dirs(&socket_dir, &target, &swaps, &|| {
                if pause.load(Ordering::SeqCst) {
                    std::thread::sleep(RACE_PAUSE);
                }
                stop.load(Ordering::SeqCst)
            });
        })
    };
    let started = Instant::now();
    // When the binds went past `RACE_BINDS`: the limit counts from there.
    let mut retry_from = None;
    // `raced`: the binds during which the renamer was seen to swap a
    // directory (a diagnostic: a swap counted a moment after its bind is not
    // one of them).
    let (mut binds, mut served, mut raced) = (0, 0, 0);
    while race_goes_on(
        binds,
        swaps.load(Ordering::SeqCst),
        retry_from.map_or(Duration::ZERO, |from: Instant| from.elapsed()),
    ) {
        if binds >= RACE_BINDS && retry_from.is_none() {
            retry_from = Some(Instant::now());
            pause.store(true, Ordering::SeqCst);
        }
        let before = swaps.load(Ordering::SeqCst);
        if let Ok(listener) = transport(&unreachable_pool(), TestClock::new(), 1, None)
            .bind(&socket_dir.join("local.sock"))
            .await
        {
            served += 1;
            drop(listener);
        }
        binds += 1;
        if swaps.load(Ordering::SeqCst) != before {
            raced += 1;
        }
        // The next bind creates the lock file again.
        let _ = fs::remove_file(socket_dir.join("local.sock.lock"));
    }
    stop.store(true, Ordering::SeqCst);
    renamer.join().unwrap();
    let swaps = swaps.load(Ordering::SeqCst);
    let metadata = fs::metadata(&target).unwrap();
    assert_eq!(metadata.mode() & 0o7777, 0o644, "{swaps} swaps");
    // The renamer's directories hold only its link.
    for entry in fs::read_dir(&socket_dir).unwrap() {
        let path = entry.unwrap().path();
        if path.to_string_lossy().ends_with(".bind") {
            assert!(!path.join("l").exists(), "{}", path.display());
        }
    }
    assert_eq!(fs::read(&target).unwrap(), b"keep");
    // Every swap lands in a bind: a private directory exists only while one
    // runs.
    assert!(
        swaps > 0,
        "the renamer swapped no directory: {binds} binds in {:?}",
        started.elapsed()
    );
    assert!(served > 0, "no bind was served");
    eprintln!(
        "{swaps} private directories swapped during {binds} binds ({raced} of them raced a \
         swap), {served} served"
    );
}

/// Root binding for the service UID in a directory the service UID owns:
/// refused before anything is created, every time, while the service UID
/// (the peer user, through `runuser`) renames private directories as
/// [`rename_private_dirs`] does, so a root-owned file outside the socket's
/// directory keeps its mode. With the parent check removed and the staged
/// socket changed by its path, the renamer turns root's `chmod` onto that
/// file. It needs root and `SKYOAUTH_IT_PEER_USER`; otherwise it prints a
/// notice and passes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_service_uid_cannot_redirect_a_bind() {
    let Ok(user) = env::var(PEER_USER_VAR) else {
        eprintln!(
            "NOTICE: {PEER_USER_VAR} is not set: a rename race by the service UID was NOT \
             tested (it needs root and a second local user; set {PEER_USER_VAR}=<user> to run \
             it)"
        );
        return;
    };
    let dir = TempDir::new();
    assert_eq!(effective_uid(&dir.0), 0, "{PEER_USER_VAR} needs root");
    let peer = uid_of(&user);
    // The copy first, before anything is given to the peer user.
    let binary = dir.0.join("tests");
    copy_of_this_binary(&binary);
    let socket_dir = dir.0.join("sockets");
    fs::create_dir(&socket_dir).unwrap();
    fs::set_permissions(&socket_dir, fs::Permissions::from_mode(0o755)).unwrap();
    std::os::unix::fs::lchown(&socket_dir, Some(peer), Some(peer)).unwrap();
    let target = dir.0.join("target");
    fs::write(&target, b"keep").unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
    let renamer = Command::new("runuser")
        .args(["-u", &user, "--", "env"])
        .arg(format!("{RACE_DIR_VAR}={}", socket_dir.display()))
        .arg(format!("{RACE_TARGET_VAR}={}", target.display()))
        .arg(&binary)
        .args(["--exact", "the_renamer_as_the_peer_user", "--nocapture"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let ready = socket_dir.join("ready");
    let deadline = Instant::now() + Duration::from_secs(20);
    while !ready.exists() {
        assert!(Instant::now() < deadline, "the renamer never started");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let mut results = Vec::new();
    for _ in 0..RACE_BINDS {
        let result = transport(&unreachable_pool(), TestClock::new(), 1, Some(peer))
            .bind(&socket_dir.join("local.sock"))
            .await;
        results.push(result.map(drop));
    }
    fs::write(socket_dir.join("stop"), b"").unwrap();
    let output = renamer.wait_with_output().unwrap();
    let metadata = fs::metadata(&target).unwrap();
    assert_eq!(
        (metadata.uid(), metadata.mode() & 0o7777),
        (0, 0o644),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(fs::read(&target).unwrap(), b"keep");
    assert!(output.status.success(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("1 passed"),
        "{output:?}"
    );
    assert!(
        results
            .iter()
            .all(|result| matches!(result, Err(BindError::UnsafeDirectory))),
        "{:?}",
        results
            .iter()
            .find(|result| !matches!(result, Err(BindError::UnsafeDirectory)))
    );
    // Nothing of root's in the service UID's directory.
    let created: Vec<String> = fs::read_dir(&socket_dir)
        .unwrap()
        .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
        .filter(|name| name != "ready" && name != "stop")
        .collect();
    assert!(created.is_empty(), "{created:?}");
}

/// The renamer of [`the_service_uid_cannot_redirect_a_bind`], run as the
/// peer user; without `SKYOAUTH_IT_RACE_DIR` it does nothing. It marks the
/// directory `ready`, then renames until a `stop` file appears (at most a
/// minute).
#[test]
fn the_renamer_as_the_peer_user() {
    let (Ok(dir), Ok(target)) = (env::var(RACE_DIR_VAR), env::var(RACE_TARGET_VAR)) else {
        return;
    };
    let dir = PathBuf::from(dir);
    fs::write(dir.join("ready"), b"").unwrap();
    let until = Instant::now() + Duration::from_secs(60);
    let stop = dir.join("stop");
    let swaps = AtomicU32::new(0);
    rename_private_dirs(&dir, Path::new(&target), &swaps, &|| {
        stop.exists() || Instant::now() > until
    });
    eprintln!("{} private directories swapped", swaps.into_inner());
}

/// The variables that hand [`the_swapper_as_the_peer_user`] the directory
/// it owns and the directory it points the path at.
const SWAP_DIR_VAR: &str = "SKYOAUTH_IT_SWAP_DIR";
const SWAP_TARGET_VAR: &str = "SKYOAUTH_IT_SWAP_TARGET";

/// Until `stop` says so, swaps `top/mid` between the directory it is and a
/// symbolic link to `target` (renaming the directory aside and back), so
/// that a path through `top/mid` leads now below `top`, now below
/// `target`. Returns how many times it put the link in place.
fn swap_directory(top: &Path, target: &Path, stop: &dyn Fn() -> bool) -> u32 {
    let (mid, held) = (top.join("mid"), top.join("held"));
    let mut swaps = 0;
    while !stop() {
        if fs::rename(&mid, &held).is_ok() {
            if std::os::unix::fs::symlink(target, &mid).is_ok() {
                swaps += 1;
                std::thread::yield_now();
                let _ = fs::remove_file(&mid);
            }
            fs::rename(&held, &mid).unwrap();
        }
        std::thread::yield_now();
    }
    swaps
}

/// Every entry under `dir` (`dir` included), by path, with its owner, mode,
/// size and inode.
fn tree(dir: &Path) -> BTreeMap<PathBuf, (u32, u32, u64, u64)> {
    let mut entries = BTreeMap::new();
    let mut pending = vec![dir.to_path_buf()];
    while let Some(at) = pending.pop() {
        let metadata = fs::symlink_metadata(&at).unwrap();
        if metadata.is_dir() {
            pending.extend(
                fs::read_dir(&at)
                    .unwrap()
                    .map(|entry| entry.unwrap().path()),
            );
        }
        entries.insert(
            at,
            (
                metadata.uid(),
                metadata.mode(),
                metadata.len(),
                metadata.ino(),
            ),
        );
    }
    entries
}

/// Root binding for the service UID below a directory the service UID owns
/// (above the socket's directory, root's): refused before anything is
/// created, every time ([`BindError::UnsafeAncestor`] at that directory's
/// depth), while the service UID (the peer user, through `runuser`) swaps
/// the directory below it for a symbolic link to a root-owned directory
/// elsewhere and back ([`swap_directory`]); nothing in that directory (a
/// stale socket of the service UID there, a canary a bind led there would
/// remove as stale, included), or in the socket's, changes. A bind for
/// another UID trusts no one but root
/// with the path: with the service UID trusted above the socket's
/// directory, the swaps lead binds into the other directory. It needs root
/// and `SKYOAUTH_IT_PEER_USER`; otherwise it prints a notice and passes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_owner_of_a_directory_above_cannot_redirect_a_bind() {
    let Ok(user) = env::var(PEER_USER_VAR) else {
        eprintln!(
            "NOTICE: {PEER_USER_VAR} is not set: a swap of a directory above the socket's by \
             the service UID was NOT tested (it needs root and a second local user; set \
             {PEER_USER_VAR}=<user> to run it)"
        );
        return;
    };
    let dir = TempDir::new();
    assert_eq!(effective_uid(&dir.0), 0, "{PEER_USER_VAR} needs root");
    let peer = uid_of(&user);
    // The copy first, before anything is given to the peer user.
    let binary = dir.0.join("tests");
    copy_of_this_binary(&binary);
    let top = dir.0.join("top");
    let mid = top.join("mid");
    let socket_dir = mid.join("s");
    let outside = dir.0.join("outside");
    for at in [&socket_dir, &outside.join("s")] {
        fs::create_dir_all(at).unwrap();
    }
    for at in [&top, &mid, &socket_dir, &outside, &outside.join("s")] {
        fs::set_permissions(at, fs::Permissions::from_mode(0o755)).unwrap();
    }
    for at in [&top, &mid] {
        std::os::unix::fs::lchown(at, Some(peer), Some(peer)).unwrap();
    }
    fs::write(outside.join("s").join("keep"), b"keep").unwrap();
    let canary = outside.join("s").join("local.sock");
    drop(StdListener::bind(&canary).unwrap());
    std::os::unix::fs::lchown(&canary, Some(peer), Some(peer)).unwrap();
    let before = tree(&outside);
    let swapper = Command::new("runuser")
        .args(["-u", &user, "--", "env"])
        .arg(format!("{SWAP_DIR_VAR}={}", top.display()))
        .arg(format!("{SWAP_TARGET_VAR}={}", outside.display()))
        .arg(&binary)
        .args(["--exact", "the_swapper_as_the_peer_user", "--nocapture"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let ready = top.join("ready");
    let deadline = Instant::now() + Duration::from_secs(20);
    while !ready.exists() {
        assert!(Instant::now() < deadline, "the swapper never started");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let mut results = Vec::new();
    for _ in 0..RACE_BINDS {
        let result = transport(&unreachable_pool(), TestClock::new(), 1, Some(peer))
            .bind(&socket_dir.join("local.sock"))
            .await;
        results.push(result.map(drop));
    }
    fs::write(top.join("stop"), b"").unwrap();
    let output = swapper.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(tree(&outside), before, "{stderr}");
    assert!(output.status.success(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("1 passed"),
        "{output:?}"
    );
    let depth = top.components().count() - 1;
    assert!(
        results.iter().all(
            |result| matches!(result, Err(BindError::UnsafeAncestor { depth: d }) if *d == depth)
        ),
        "{:?}",
        results.iter().find(
            |result| !matches!(result, Err(BindError::UnsafeAncestor { depth: d }) if *d == depth)
        )
    );
    // Nothing in the socket's directory either.
    assert_eq!(fs::read_dir(&socket_dir).unwrap().count(), 0);
    eprintln!("{stderr}");
}

/// The swapper of [`the_owner_of_a_directory_above_cannot_redirect_a_bind`],
/// run as the peer user; without `SKYOAUTH_IT_SWAP_DIR` it does nothing. It
/// marks the directory `ready`, then swaps until a `stop` file appears (at
/// most a minute).
#[test]
fn the_swapper_as_the_peer_user() {
    let (Ok(top), Ok(target)) = (env::var(SWAP_DIR_VAR), env::var(SWAP_TARGET_VAR)) else {
        return;
    };
    let top = PathBuf::from(top);
    fs::write(top.join("ready"), b"").unwrap();
    let until = Instant::now() + Duration::from_secs(60);
    let stop = top.join("stop");
    let swaps = swap_directory(&top, Path::new(&target), &|| {
        stop.exists() || Instant::now() > until
    });
    eprintln!("{swaps} swaps of the directory");
    assert!(swaps > 0, "the swapper never swapped");
}

// ---------------------------------------------------------------------------
// The protocol

/// A valid `restore` request padded with leading spaces to `length` bytes,
/// its newline included.
fn padded_restore(length: usize) -> Vec<u8> {
    let request = format!(
        r#"{{"op":"restore","operation_id":"oper_1","signature":"{}"}}"#,
        hex(&[0; 64])
    );
    let mut line = vec![b' '; length - request.len() - 1];
    line.extend_from_slice(request.as_bytes());
    line.push(b'\n');
    line
}

/// A request line of exactly 64 KiB reaches the store (here, an
/// unreachable one: `auth_unavailable`); one byte more is `invalid_request`
/// before the store, as is a line that never ends.
#[tokio::test]
async fn the_request_size_limit_is_64_kib() {
    assert_eq!(MAX_REQUEST_BYTES, 65_536);
    let dir = TempDir::new();
    let server = Server::bind(
        transport(&unreachable_pool(), TestClock::new(), 1, None),
        &dir.socket(),
    )
    .await;
    let at_limit = padded_restore(MAX_REQUEST_BYTES);
    assert_eq!(at_limit.len(), MAX_REQUEST_BYTES);
    assert_eq!(
        parse_reply(&server.raw(at_limit).await.unwrap()),
        error("auth_unavailable")
    );
    for line in [
        padded_restore(MAX_REQUEST_BYTES + 1),
        vec![b' '; 4 * MAX_REQUEST_BYTES],
    ] {
        assert_eq!(
            parse_reply(&server.raw(line).await.unwrap()),
            error("invalid_request")
        );
    }
    server.stop().await;
}

/// A client that sends nothing is cut off after the idle timeout, one that
/// keeps sending without finishing a line after the deadline, both without
/// a response.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_silent_or_slow_client_is_closed_without_a_response() {
    let dir = TempDir::new();
    let limits = Settings {
        idle_timeout: Duration::from_millis(300),
        deadline: Duration::from_millis(1_500),
        statement_timeout: Duration::from_secs(1),
        ..settings()
    };
    let server = Server::bind(
        transport(&unreachable_pool(), TestClock::new(), 1, None)
            .with_settings(limits)
            .unwrap(),
        &dir.socket(),
    )
    .await;
    let path = server.path.clone();
    let (silent, slow) = tokio::task::spawn_blocking(move || {
        let start = Instant::now();
        let silent = exchange(&path, b"", true).unwrap();
        let silent = (silent, start.elapsed());
        let mut stream = StdStream::connect(&path).unwrap();
        stream.set_read_timeout(Some(CLIENT_WAIT)).unwrap();
        let start = Instant::now();
        let writer = stream.try_clone().unwrap();
        let drip = std::thread::spawn(move || {
            let mut writer = writer;
            // A byte every 100 ms, never a newline, for up to 10 s.
            for _ in 0..100 {
                if writer.write_all(b" ").is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        });
        let mut received = Vec::new();
        let result = stream.read_to_end(&mut received);
        let elapsed = start.elapsed();
        drop(stream);
        drip.join().unwrap();
        (silent, (result.map(|_| received), elapsed))
    })
    .await
    .unwrap();
    assert_eq!(silent.0, b"");
    assert!(
        // Before the deadline: the idle timeout closed it.
        silent.1 >= Duration::from_millis(250) && silent.1 < Duration::from_millis(1_200),
        "{:?}",
        silent.1
    );
    let (received, elapsed) = slow;
    assert!(
        matches!(&received, Ok(bytes) if bytes.is_empty())
            || matches!(&received, Err(err) if err.kind() == io::ErrorKind::ConnectionReset),
        "{received:?}"
    );
    assert!(
        elapsed >= Duration::from_millis(1_400) && elapsed < Duration::from_secs(5),
        "{elapsed:?}"
    );
    server.stop().await;
}

/// Malformed requests and values the transport's checks refuse are
/// `invalid_request` before the store is reached (the store here is
/// unreachable: reaching it would be `auth_unavailable`).
#[tokio::test]
async fn malformed_requests_are_refused_before_the_store() {
    let dir = TempDir::new();
    let server = Server::bind(
        transport(&unreachable_pool(), TestClock::new(), 1, None),
        &dir.socket(),
    )
    .await;
    let key = hex(&public_key(&SEED));
    let mut weak = [0; 32];
    weak[0] = 1;
    let mut lines: Vec<Vec<u8>> = [
        r#"{}"#.to_owned(),
        r#"{"op":"approve"}"#.to_owned(),
        r#"{"op":"restore","operation_id":"oper_1","signature":"00","extra":1}"#.to_owned(),
        r#"{"op":"restore","operation_id":"oper_1"}"#.to_owned(),
        r#"{"op":"restore","operation_id":"oper_1","signature":"0"}"#.to_owned(),
        r#"{"op":"restore","operation_id":"oper_1","signature":"AB"}"#.to_owned(),
        r#"{"op":"preview","operation_id":"oper\u0000","signature":"00"}"#.to_owned(),
        r#"[1]"#.to_owned(),
        // Positional (array) forms of valid requests, and roots that are not
        // objects: refused before the store.
        r#"["restore","oper_1","00"]"#.to_owned(),
        r#"  ["preview","oper_1","00"]"#.to_owned(),
        format!(
            r#"["bootstrap","{INSTANCE}","{}","{ANCHOR}","{key}"]"#,
            spki(1)
        ),
        r#"null"#.to_owned(),
        r#""restore""#.to_owned(),
        r#"1"#.to_owned(),
        r#"true"#.to_owned(),
    ]
    .map(String::into_bytes)
    .into();
    let mut bootstrap = |change: &dyn Fn(&mut Value)| {
        let mut request = bootstrap_request(1, &public_key(&SEED));
        change(&mut request);
        lines.push(serde_json::to_vec(&request).unwrap());
    };
    bootstrap(&|r| r["instance_id"] = json!("019A9F3C-5B2E-7C41-9D8E-0123456789AB"));
    bootstrap(&|r| r["instance_id"] = json!("019a9f3c-5b2e-4c41-9d8e-0123456789ab"));
    bootstrap(&|r| r["recovery_public_key"] = json!(key.to_uppercase()));
    bootstrap(&|r| r["recovery_public_key"] = json!(hex(&weak)));
    bootstrap(&|r| r["recovery_public_key"] = json!(hex(&[7; 32])));
    bootstrap(&|r| r["recovery_public_key"] = json!(hex(&[0x11; 31])));
    bootstrap(&|r| r["credential_spki"] = json!(identity_of(1)));
    bootstrap(&|r| r["credential_spki"] = json!(hex(b"not der")));
    bootstrap(&|r| r["trust_anchor_ref"] = json!("operator ca"));
    bootstrap(&|r| r["trust_anchor_ref"] = json!(""));
    bootstrap(&|r| r["trust_anchor_ref"] = json!("k".repeat(2049)));
    bootstrap(&|r| r["admin_id"] = json!("adm_chosen"));
    let mut issue = |change: &dyn Fn(&mut Value)| {
        let mut request = issue_request(2, &public_key(&NEW_SEED));
        change(&mut request);
        lines.push(serde_json::to_vec(&request).unwrap());
    };
    issue(&|r| r["new_recovery_public_key"] = json!(hex(&weak)));
    issue(&|r| r["trust_anchor_ref"] = json!("a\tb"));
    issue(&|r| r["trust_anchor_ref"] = json!("a\u{85}b"));
    issue(&|r| r["trust_anchor_ref"] = json!("a\u{9f}"));
    issue(&|r| r["credential_spki"] = json!(""));
    // The replacement's key is checked as bootstrap's is, before the
    // registry derives the plan's identity from it: an identity string, not
    // DER, and a small-order Ed25519 point.
    issue(&|r| r["credential_spki"] = json!(identity_of(2)));
    issue(&|r| r["credential_spki"] = json!(hex(b"not der")));
    issue(&|r| r["credential_spki"] = json!(format!("{ED25519_SPKI_PREFIX}{}", hex(&weak))));
    issue(&|r| r["ttl"] = json!(900));
    for mut line in lines {
        line.push(b'\n');
        let text = String::from_utf8_lossy(&line).into_owned();
        assert_eq!(
            parse_reply(&server.raw(line).await.unwrap()),
            error("invalid_request"),
            "{text}"
        );
    }
    for raw in [
        b"\xff\xfe\n".to_vec(),
        b"{\"op\":\"restore\"}\n{}\n".to_vec(),
        b"{\"op\":\"restore\",\"operation_id\":\"o\",\"signature\":\"00\"}".to_vec(),
        b"\n".to_vec(),
    ] {
        assert_eq!(
            parse_reply(&server.raw(raw).await.unwrap()),
            error("invalid_request")
        );
    }
    // The checks pass: the unreachable store answers.
    assert_eq!(
        server.call(bootstrap_request(1, &public_key(&SEED))).await,
        error("auth_unavailable")
    );
    server.stop().await;
}

/// Sends `pieces` with `pause` between them, then closes the write half
/// unless `keep_open`, and returns what the server sent back and when its
/// connection ended.
fn exchange_in_pieces(
    path: &Path,
    pieces: &[&[u8]],
    pause: Duration,
    keep_open: bool,
) -> (Vec<u8>, Duration) {
    let start = Instant::now();
    let mut stream = StdStream::connect(path).unwrap();
    stream.set_read_timeout(Some(CLIENT_WAIT)).unwrap();
    for (at, piece) in pieces.iter().enumerate() {
        if at > 0 {
            std::thread::sleep(pause);
        }
        if stream.write_all(piece).is_err() {
            break;
        }
    }
    if !keep_open {
        let _ = stream.shutdown(std::net::Shutdown::Write);
    }
    let mut received = Vec::new();
    match stream.read_to_end(&mut received) {
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::ConnectionReset => {}
        Err(err) => panic!("{err}"),
    }
    (received, start.elapsed())
}

/// The request is the line and then the end of the stream, however the
/// bytes arrive: the same bytes in one write or in pieces with pauses give
/// the same answer; a byte after the newline, arriving late, is
/// `invalid_request`; a complete line whose client never closes its write
/// half is never dispatched (the store here is unreachable: a dispatched
/// request would be answered `auth_unavailable` in 300 ms).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_is_framed_by_the_end_of_the_stream() {
    let dir = TempDir::new();
    let limits = Settings {
        idle_timeout: Duration::from_millis(1_000),
        deadline: Duration::from_secs(10),
        statement_timeout: Duration::from_secs(5),
        ..settings()
    };
    let server = Server::bind(
        transport(&unreachable_pool(), TestClock::new(), 1, None)
            .with_settings(limits)
            .unwrap(),
        &dir.socket(),
    )
    .await;
    let path = server.path.clone();
    let results = tokio::task::spawn_blocking(move || {
        let valid: &[u8] = br#"{"op":"restore","operation_id":"oper_1","signature":"00"}"#;
        let line = [valid, b"\n"].concat();
        let pause = Duration::from_millis(150);
        let mut results = Vec::new();
        // The valid line: together, in two pieces, byte by byte in places.
        for pieces in [
            vec![&line[..]],
            vec![&line[..10], &line[10..]],
            vec![valid, b"\n"],
            vec![&line[..1], &line[1..30], &line[30..line.len() - 1], b"\n"],
        ] {
            results.push(("valid", exchange_in_pieces(&path, &pieces, pause, false)));
        }
        // Trailing bytes, late: after a pause, after the newline.
        for pieces in [
            vec![&line[..], b"x"],
            vec![&line[..], b"\n"],
            vec![&line[..], b" "],
            vec![valid, b"\n", b"{}"],
            vec![&line[..], &line[..]],
        ] {
            results.push(("trailing", exchange_in_pieces(&path, &pieces, pause, false)));
        }
        // A complete line, never followed by the end of the stream.
        results.push(("open", exchange_in_pieces(&path, &[&line], pause, true)));
        results
    })
    .await
    .unwrap();
    for (kind, (received, elapsed)) in results {
        match kind {
            "valid" => assert_eq!(parse_reply(&received), error("auth_unavailable")),
            "trailing" => assert_eq!(parse_reply(&received), error("invalid_request")),
            _ => {
                assert_eq!(received, b"", "dispatched without the end of the stream");
                assert!(elapsed >= Duration::from_millis(900), "{elapsed:?}");
            }
        }
    }
    server.stop().await;
}

/// The request mutex is taken only once a request is read: a client that
/// sends nothing does not delay another one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_silent_client_does_not_delay_another() {
    let dir = TempDir::new();
    let limits = Settings {
        idle_timeout: Duration::from_secs(8),
        ..settings()
    };
    let server = Server::bind(
        transport(&unreachable_pool(), TestClock::new(), 1, None)
            .with_settings(limits)
            .unwrap(),
        &dir.socket(),
    )
    .await;
    let silent = StdStream::connect(&server.path).unwrap();
    // Let the server accept it and start its read.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let started = Instant::now();
    // A valid request reaches the store (unreachable: 300 ms).
    let reply = server.call(signed("restore", "oper_1", &[0; 64])).await;
    assert_eq!(reply, error("auth_unavailable"));
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "{:?}",
        started.elapsed()
    );
    drop(silent);
    server.stop().await;
}

/// At most `max_connections` connections are served at once (default 32):
/// the next client waits, unaccepted, until one of them ends, and is then
/// served.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connections_past_the_limit_wait() {
    assert_eq!(Settings::default().max_connections, 32);
    let dir = TempDir::new();
    let limits = Settings {
        idle_timeout: Duration::from_secs(3),
        ..settings()
    };
    let server = Server::bind(
        transport(&unreachable_pool(), TestClock::new(), 1, None)
            .with_settings(limits)
            .unwrap(),
        &dir.socket(),
    )
    .await;
    // 31 silent connections leave room for one more.
    let mut silent: Vec<StdStream> = (0..31)
        .map(|_| StdStream::connect(&server.path).unwrap())
        .collect();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let started = Instant::now();
    assert_eq!(
        server.call(json!({"op": "nothing"})).await,
        error("invalid_request")
    );
    assert!(started.elapsed() < Duration::from_millis(1_000));
    // The 32nd silent one fills the limit: the 33rd waits for the idle
    // timeout (3 s) of the first ones.
    silent.push(StdStream::connect(&server.path).unwrap());
    tokio::time::sleep(Duration::from_millis(200)).await;
    let started = Instant::now();
    assert_eq!(
        server.call(json!({"op": "nothing"})).await,
        error("invalid_request")
    );
    let waited = started.elapsed();
    assert!(
        waited >= Duration::from_millis(1_500) && waited < Duration::from_secs(10),
        "{waited:?}"
    );
    drop(silent);
    server.stop().await;
}

// ---------------------------------------------------------------------------
// The operations, on a database

async fn migrated() -> (TestDb, PgPool) {
    let db = TestDb::create().await;
    let pool = db.pool().await;
    persistence::migrate(&pool).await.unwrap();
    (db, pool)
}

/// Every row of every table of the schema, as text, by table (as
/// `registry_recovery.rs`).
async fn snapshot(pool: &PgPool) -> BTreeMap<String, Vec<String>> {
    let mut connection = pool.acquire().await.unwrap();
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT tablename::text FROM pg_tables WHERE schemaname = current_schema() \
         AND tablename NOT LIKE '\\_sqlx%' ORDER BY 1",
    )
    .fetch_all(&mut *connection)
    .await
    .unwrap();
    assert!(tables.len() > 20, "{tables:?}");
    let mut snapshot = BTreeMap::new();
    for table in tables {
        // The names come from the catalog.
        let rows: Vec<String> = sqlx::query_scalar(AssertSqlSafe(format!(
            "SELECT t::text FROM \"{table}\" t ORDER BY t::text COLLATE \"C\""
        )))
        .fetch_all(&mut *connection)
        .await
        .unwrap();
        snapshot.insert(table, rows);
    }
    snapshot
}

async fn audit_events(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM audit_event")
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn verify(pool: &PgPool) -> ChainVerdict {
    verify_audit_chain(&mut pool.acquire().await.unwrap())
        .await
        .unwrap()
}

/// Whether the credential of operator key `n` authorizes an instance
/// `security_admin`.
async fn is_security_admin(pool: &PgPool, n: u8) -> bool {
    authorize_operator(
        pool,
        &OperatorRequest {
            public_identity: &identity_of(n),
            scope: OperatorScope::Instance,
            role: AdminRole::SecurityAdmin,
        },
    )
    .await
    .unwrap()
    .is_some()
}

/// The first IDs of `kind` that a transport with `seed` generates.
fn ids(seed: u64, kind: IdKind, count: usize) -> Vec<String> {
    let ids = SequentialIds::with_seed(seed);
    (0..count).map(|_| ids.new_id(kind).unwrap()).collect()
}

/// A transport on `pool` with `seed`, served at a fresh path in `dir`.
async fn serve(
    dir: &TempDir,
    name: &str,
    pool: &PgPool,
    clock: &Arc<TestClock>,
    seed: u64,
) -> Server {
    Server::bind(
        transport(pool, Arc::clone(clock), seed, None)
            .with_settings(settings())
            .unwrap(),
        &dir.0.join(name),
    )
    .await
}

/// [`serve`] at a path whose previous server was stopped ([`rebind`]).
async fn serve_again(
    dir: &TempDir,
    name: &str,
    pool: &PgPool,
    clock: &Arc<TestClock>,
    seed: u64,
) -> Server {
    Server::rebind(
        || {
            transport(pool, Arc::clone(clock), seed, None)
                .with_settings(settings())
                .unwrap()
        },
        &dir.0.join(name),
    )
    .await
}

/// Bootstrap is answered with what it wrote, closes for good, and stays
/// closed for a new transport on the same database.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn bootstrap_closes_for_good_across_a_restart() {
    let (db, pool) = migrated().await;
    let dir = TempDir::new();
    let clock = TestClock::new();
    let server = serve(&dir, "a.sock", &pool, &clock, 1).await;
    // Nothing to issue before bootstrap.
    let before = snapshot(&pool).await;
    assert_eq!(
        server.call(issue_request(2, &public_key(&NEW_SEED))).await,
        error("conflict")
    );
    assert_eq!(snapshot(&pool).await, before);

    let reply = server.call(bootstrap_request(1, &public_key(&SEED))).await;
    // The refused issue took the first IDs of each kind.
    assert_eq!(
        reply,
        json!({
            "instance_id": INSTANCE,
            "admin_id": ids(1, IdKind::AdminIdentity, 2)[1],
            "credential_id": ids(1, IdKind::AdminCredential, 2)[1],
            "binding_id": ids(1, IdKind::AdminRoleBinding, 2)[1],
            "recovery_key_epoch": 1,
        })
    );
    assert!(is_security_admin(&pool, 1).await);
    let state = get_recovery_state(&pool).await.unwrap().unwrap();
    assert_eq!(state.recovery_public_key, public_key(&SEED));
    assert_eq!(
        verify(&pool).await,
        ChainVerdict::Intact { last_sequence: 1 }
    );
    let after = snapshot(&pool).await;

    // Closed, also for another key and instance ID.
    assert_eq!(
        server
            .call(bootstrap_request(3, &public_key(&THIRD_SEED)))
            .await,
        error("conflict")
    );
    server.stop().await;
    let server = serve_again(&dir, "a.sock", &pool, &clock, 2).await;
    for request in [bootstrap_request(4, &public_key(&THIRD_SEED)), {
        let mut other = bootstrap_request(5, &public_key(&THIRD_SEED));
        other["instance_id"] = json!("019a9f3c-5b2e-7c41-ad8e-ba9876543210");
        other
    }] {
        assert_eq!(server.call(request).await, error("conflict"));
    }
    assert_eq!(snapshot(&pool).await, after);
    assert!(!is_security_admin(&pool, 4).await);
    server.stop().await;
    db.drop([pool]).await;
}

/// Eight concurrent bootstraps, four on each of two transports on the same
/// database: exactly one succeeds, the others are `conflict`, and one
/// operator, one recovery state and one event exist.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn concurrent_bootstraps_have_exactly_one_winner() {
    let (db, pool) = migrated().await;
    let dir = TempDir::new();
    let clock = TestClock::new();
    let servers = Arc::new([
        serve(&dir, "a.sock", &pool, &clock, 1).await,
        serve(&dir, "b.sock", &pool, &clock, 2).await,
    ]);
    let attempts: Vec<_> = (0..8_u8)
        .map(|n| {
            let servers = Arc::clone(&servers);
            tokio::spawn(async move {
                let server = &servers[usize::from(n % 2)];
                (
                    n,
                    server
                        .call(bootstrap_request(10 + n, &public_key(&SEED)))
                        .await,
                )
            })
        })
        .collect();
    let mut winners = Vec::new();
    for attempt in attempts {
        let (n, reply) = attempt.await.unwrap();
        if reply.get("error").is_some() {
            assert_eq!(reply, error("conflict"), "{n}");
        } else {
            assert_eq!(reply["instance_id"], INSTANCE, "{n}");
            winners.push(n);
        }
    }
    assert_eq!(winners.len(), 1, "{winners:?}");
    for n in 0..8 {
        assert_eq!(
            is_security_admin(&pool, 10 + n).await,
            winners == [n],
            "{n}"
        );
    }
    let count = |table: &'static str| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, i64>(AssertSqlSafe(format!("SELECT count(*) FROM {table}")))
                .fetch_one(&pool)
                .await
                .unwrap()
        }
    };
    for table in [
        "recovery_state",
        "admin_identity",
        "admin_credential",
        "audit_event",
    ] {
        assert_eq!(count(table).await, 1, "{table}");
    }
    assert_eq!(
        verify(&pool).await,
        ChainVerdict::Intact { last_sequence: 1 }
    );
    let Ok(servers) = Arc::try_unwrap(servers) else {
        panic!("the attempts hold no server any more")
    };
    for server in servers {
        server.stop().await;
    }
    db.drop([pool]).await;
}

/// Bootstraps through `server` with the recovery key of [`SEED`] and the
/// operator key 1.
async fn bootstrap(server: &Server) {
    let reply = server.call(bootstrap_request(1, &public_key(&SEED))).await;
    assert_eq!(reply["recovery_key_epoch"], 1, "{reply}");
}

/// Issues a challenge for the replacement with operator key `credential`
/// and the recovery key of [`NEW_SEED`]; returns the operation ID and `M`.
async fn issue(server: &Server, credential: u8) -> (String, Vec<u8>) {
    let reply = server
        .call(issue_request(credential, &public_key(&NEW_SEED)))
        .await;
    let operation_id = reply["operation_id"].as_str().unwrap().to_owned();
    let challenge = unhex(reply["challenge"].as_str().unwrap());
    (operation_id, challenge)
}

/// The issue returns `M`, which the workstation checks and signs; the
/// preview and the restore answer with the replacement; a replay of the
/// signed response is refused and writes nothing.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_challenge_is_issued_answered_and_consumed_once() {
    let (db, pool) = migrated().await;
    let dir = TempDir::new();
    let clock = TestClock::new();
    let server = serve(&dir, "a.sock", &pool, &clock, 1).await;
    bootstrap(&server).await;

    clock.advance(Duration::from_secs(1));
    let reply = server.call(issue_request(2, &public_key(&NEW_SEED))).await;
    let operation_id = ids(1, IdKind::AdministrativeOperation, 1).remove(0);
    let replacement = [
        ids(1, IdKind::AdminIdentity, 2).remove(1),
        ids(1, IdKind::AdminCredential, 2).remove(1),
        ids(1, IdKind::AdminRoleBinding, 2).remove(1),
    ];
    let issued_at = UNIX_EPOCH + T0 + Duration::from_secs(1);
    let expires_at = i64::try_from(
        (issued_at + Duration::from_secs(300))
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_micros(),
    )
    .unwrap();
    assert_eq!(reply["operation_id"], operation_id.as_str());
    assert_eq!(reply["expected_revision"], 1);
    assert_eq!(reply["expires_at"], expires_at);
    // `M`: the prefix and the canonical request, which binds the instance,
    // the epoch, the replacement, the new key, the revision and the expiry.
    let challenge = unhex(reply["challenge"].as_str().unwrap());
    let text = std::str::from_utf8(&challenge).unwrap();
    let canonical: Value =
        serde_json::from_str(text.strip_prefix(CHALLENGE_PREFIX).unwrap()).unwrap();
    assert_eq!(
        canonical,
        json!({
            "actor_id": "deployment_operator",
            "expected_revision": 1,
            "expires_at": expires_at,
            "id": operation_id,
            "kind": "operator_restoration",
            "plan": {
                "admin_id": replacement[0],
                "binding_id": replacement[2],
                "credential_id": replacement[1],
                "instance_id": INSTANCE,
                "new_recovery_key_algorithm": "ed25519",
                "new_recovery_public_key": hex(&public_key(&NEW_SEED)),
                "public_identity": identity_of(2),
                "recovery_key_algorithm": "ed25519",
                "recovery_key_epoch": 1,
                "recovery_public_key": hex(&public_key(&SEED)),
                "trust_anchor_ref": ANCHOR,
            },
            "tenant_id": null,
        })
    );

    let signature = sign(&SEED, &challenge);
    clock.advance(Duration::from_secs(1));
    let before_preview = snapshot(&pool).await;
    assert_eq!(
        server
            .call(signed("preview", &operation_id, &signature))
            .await,
        json!({
            "admin_id": replacement[0],
            "credential_id": replacement[1],
            "binding_id": replacement[2],
            "new_recovery_key_epoch": 2,
            "expires_at": expires_at,
        })
    );
    assert_eq!(snapshot(&pool).await, before_preview);

    let reply = server
        .call(signed("restore", &operation_id, &signature))
        .await;
    assert_eq!(
        reply,
        json!({
            "admin_id": replacement[0],
            "credential_id": replacement[1],
            "binding_id": replacement[2],
            "revoked_credential_count": 1,
            "revoked_credential_ids": [ids(1, IdKind::AdminCredential, 1)[0]],
            "recovery_key_epoch": 2,
            "recovery_state_revision": 2,
        })
    );
    assert!(is_security_admin(&pool, 2).await);
    assert!(!is_security_admin(&pool, 1).await);
    let state = get_recovery_state(&pool).await.unwrap().unwrap();
    assert_eq!(state.recovery_public_key, public_key(&NEW_SEED));
    assert_eq!(
        verify(&pool).await,
        ChainVerdict::Intact { last_sequence: 4 }
    );

    // The replay, and its preview: refused, nothing written.
    let after = snapshot(&pool).await;
    for op in ["restore", "preview"] {
        assert_eq!(
            server.call(signed(op, &operation_id, &signature)).await,
            error("not_restorable"),
            "{op}"
        );
    }
    assert_eq!(snapshot(&pool).await, after);
    server.stop().await;
    db.drop([pool]).await;
}

/// A signature by another key, over another message, malleated or of
/// another length is `not_restorable`: the database is unchanged, no audit
/// event is appended, and the challenge stays usable.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_wrong_signature_writes_nothing() {
    let (db, pool) = migrated().await;
    let dir = TempDir::new();
    let clock = TestClock::new();
    let server = serve(&dir, "a.sock", &pool, &clock, 1).await;
    bootstrap(&server).await;
    let (operation_id, challenge) = issue(&server, 2).await;
    let good = sign(&SEED, &challenge);
    let mut flipped = good.clone();
    flipped[10] ^= 1;
    let before = snapshot(&pool).await;
    let events = audit_events(&pool).await;
    for (what, signature) in [
        ("another key", sign(&THIRD_SEED, &challenge)),
        ("the new key", sign(&NEW_SEED, &challenge)),
        ("another message", sign(&SEED, b"another message")),
        ("a flipped bit", flipped),
        ("63 bytes", good[..63].to_vec()),
        ("65 bytes", [&good[..], &[0]].concat()),
        ("empty", Vec::new()),
    ] {
        assert_eq!(
            server
                .call(signed("restore", &operation_id, &signature))
                .await,
            error("not_restorable"),
            "{what}"
        );
    }
    assert_eq!(
        server.call(signed("restore", "oper_unknown", &good)).await,
        error("not_restorable")
    );
    assert_eq!(snapshot(&pool).await, before);
    assert_eq!(audit_events(&pool).await, events);
    // The challenge is still unconsumed.
    let reply = server.call(signed("restore", &operation_id, &good)).await;
    assert_eq!(reply["recovery_key_epoch"], 2, "{reply}");
    server.stop().await;
    db.drop([pool]).await;
}

/// A challenge expires after the transport's TTL by its clock, and a
/// restore after a restart of the transport still consumes an unexpired
/// one: the challenge is the row, not the transport's memory.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_challenge_outlives_a_restart_until_it_expires() {
    let (db, pool) = migrated().await;
    let dir = TempDir::new();
    let clock = TestClock::new();
    let short = Settings {
        challenge_ttl: Duration::from_secs(60),
        ..settings()
    };
    let make = |seed| {
        transport(&pool, Arc::clone(&clock), seed, None)
            .with_settings(short)
            .unwrap()
    };
    let path = dir.0.join("a.sock");
    let server = Server::bind(make(1), &path).await;
    bootstrap(&server).await;
    let (expired, expired_m) = issue(&server, 2).await;
    clock.advance(Duration::from_secs(60));
    let before = snapshot(&pool).await;
    assert_eq!(
        server
            .call(signed("restore", &expired, &sign(&SEED, &expired_m)))
            .await,
        error("not_restorable")
    );
    assert_eq!(snapshot(&pool).await, before);

    let (operation_id, challenge) = issue(&server, 3).await;
    server.stop().await;
    let server = Server::rebind(|| make(2), &path).await;
    clock.advance(Duration::from_secs(59));
    let reply = server
        .call(signed("restore", &operation_id, &sign(&SEED, &challenge)))
        .await;
    assert_eq!(reply["recovery_key_epoch"], 2, "{reply}");
    assert!(is_security_admin(&pool, 3).await);
    server.stop().await;
    db.drop([pool]).await;
}

/// A transport whose pool is closed answers `auth_unavailable` and writes
/// nothing; bootstrap is then still open.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_missing_store_writes_nothing() {
    let (db, pool) = migrated().await;
    let dir = TempDir::new();
    let clock = TestClock::new();
    let closed = db.pool().await;
    closed.close().await;
    let server = serve(&dir, "closed.sock", &closed, &clock, 1).await;
    let before = snapshot(&pool).await;
    assert_eq!(
        server.call(bootstrap_request(1, &public_key(&SEED))).await,
        error("auth_unavailable")
    );
    assert_eq!(snapshot(&pool).await, before);
    server.stop().await;

    let server = serve(&dir, "open.sock", &pool, &clock, 2).await;
    bootstrap(&server).await;
    let (operation_id, challenge) = issue(&server, 2).await;
    server.stop().await;
    let server = serve_again(&dir, "closed.sock", &closed, &clock, 3).await;
    let before = snapshot(&pool).await;
    for request in [
        issue_request(3, &public_key(&NEW_SEED)),
        signed("restore", &operation_id, &sign(&SEED, &challenge)),
        signed("preview", &operation_id, &sign(&SEED, &challenge)),
    ] {
        assert_eq!(server.call(request).await, error("auth_unavailable"));
    }
    assert_eq!(snapshot(&pool).await, before);
    server.stop().await;
    db.drop([pool, closed]).await;
}

/// The audit chain head: its sequence and hash.
type Head = (i64, Option<Vec<u8>>);

async fn head(pool: &PgPool) -> Head {
    sqlx::query_as("SELECT sequence, head_hash FROM audit_chain_head")
        .fetch_one(pool)
        .await
        .unwrap()
}

/// Sets the audit chain head to `head`, past its trigger.
async fn set_head(pool: &PgPool, (sequence, hash): Head) {
    let mut transaction = pool.begin().await.unwrap();
    sqlx::query("ALTER TABLE audit_chain_head DISABLE TRIGGER audit_chain_head_advance")
        .execute(&mut *transaction)
        .await
        .unwrap();
    sqlx::query("UPDATE audit_chain_head SET sequence = $1, head_hash = $2")
        .bind(sequence)
        .bind(hash)
        .execute(&mut *transaction)
        .await
        .unwrap();
    sqlx::query("ALTER TABLE audit_chain_head ENABLE ALWAYS TRIGGER audit_chain_head_advance")
        .execute(&mut *transaction)
        .await
        .unwrap();
    transaction.commit().await.unwrap();
}

/// A head that leaves no sequence for another event: `2^53 - 1`.
fn full_head() -> Head {
    (9_007_199_254_740_991, Some(vec![0xcd; 32]))
}

/// An audit append that fails (a head at `2^53 - 1` leaves no sequence for
/// the event) fails the request with `server_error` and rolls everything
/// back: no bootstrap, no consumed challenge.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_failed_audit_append_rolls_the_request_back() {
    let (db, pool) = migrated().await;
    let dir = TempDir::new();
    let clock = TestClock::new();
    let server = serve(&dir, "a.sock", &pool, &clock, 1).await;
    let empty = head(&pool).await;
    set_head(&pool, full_head()).await;
    let before = snapshot(&pool).await;
    assert_eq!(
        server.call(bootstrap_request(1, &public_key(&SEED))).await,
        error("server_error")
    );
    assert_eq!(snapshot(&pool).await, before);
    assert!(get_recovery_state(&pool).await.unwrap().is_none());
    set_head(&pool, empty).await;

    bootstrap(&server).await;
    let (operation_id, challenge) = issue(&server, 2).await;
    let signature = sign(&SEED, &challenge);
    let issued = head(&pool).await;
    set_head(&pool, full_head()).await;
    let before = snapshot(&pool).await;
    assert_eq!(
        server.call(issue_request(3, &public_key(&NEW_SEED))).await,
        error("server_error")
    );
    assert_eq!(
        server
            .call(signed("restore", &operation_id, &signature))
            .await,
        error("server_error")
    );
    assert_eq!(snapshot(&pool).await, before);
    set_head(&pool, issued).await;
    // The challenge was not consumed.
    let reply = server
        .call(signed("restore", &operation_id, &signature))
        .await;
    assert_eq!(reply["recovery_key_epoch"], 2, "{reply}");
    server.stop().await;
    db.drop([pool]).await;
}

/// An ID generator with no ID left answers `server_error` before the
/// transaction: nothing is written.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_id_generator_failure_writes_nothing() {
    let (db, pool) = migrated().await;
    let dir = TempDir::new();
    let exhausted = LocalTransport::new(
        pool.clone(),
        TestClock::new(),
        Arc::new(SequentialIds::with_last_count(IdKind::AuditEvent, u64::MAX)),
        None,
    );
    let server = Server::bind(exhausted, &dir.socket()).await;
    let before = snapshot(&pool).await;
    assert_eq!(
        server.call(bootstrap_request(1, &public_key(&SEED))).await,
        error("server_error")
    );
    assert_eq!(snapshot(&pool).await, before);
    server.stop().await;
    db.drop([pool]).await;
}

/// The transport runs at `READ COMMITTED` whatever the database's default:
/// a restore works on a database whose default isolation is
/// `SERIALIZABLE`.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_restore_runs_at_read_committed_whatever_the_default() {
    let (db, pool) = migrated().await;
    let name: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(&pool)
        .await
        .unwrap();
    // The name is the test database's, digits and underscores.
    sqlx::raw_sql(AssertSqlSafe(format!(
        "ALTER DATABASE {name} SET default_transaction_isolation = 'serializable'"
    )))
    .execute(&pool)
    .await
    .unwrap();
    let serializable = db.pool().await;
    let level: String = sqlx::query_scalar("SHOW default_transaction_isolation")
        .fetch_one(&serializable)
        .await
        .unwrap();
    assert_eq!(level, "serializable");
    let dir = TempDir::new();
    let clock = TestClock::new();
    let server = serve(&dir, "a.sock", &serializable, &clock, 1).await;
    bootstrap(&server).await;
    let (operation_id, challenge) = issue(&server, 2).await;
    let reply = server
        .call(signed("restore", &operation_id, &sign(&SEED, &challenge)))
        .await;
    assert_eq!(reply["recovery_key_epoch"], 2, "{reply}");
    server.stop().await;
    db.drop([pool, serializable]).await;
}

/// A lock held past the transport's statement timeout fails the request
/// with `auth_unavailable` (the server's `lock_timeout`, long before the
/// transport's transaction timeout) and writes nothing; the challenge
/// stays usable.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_held_lock_times_the_request_out() {
    let (db, pool) = migrated().await;
    let dir = TempDir::new();
    let clock = TestClock::new();
    let quick = Settings {
        statement_timeout: Duration::from_millis(300),
        transaction_timeout: Duration::from_secs(10),
        ..settings()
    };
    let server = Server::bind(
        transport(&pool, Arc::clone(&clock), 1, None)
            .with_settings(quick)
            .unwrap(),
        &dir.socket(),
    )
    .await;
    bootstrap(&server).await;
    let (operation_id, challenge) = issue(&server, 2).await;
    let request = signed("restore", &operation_id, &sign(&SEED, &challenge));

    let mut lock = pool.begin().await.unwrap();
    sqlx::query("SELECT FROM recovery_state FOR UPDATE")
        .execute(&mut *lock)
        .await
        .unwrap();
    let before = snapshot(&pool).await;
    let start = Instant::now();
    assert_eq!(
        server.call(request.clone()).await,
        error("auth_unavailable")
    );
    // The server's `lock_timeout` ended it (about 300 ms), well before the
    // transport's transaction timeout (10 s) would have.
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "{:?}",
        start.elapsed()
    );
    assert_eq!(snapshot(&pool).await, before);
    lock.rollback().await.unwrap();
    let reply = server.call(request).await;
    assert_eq!(reply["recovery_key_epoch"], 2, "{reply}");
    server.stop().await;
    db.drop([pool]).await;
}

/// The deadline covers the wait for a pooled connection: with the pool's
/// only connection held elsewhere (and a pool acquire timeout far past the
/// deadline), a request is closed without a response at the deadline and
/// writes nothing; it is answered once the connection is free.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_deadline_covers_the_wait_for_a_connection() {
    let (db, pool) = migrated().await;
    let single = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(60))
        .connect_with((*pool.connect_options()).clone())
        .await
        .unwrap();
    let dir = TempDir::new();
    let limits = Settings {
        idle_timeout: Duration::from_secs(10),
        deadline: Duration::from_secs(1),
        statement_timeout: Duration::from_millis(500),
        ..Settings::default()
    };
    let server = Server::bind(
        transport(&single, TestClock::new(), 1, None)
            .with_settings(limits)
            .unwrap(),
        &dir.socket(),
    )
    .await;

    let held = single.acquire().await.unwrap();
    let before = snapshot(&pool).await;
    let mut line = serde_json::to_vec(&bootstrap_request(1, &public_key(&SEED))).unwrap();
    line.push(b'\n');
    let start = Instant::now();
    assert_eq!(server.raw(line).await.unwrap(), b"");
    let waited = start.elapsed();
    assert!(
        waited >= Duration::from_millis(900) && waited < Duration::from_secs(5),
        "{waited:?}"
    );
    assert_eq!(snapshot(&pool).await, before);

    drop(held);
    bootstrap(&server).await;
    server.stop().await;
    single.close().await;
    db.drop([pool]).await;
}

/// One connection through a [`Proxy`].
#[derive(Default)]
struct Proxied {
    /// Nothing more from the server reaches the client.
    stalled: AtomicBool,
    /// The client closed the connection.
    closed_by_client: AtomicBool,
}

#[derive(Default)]
struct ProxyState {
    connections: Mutex<Vec<Arc<Proxied>>>,
    /// Bytes whose appearance in what a client sends stalls its connection
    /// before they are forwarded.
    trigger: Mutex<Option<Vec<u8>>>,
    /// A client's close no longer reaches the server: its connection to
    /// the server stays open until the proxy is dropped (a network
    /// partition).
    partitioned: AtomicBool,
    closed: AtomicBool,
}

/// A TCP proxy in front of the test database that can stop answering: on a
/// stalled connection what the server sends is dropped, so the client waits
/// for an answer that never comes (a stalled server or network, which no
/// server-side timeout ends), while what the client sends, and its close
/// (unless the proxy is partitioned), still reach the server.
struct Proxy {
    address: std::net::SocketAddr,
    state: Arc<ProxyState>,
}

impl Proxy {
    fn start(options: &PgConnectOptions) -> Self {
        let host = options.get_host().to_owned();
        assert!(!host.starts_with('/'), "the proxy needs a TCP database URL");
        let port = options.get_port();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let state = Arc::new(ProxyState::default());
        let shared = Arc::clone(&state);
        std::thread::spawn(move || {
            for client in listener.incoming() {
                if shared.closed.load(Ordering::SeqCst) {
                    return;
                }
                let (Ok(client), Ok(server)) =
                    (client, std::net::TcpStream::connect((host.as_str(), port)))
                else {
                    continue;
                };
                let proxied = Arc::new(Proxied::default());
                shared
                    .connections
                    .lock()
                    .unwrap()
                    .push(Arc::clone(&proxied));
                let (mut from_client, mut to_client) = (client.try_clone().unwrap(), client);
                let (mut from_server, mut to_server) = (server.try_clone().unwrap(), server);
                let upstream = Arc::clone(&proxied);
                let state = Arc::clone(&shared);
                std::thread::spawn(move || {
                    let mut chunk = [0; 16 * 1024];
                    loop {
                        match from_client.read(&mut chunk) {
                            Ok(0) | Err(_) => {
                                upstream.closed_by_client.store(true, Ordering::SeqCst);
                                while state.partitioned.load(Ordering::SeqCst)
                                    && !state.closed.load(Ordering::SeqCst)
                                {
                                    std::thread::sleep(Duration::from_millis(20));
                                }
                                let _ = to_server.shutdown(std::net::Shutdown::Write);
                                return;
                            }
                            Ok(read) => {
                                let sent = &chunk[..read];
                                if state
                                    .trigger
                                    .lock()
                                    .unwrap()
                                    .as_ref()
                                    .is_some_and(|trigger| {
                                        sent.windows(trigger.len()).any(|bytes| bytes == trigger)
                                    })
                                {
                                    upstream.stalled.store(true, Ordering::SeqCst);
                                }
                                if to_server.write_all(sent).is_err() {
                                    return;
                                }
                            }
                        }
                    }
                });
                std::thread::spawn(move || {
                    let mut chunk = [0; 16 * 1024];
                    loop {
                        match from_server.read(&mut chunk) {
                            Ok(0) | Err(_) => {
                                let _ = to_client.shutdown(std::net::Shutdown::Write);
                                return;
                            }
                            Ok(read) => {
                                if !proxied.stalled.load(Ordering::SeqCst)
                                    && to_client.write_all(&chunk[..read]).is_err()
                                {
                                    return;
                                }
                            }
                        }
                    }
                });
            }
        });
        Self { address, state }
    }

    /// A pool of one connection to the database through the proxy, without
    /// TLS (so the proxy sees the protocol), that waits long for a
    /// connection (the transport's deadline bounds the wait).
    async fn pool(&self, options: &PgConnectOptions) -> PgPool {
        let through = options
            .clone()
            .host("127.0.0.1")
            .port(self.address.port())
            .ssl_mode(PgSslMode::Disable);
        PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(Duration::from_secs(60))
            .connect_with(through)
            .await
            .unwrap()
    }

    /// Stops answering on every connection open now.
    fn stall_all(&self) {
        for proxied in self.state.connections.lock().unwrap().iter() {
            proxied.stalled.store(true, Ordering::SeqCst);
        }
    }

    /// Keeps every client's connection to the server open after the client
    /// closes it, until the proxy is dropped.
    fn partition(&self) {
        self.state.partitioned.store(true, Ordering::SeqCst);
    }

    /// Stops answering on a connection once it sends `trigger`.
    fn stall_on(&self, trigger: Option<&[u8]>) {
        *self.state.trigger.lock().unwrap() = trigger.map(<[u8]>::to_vec);
    }

    /// For each connection so far: (stalled, closed by the client).
    fn connections(&self) -> Vec<(bool, bool)> {
        self.state
            .connections
            .lock()
            .unwrap()
            .iter()
            .map(|proxied| {
                (
                    proxied.stalled.load(Ordering::SeqCst),
                    proxied.closed_by_client.load(Ordering::SeqCst),
                )
            })
            .collect()
    }

    /// Waits until [`Proxy::connections`] is `expected`: the proxy sees a
    /// client's close a moment after the client has closed.
    async fn until_connections(&self, expected: &[(bool, bool)]) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while self.connections() != expected {
            assert!(
                Instant::now() < deadline,
                "{:?}, not {expected:?}",
                self.connections()
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.state.closed.store(true, Ordering::SeqCst);
        // Wakes the accepting thread, which then ends.
        let _ = std::net::TcpStream::connect(self.address);
    }
}

/// Waits until a connection to the test database waits for a lock.
async fn until_a_lock_wait(pool: &PgPool) {
    let waiting = "SELECT EXISTS (SELECT FROM pg_stat_activity WHERE wait_event_type = 'Lock' \
                   AND datname = current_database())";
    let deadline = Instant::now() + Duration::from_secs(10);
    while !sqlx::query_scalar::<_, bool>(waiting)
        .fetch_one(pool)
        .await
        .unwrap()
    {
        assert!(Instant::now() < deadline, "no lock wait");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// A database that stops answering inside the transaction (a stalled
/// server or network, which the server's own timeouts cannot end): the
/// request is closed without a response at the transaction timeout and
/// writes nothing; its connection is discarded (closed, not returned to the
/// pool) and the mutex released, so the same request is then served at
/// once on a fresh connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_database_that_stops_answering_is_cut_off() {
    let (db, pool) = migrated().await;
    let proxy = Proxy::start(&pool.connect_options());
    let through = proxy.pool(&pool.connect_options()).await;
    let dir = TempDir::new();
    let limits = Settings {
        idle_timeout: Duration::from_secs(10),
        deadline: Duration::from_secs(10),
        statement_timeout: Duration::from_secs(2),
        transaction_timeout: Duration::from_secs(4),
        ..Settings::default()
    };
    let bound = limits.transaction_timeout;
    let server = Server::bind(
        transport(&through, TestClock::new(), 1, None)
            .with_settings(limits)
            .unwrap(),
        &dir.socket(),
    )
    .await;
    bootstrap(&server).await;
    let (operation_id, challenge) = issue(&server, 2).await;
    let request = signed("restore", &operation_id, &sign(&SEED, &challenge));
    assert_eq!(proxy.connections(), [(false, false)]);

    // The restore waits for a lock inside its transaction; then its
    // connection stops answering (the error that ends the wait at the
    // statement timeout never arrives), and the lock is released only once
    // the request has been cut. The server closes a session idle in its
    // transaction for the transaction timeout
    // (`idle_in_transaction_session_timeout`), which ends the request with
    // an error (`auth_unavailable`) if it reaches the transport before the
    // cut. Released before the cut, the lock would let the restore's
    // statement end at once, and the session go idle a moment after the
    // transport's clock started, a margin a starved scheduler can lose;
    // held, the session goes idle only at the statement timeout, two
    // seconds later.
    let mut holder = PgConnection::connect_with(&pool.connect_options())
        .await
        .unwrap();
    let mut lock = holder.begin().await.unwrap();
    sqlx::query("SELECT FROM recovery_state FOR UPDATE")
        .execute(&mut *lock)
        .await
        .unwrap();
    let before = snapshot(&pool).await;
    let started = Instant::now();
    let path = dir.socket();
    let line = {
        let mut line = serde_json::to_vec(&request).unwrap();
        line.push(b'\n');
        line
    };
    let restore = tokio::task::spawn_blocking(move || exchange(&path, &line, false));
    until_a_lock_wait(&pool).await;
    proxy.stall_all();
    let reply = restore.await.unwrap().unwrap();
    let waited = started.elapsed();
    lock.rollback().await.unwrap();
    assert_eq!(reply, b"", "{}", String::from_utf8_lossy(&reply));
    assert!(
        waited >= bound && waited < bound + Duration::from_secs(5),
        "{waited:?}"
    );
    // Discarded: the client closed it.
    let deadline = Instant::now() + Duration::from_secs(5);
    while proxy.connections() != [(true, true)] {
        assert!(Instant::now() < deadline, "{:?}", proxy.connections());
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(snapshot(&pool).await, before);

    // Served at once, on a new connection.
    let started = Instant::now();
    let reply = server.call(request).await;
    assert_eq!(reply["recovery_key_epoch"], 2, "{reply}");
    assert!(started.elapsed() < Duration::from_secs(3));
    assert_eq!(proxy.connections(), [(true, true), (false, false)]);
    server.stop().await;
    through.close().await;
    drop(holder);
    db.drop([pool]).await;
}

/// A database connection that stops answering while its transaction holds
/// the restore's locks, and whose close never reaches the server (a network
/// partition): the server ends the session itself once it has been idle in
/// the transaction for the transaction timeout (the transaction's
/// `idle_in_transaction_session_timeout`), which releases the locks, so the
/// same request, retried, is served within about two transaction timeouts,
/// not refused at every lock timeout until the operating system notices
/// the dead connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_partitioned_connection_does_not_keep_its_locks() {
    let (db, pool) = migrated().await;
    let proxy = Proxy::start(&pool.connect_options());
    let through = proxy.pool(&pool.connect_options()).await;
    let dir = TempDir::new();
    let limits = Settings {
        idle_timeout: Duration::from_secs(10),
        deadline: Duration::from_secs(10),
        statement_timeout: Duration::from_secs(1),
        transaction_timeout: Duration::from_secs(3),
        ..Settings::default()
    };
    let bound = limits.transaction_timeout;
    let server = Server::bind(
        transport(&through, TestClock::new(), 1, None)
            .with_settings(limits)
            .unwrap(),
        &dir.socket(),
    )
    .await;
    bootstrap(&server).await;
    let (operation_id, challenge) = issue(&server, 2).await;
    let request = signed("restore", &operation_id, &sign(&SEED, &challenge));
    let line = {
        let mut line = serde_json::to_vec(&request).unwrap();
        line.push(b'\n');
        line
    };

    // Every lock of the restore taken, the release of its savepoint (the
    // last statement before the commit) gets no answer.
    proxy.partition();
    proxy.stall_on(Some(b"RELEASE SAVEPOINT"));
    let started = Instant::now();
    assert_eq!(server.raw(line).await.unwrap(), b"");
    assert!(started.elapsed() >= bound, "{:?}", started.elapsed());
    proxy.stall_on(None);
    // Discarded: the client closed it (the proxy sees that a moment later).
    let deadline = Instant::now() + Duration::from_secs(5);
    while proxy.connections()[0] != (true, true) {
        assert!(Instant::now() < deadline, "{:?}", proxy.connections());
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Retried until served: refused (a lock timeout) only while the server
    // still keeps the partitioned session.
    let reply = loop {
        let reply = server.call(request.clone()).await;
        if reply.get("recovery_key_epoch").is_some() {
            break reply;
        }
        assert_eq!(reply, error("auth_unavailable"));
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "the partitioned session kept its locks"
        );
    };
    assert_eq!(reply["recovery_key_epoch"], 2, "{reply}");
    assert!(
        started.elapsed() < bound * 2 + Duration::from_secs(3),
        "{:?}",
        started.elapsed()
    );
    server.stop().await;
    through.close().await;
    drop(proxy);
    db.drop([pool]).await;
}

/// The `COMMIT` sent, its answer never comes: the request is closed
/// without a response at the transaction timeout, its outcome unknown, not
/// a failure (here it committed: reconciled, a retry is `conflict`, served
/// at once on a fresh connection).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_commit_without_an_answer_gets_no_response() {
    let (db, pool) = migrated().await;
    let proxy = Proxy::start(&pool.connect_options());
    let through = proxy.pool(&pool.connect_options()).await;
    let dir = TempDir::new();
    let limits = Settings {
        idle_timeout: Duration::from_secs(10),
        deadline: Duration::from_secs(10),
        statement_timeout: Duration::from_millis(500),
        transaction_timeout: Duration::from_secs(2),
        ..Settings::default()
    };
    let bound = limits.transaction_timeout;
    let server = Server::bind(
        transport(&through, TestClock::new(), 1, None)
            .with_settings(limits)
            .unwrap(),
        &dir.socket(),
    )
    .await;
    let line = {
        let mut line = serde_json::to_vec(&bootstrap_request(1, &public_key(&SEED))).unwrap();
        line.push(b'\n');
        line
    };
    // sqlx commits with the simple query `COMMIT` (a NUL ends its text; the
    // `BEGIN`'s `COMMITTED` is followed by none).
    proxy.stall_on(Some(b"COMMIT\0"));
    let started = Instant::now();
    assert_eq!(server.raw(line.clone()).await.unwrap(), b"");
    let waited = started.elapsed();
    assert!(
        waited >= bound && waited < bound + Duration::from_secs(5),
        "{waited:?}"
    );
    // It committed: reconciled, bootstrap is closed.
    let state = get_recovery_state(&pool).await.unwrap().unwrap();
    assert!(state.bootstrap_closed);
    // The retry: `conflict`, at once, on a new connection.
    proxy.stall_on(None);
    let started = Instant::now();
    let reply = server.raw(line).await.unwrap();
    assert_eq!(parse_reply(&reply), error("conflict"));
    assert!(started.elapsed() < Duration::from_secs(3));
    proxy
        .until_connections(&[(true, true), (false, false)])
        .await;
    server.stop().await;
    through.close().await;
    db.drop([pool]).await;
}

/// Shutdown while a commit waits for an answer that never comes, with a
/// transaction timeout far past the shutdown grace: serving ends within the
/// grace, the request is closed without a response, its connection is
/// discarded (closed, not returned to the pool), and the outcome is
/// unknown (here it committed).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn shutdown_cuts_a_request_whose_database_stopped_answering() {
    let (db, pool) = migrated().await;
    let proxy = Proxy::start(&pool.connect_options());
    let through = proxy.pool(&pool.connect_options()).await;
    let dir = TempDir::new();
    let limits = Settings {
        idle_timeout: Duration::from_secs(10),
        deadline: Duration::from_secs(10),
        statement_timeout: Duration::from_millis(500),
        transaction_timeout: Duration::from_secs(120),
        ..Settings::default()
    };
    let server = Server::bind(
        transport(&through, TestClock::new(), 1, None)
            .with_settings(limits)
            .unwrap(),
        &dir.socket(),
    )
    .await;
    proxy.stall_on(Some(b"COMMIT\0"));
    let path = dir.socket();
    let line = {
        let mut line = serde_json::to_vec(&bootstrap_request(1, &public_key(&SEED))).unwrap();
        line.push(b'\n');
        line
    };
    let request = tokio::task::spawn_blocking(move || exchange(&path, &line, false));
    let deadline = Instant::now() + Duration::from_secs(10);
    while !proxy.connections()[0].0 {
        assert!(Instant::now() < deadline, "the commit was never sent");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let stopping = Instant::now();
    server.stop().await;
    let stopped = stopping.elapsed();
    assert!(
        stopped >= SHUTDOWN_GRACE - Duration::from_millis(100)
            && stopped < SHUTDOWN_GRACE + Duration::from_secs(3),
        "{stopped:?}"
    );
    assert_eq!(request.await.unwrap().unwrap(), b"");
    let deadline = Instant::now() + Duration::from_secs(5);
    while proxy.connections() != [(true, true)] {
        assert!(Instant::now() < deadline, "{:?}", proxy.connections());
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let state = get_recovery_state(&pool).await.unwrap().unwrap();
    assert!(state.bootstrap_closed);
    through.close().await;
    db.drop([pool]).await;
}

/// A `BEGIN` without an answer, cut at the deadline (not the transaction
/// timeout), and a rollback without one, cut at the transaction timeout
/// (not the deadline): each request is closed without a response, wrote
/// nothing, and discards its connection (the next request is served at
/// once, on a new one).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_begin_or_rollback_without_an_answer_discards_its_connection() {
    let (db, pool) = migrated().await;
    let proxy = Proxy::start(&pool.connect_options());
    let through = proxy.pool(&pool.connect_options()).await;
    let dir = TempDir::new();
    let limits = Settings {
        idle_timeout: Duration::from_secs(10),
        // It cuts the unanswered `BEGIN`, and it also bounds each next
        // request's wait for a new connection (the pool's only one was
        // discarded): a connect through the proxy and its authentication,
        // which take a moment under load.
        deadline: Duration::from_secs(3),
        statement_timeout: Duration::from_millis(300),
        // Past the `BEGIN`'s window: a rollback bounded by the deadline, or
        // a `BEGIN` bounded by the transaction timeout, falls outside its
        // own window.
        transaction_timeout: Duration::from_secs(6),
        ..Settings::default()
    };
    let (deadline, bound) = (limits.deadline, limits.transaction_timeout);
    // The windows the `BEGIN` and the rollback are cut in: apart.
    let begin_cut = deadline - Duration::from_millis(100)..deadline + Duration::from_millis(2_500);
    let rollback_cut = bound..bound + Duration::from_secs(3);
    assert!(begin_cut.end <= rollback_cut.start);
    let server = Server::bind(
        transport(&through, TestClock::new(), 1, None)
            .with_settings(limits)
            .unwrap(),
        &dir.socket(),
    )
    .await;
    let line = {
        let mut line = serde_json::to_vec(&bootstrap_request(1, &public_key(&SEED))).unwrap();
        line.push(b'\n');
        line
    };

    // The `BEGIN` (a simple query) is never answered.
    proxy.stall_on(Some(b"BEGIN ISOLATION LEVEL READ COMMITTED\0"));
    let started = Instant::now();
    assert_eq!(server.raw(line.clone()).await.unwrap(), b"");
    let waited = started.elapsed();
    assert!(begin_cut.contains(&waited), "{waited:?}");
    assert!(get_recovery_state(&pool).await.unwrap().is_none());
    proxy.stall_on(None);
    let started = Instant::now();
    bootstrap(&server).await;
    assert!(started.elapsed() < Duration::from_secs(3));
    proxy
        .until_connections(&[(true, true), (false, false)])
        .await;

    // A refused bootstrap whose rollback is never answered: no response.
    let before = snapshot(&pool).await;
    proxy.stall_on(Some(b"ROLLBACK\0"));
    let started = Instant::now();
    assert_eq!(server.raw(line.clone()).await.unwrap(), b"");
    let waited = started.elapsed();
    assert!(rollback_cut.contains(&waited), "{waited:?}");
    assert_eq!(snapshot(&pool).await, before);
    proxy.stall_on(None);
    let started = Instant::now();
    assert_eq!(
        parse_reply(&server.raw(line).await.unwrap()),
        error("conflict")
    );
    assert!(started.elapsed() < Duration::from_secs(3));
    proxy
        .until_connections(&[(true, true), (true, true), (false, false)])
        .await;
    server.stop().await;
    through.close().await;
    db.drop([pool]).await;
}

/// One request at a time per transport: while a restore waits for a lock
/// another transaction holds, a preview (which takes no lock) waits for the
/// restore, and both are answered once the lock is released.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn requests_are_serialized_per_transport() {
    let (db, pool) = migrated().await;
    let dir = TempDir::new();
    let clock = TestClock::new();
    let server = Arc::new(serve(&dir, "a.sock", &pool, &clock, 1).await);
    bootstrap(&server).await;
    let (operation_id, challenge) = issue(&server, 2).await;
    let signature = sign(&SEED, &challenge);

    let mut holder = PgConnection::connect_with(&pool.connect_options())
        .await
        .unwrap();
    let mut lock = holder.begin().await.unwrap();
    sqlx::query("SELECT FROM recovery_state FOR UPDATE")
        .execute(&mut *lock)
        .await
        .unwrap();
    let restore = {
        let server = Arc::clone(&server);
        let request = signed("restore", &operation_id, &signature);
        tokio::spawn(async move { server.call(request).await })
    };
    // The restore is waiting for the lock.
    let waiting = "SELECT EXISTS (SELECT FROM pg_stat_activity WHERE wait_event_type = 'Lock' \
                   AND datname = current_database())";
    let deadline = Instant::now() + Duration::from_secs(10);
    while !sqlx::query_scalar::<_, bool>(waiting)
        .fetch_one(&pool)
        .await
        .unwrap()
    {
        assert!(Instant::now() < deadline, "the restore never waited");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let preview = {
        let server = Arc::clone(&server);
        let request = signed("preview", &operation_id, &signature);
        tokio::spawn(async move { server.call(request).await })
    };
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        !preview.is_finished(),
        "the preview did not wait for the restore"
    );
    assert!(!restore.is_finished());
    lock.rollback().await.unwrap();
    let restored = restore.await.unwrap();
    assert_eq!(restored["recovery_key_epoch"], 2, "{restored}");
    // Served after the restore: the challenge is consumed.
    assert_eq!(preview.await.unwrap(), error("not_restorable"));
    holder.close().await.unwrap();
    let Ok(server) = Arc::try_unwrap(server) else {
        panic!("the requests hold no server any more")
    };
    server.stop().await;
    db.drop([pool]).await;
}

/// An issue for a key that a credential already has, live or revoked, is
/// `conflict` and writes nothing: the restore could never enroll it (the
/// credential key is unique). The transport looks up the identity the
/// registry derived into the plan, and rolls the issue back; the plan of an
/// issue that goes through carries that derived identity.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_issue_for_a_registered_key_is_a_conflict() {
    let (db, pool) = migrated().await;
    let dir = TempDir::new();
    let clock = TestClock::new();
    let server = serve(&dir, "a.sock", &pool, &clock, 1).await;
    bootstrap(&server).await;
    // Key 1 is the bootstrap operator's, live.
    let before = snapshot(&pool).await;
    assert_eq!(
        server.call(issue_request(1, &public_key(&NEW_SEED))).await,
        error("conflict")
    );
    assert_eq!(snapshot(&pool).await, before);
    // A restore to key 2 revokes key 1.
    let (operation_id, challenge) = issue(&server, 2).await;
    let reply = server
        .call(signed("restore", &operation_id, &sign(&SEED, &challenge)))
        .await;
    assert_eq!(reply["recovery_key_epoch"], 2, "{reply}");
    assert!(!is_security_admin(&pool, 1).await);
    let before = snapshot(&pool).await;
    for (credential, what) in [(1, "revoked"), (2, "live")] {
        assert_eq!(
            server
                .call(issue_request(credential, &public_key(&THIRD_SEED)))
                .await,
            error("conflict"),
            "{what}"
        );
    }
    assert_eq!(snapshot(&pool).await, before);
    // A new key is issued.
    let reply = server
        .call(issue_request(3, &public_key(&THIRD_SEED)))
        .await;
    assert!(reply["challenge"].is_string(), "{reply}");
    let stored: String = sqlx::query_scalar(
        "SELECT immutable_plan ->> 'public_identity' FROM administrative_operation WHERE id = $1",
    )
    .bind(reply["operation_id"].as_str().unwrap())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(stored, identity_of(3));
    server.stop().await;
    db.drop([pool]).await;
}

/// The transport refuses at the issue exactly the `trust_anchor_ref`
/// characters that the credential table's own check refuses (read from the
/// catalog and evaluated by the database): over U+0001 to U+00A1 and other
/// Unicode spaces, every value the transport accepts the database accepts,
/// and the other way round. U+0085 (a C1 control) is refused by both. The
/// registry's shared check (`registry::is_valid_trust_anchor_ref`, which
/// bootstrap and a restore's plan apply) gives the same answer for each.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_trust_anchor_check_is_the_databases() {
    let (db, pool) = migrated().await;
    let dir = TempDir::new();
    let clock = TestClock::new();
    // Not bootstrapped: a value the checks pass is a `conflict` (no
    // recovery state), one they refuse is `invalid_request`.
    let server = serve(&dir, "a.sock", &pool, &clock, 1).await;
    let definition: String = sqlx::query_scalar(
        "SELECT pg_get_constraintdef(oid) FROM pg_constraint \
         WHERE conname = 'admin_credential_trust_anchor_ref_no_space_check'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let expression = definition
        .strip_prefix("CHECK ")
        .unwrap_or_else(|| panic!("{definition}"));
    assert_eq!(
        expression.matches("trust_anchor_ref").count(),
        1,
        "{expression}"
    );
    // The catalog's text, with the column replaced by the value.
    let evaluate = format!(
        "SELECT {}",
        expression.replace("trust_anchor_ref", "($1::text)")
    );
    let mut characters: Vec<char> = (1..=0xa1_u32).filter_map(char::from_u32).collect();
    characters.extend([
        '\u{1680}',
        '\u{2000}',
        '\u{200a}',
        '\u{200b}',
        '\u{2028}',
        '\u{2029}',
        '\u{202f}',
        '\u{205f}',
        '\u{3000}',
        '\u{feff}',
        '\u{fffd}',
        '\u{e9}',
        '\u{10ffff}',
    ]);
    let mut refused = Vec::new();
    for c in characters {
        let value = format!("a{c}b");
        let database: bool = sqlx::query_scalar(AssertSqlSafe(evaluate.clone()))
            .bind(&value)
            .fetch_one(&pool)
            .await
            .unwrap();
        let mut request = issue_request(2, &public_key(&NEW_SEED));
        request["trust_anchor_ref"] = json!(value);
        let reply = server.call(request).await;
        let transport = match reply["error"].as_str() {
            Some("conflict") => true,
            Some("invalid_request") => false,
            _ => panic!("U+{:04X}: {reply}", u32::from(c)),
        };
        assert_eq!(transport, database, "U+{:04X}", u32::from(c));
        assert_eq!(
            registry::is_valid_trust_anchor_ref(&value),
            transport,
            "U+{:04X}",
            u32::from(c)
        );
        if !database {
            refused.push(u32::from(c));
        }
    }
    let expected: Vec<u32> = (0x01..=0x20).chain(0x7f..=0x9f).collect();
    assert_eq!(refused, expected);
    assert!(refused.contains(&0x85));
    server.stop().await;
    db.drop([pool]).await;
}

/// A byte after the newline that arrives late, and a line whose client
/// never closes its write half, write nothing: the request is not
/// dispatched.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_unframed_request_writes_nothing() {
    let (db, pool) = migrated().await;
    let dir = TempDir::new();
    let clock = TestClock::new();
    let server = Server::bind(
        transport(&pool, Arc::clone(&clock), 1, None)
            .with_settings(Settings {
                idle_timeout: Duration::from_millis(800),
                ..settings()
            })
            .unwrap(),
        &dir.socket(),
    )
    .await;
    let before = snapshot(&pool).await;
    let mut line = serde_json::to_vec(&bootstrap_request(1, &public_key(&SEED))).unwrap();
    line.push(b'\n');
    let path = server.path.clone();
    let (late, open) = tokio::task::spawn_blocking(move || {
        let pause = Duration::from_millis(300);
        (
            exchange_in_pieces(&path, &[&line, b"{}"], pause, false),
            exchange_in_pieces(&path, &[&line], pause, true),
        )
    })
    .await
    .unwrap();
    assert_eq!(parse_reply(&late.0), error("invalid_request"));
    assert_eq!(open.0, b"");
    assert_eq!(snapshot(&pool).await, before);
    assert!(get_recovery_state(&pool).await.unwrap().is_none());
    bootstrap(&server).await;
    server.stop().await;
    db.drop([pool]).await;
}

/// The deadline bounds the read, the mutex wait and the pool's acquire,
/// not the transaction: a restore whose request took most of the deadline
/// to arrive and then waited for a lock past the deadline still commits and
/// is answered, and the mutex is held until its transaction ends, so a
/// preview sent meanwhile is served after it (the challenge is consumed).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_deadline_does_not_cut_a_transaction() {
    let (db, pool) = migrated().await;
    let dir = TempDir::new();
    let clock = TestClock::new();
    let limits = Settings {
        idle_timeout: Duration::from_secs(1),
        deadline: Duration::from_secs(2),
        statement_timeout: Duration::from_millis(1_800),
        ..settings()
    };
    let server = Arc::new(
        Server::bind(
            transport(&pool, Arc::clone(&clock), 1, None)
                .with_settings(limits)
                .unwrap(),
            &dir.socket(),
        )
        .await,
    );
    bootstrap(&server).await;
    let (operation_id, challenge) = issue(&server, 2).await;
    let signature = sign(&SEED, &challenge);

    let mut holder = PgConnection::connect_with(&pool.connect_options())
        .await
        .unwrap();
    let mut lock = holder.begin().await.unwrap();
    sqlx::query("SELECT FROM recovery_state FOR UPDATE")
        .execute(&mut *lock)
        .await
        .unwrap();
    // The restore's request arrives over 1.2 s, then waits for the lock.
    let mut line = serde_json::to_vec(&signed("restore", &operation_id, &signature)).unwrap();
    line.push(b'\n');
    let path = server.path.clone();
    let started = Instant::now();
    let restore = tokio::task::spawn_blocking(move || {
        let pieces = [
            &line[..10],
            &line[10..11],
            &line[11..12],
            &line[12..13],
            &line[13..],
        ];
        exchange_in_pieces(&path, &pieces, Duration::from_millis(300), false)
    });
    // Past the restore's deadline, while its transaction waits.
    tokio::time::sleep_until((started + Duration::from_millis(2_100)).into()).await;
    let waiting: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM pg_stat_activity WHERE wait_event_type = 'Lock' \
         AND datname = current_database())",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(waiting, "the restore is not waiting for the lock");
    let preview = {
        let server = Arc::clone(&server);
        let request = signed("preview", &operation_id, &signature);
        tokio::spawn(async move { server.call(request).await })
    };
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!preview.is_finished(), "the preview ran during the restore");
    lock.rollback().await.unwrap();
    let (received, elapsed) = restore.await.unwrap();
    assert!(elapsed > Duration::from_secs(2), "{elapsed:?}");
    let restored = parse_reply(&received);
    assert_eq!(restored["recovery_key_epoch"], 2, "{restored}");
    assert_eq!(preview.await.unwrap(), error("not_restorable"));
    holder.close().await.unwrap();
    let Ok(server) = Arc::try_unwrap(server) else {
        panic!("the requests hold no server any more")
    };
    server.stop().await;
    db.drop([pool]).await;
}

// ---------------------------------------------------------------------------
// The status operation (docs/proposals/local-read-operation.md)

/// The members of a `status` reply, in their order.
const STATUS_MEMBERS: [&str; 20] = [
    "server_time",
    "instance_id",
    "recovery_key_epoch",
    "recovery_state_revision",
    "recovery_key_algorithm",
    "recovery_public_key",
    "recovery_key_identity",
    "operation_state",
    "expires_at",
    "settles_at",
    "restored_at",
    "admin_id",
    "credential_id",
    "binding_id",
    "revoked_credential_count",
    "revoked_credential_ids",
    "enrolled_state",
    "enrolled_admin_id",
    "enrolled_credential_id",
    "enrolled_trust_anchor_sha256",
];

/// The transport's page of revoked credential IDs.
const PAGE: usize = 1000;

/// The default transaction timeout: `settles_at` is `expires_at` plus it.
const SETTLE: Duration = Duration::from_secs(60);

/// The challenge TTL of [`settings`].
const TTL: Duration = Duration::from_secs(300);

fn status_request(
    operation_id: Option<&str>,
    credential: Option<u8>,
    revoked_after: Option<&str>,
) -> Value {
    json!({
        "op": "status",
        "operation_id": operation_id,
        "credential_spki": credential.map(spki),
        "revoked_after": revoked_after,
    })
}

fn micros_of(time: SystemTime) -> i64 {
    i64::try_from(time.duration_since(UNIX_EPOCH).unwrap().as_micros()).unwrap()
}

fn sha256_hex(text: &str) -> String {
    hex(&Sha256::digest(text.as_bytes()))
}

/// The `status` reply at `now` with `members` set and every other member
/// `null`.
fn status_reply(now: SystemTime, members: &[(&str, Value)]) -> Value {
    let mut reply = serde_json::Map::new();
    for name in STATUS_MEMBERS {
        reply.insert(name.into(), Value::Null);
    }
    reply.insert("server_time".into(), json!(micros_of(now)));
    for (name, value) in members {
        assert!(reply.contains_key(*name), "{name}");
        reply.insert((*name).into(), value.clone());
    }
    Value::Object(reply)
}

/// The members of the recovery state at `epoch` (and the same revision)
/// with the key of `seed`, followed by `extra`.
fn state_and(
    epoch: i64,
    seed: &[u8; 32],
    extra: &[(&'static str, Value)],
) -> Vec<(&'static str, Value)> {
    let mut members = vec![
        ("instance_id", json!(INSTANCE)),
        ("recovery_key_epoch", json!(epoch)),
        ("recovery_state_revision", json!(epoch)),
        ("recovery_key_algorithm", json!("ed25519")),
        ("recovery_public_key", json!(hex(&public_key(seed)))),
        (
            "recovery_key_identity",
            json!(registry::recovery_key_identity(
                registry::RecoveryKeyAlgorithm::Ed25519,
                &public_key(seed)
            )),
        ),
    ];
    members.extend_from_slice(extra);
    members
}

fn ids_of(list: &Value) -> Vec<String> {
    list.as_array()
        .unwrap_or_else(|| panic!("not a list: {list}"))
        .iter()
        .map(|id| id.as_str().unwrap().to_owned())
        .collect()
}

/// The plan `M` carries.
fn plan_of(challenge: &[u8]) -> Value {
    let text = std::str::from_utf8(challenge).unwrap();
    let canonical: Value =
        serde_json::from_str(text.strip_prefix(CHALLENGE_PREFIX).unwrap()).unwrap();
    canonical["plan"].clone()
}

/// Issues a challenge for operator key `credential`, rotating to
/// `new_key`, with `anchor`; returns the operation ID and `M`.
async fn issue_with(
    server: &Server,
    credential: u8,
    new_key: &[u8],
    anchor: &str,
) -> (String, Vec<u8>) {
    let mut request = issue_request(credential, new_key);
    request["trust_anchor_ref"] = json!(anchor);
    let reply = server.call(request).await;
    let operation_id = reply["operation_id"]
        .as_str()
        .unwrap_or_else(|| panic!("{reply}"))
        .to_owned();
    (operation_id, unhex(reply["challenge"].as_str().unwrap()))
}

/// `timestamptz 'epoch'` plus `$n` microseconds, exactly.
const AT_MICROS: &str = "timestamptz 'epoch' + $2::bigint * interval '1 microsecond'";

/// Inserts `count` enabled credentials of the first operator, IDs
/// `prefix` and five digits; returns their IDs.
async fn insert_credentials(pool: &PgPool, prefix: &str, count: usize) -> Vec<String> {
    sqlx::query_scalar(
        "INSERT INTO admin_credential \
         (id, admin_id, public_identity, key_algorithm, trust_anchor_ref, status) \
         SELECT $1 || lpad(g::text, 5, '0'), (SELECT min(id) FROM admin_identity), \
         'bulk-identity/' || $1 || g, 'ed25519', 'deployment/bulk', 'enabled' \
         FROM generate_series(1, $2::bigint) AS g RETURNING id",
    )
    .bind(prefix)
    .bind(i64::try_from(count).unwrap())
    .fetch_all(pool)
    .await
    .unwrap()
}

/// Revokes the credential `id` at `at`, as another writer would.
async fn revoke_credential_at(pool: &PgPool, id: &str, at: SystemTime) {
    let done = sqlx::query(AssertSqlSafe(format!(
        "UPDATE admin_credential SET status = 'disabled', revoked_at = {AT_MICROS} WHERE id = $1"
    )))
    .bind(id)
    .bind(micros_of(at))
    .execute(pool)
    .await
    .unwrap();
    assert_eq!(done.rows_affected(), 1);
}

/// Inserts an instance operation row by raw SQL (an approval, a revocation,
/// a row of another kind); `challenge` gives it a challenge hash and that
/// expiry.
#[allow(clippy::too_many_arguments)]
async fn insert_operation(
    pool: &PgPool,
    id: &str,
    kind: &str,
    actor: &str,
    approves: Option<&str>,
    challenge: Option<SystemTime>,
    plan: &Value,
    outcome: &str,
) {
    let audit_id: String =
        sqlx::query_scalar("SELECT min(id) FROM audit_event WHERE tenant_id IS NULL")
            .fetch_one(pool)
            .await
            .unwrap();
    sqlx::query(
        "INSERT INTO administrative_operation (id, tenant_id, actor_id, kind, request_digest, \
         expected_revision, immutable_plan, challenge_hash, expires_at, approves_operation_id, \
         outcome, audit_id) VALUES ($1, NULL, $2, $3, $4, 1, $5::text::jsonb, $6, \
         timestamptz 'epoch' + $7::bigint * interval '1 microsecond', $8, $9, $10)",
    )
    .bind(id)
    .bind(actor)
    .bind(kind)
    .bind(vec![0xab_u8; 32])
    .bind(plan.to_string())
    .bind(challenge.map(|_| vec![0xcd_u8; 32]))
    .bind(challenge.map(micros_of))
    .bind(approves)
    .bind(outcome)
    .bind(audit_id)
    .execute(pool)
    .await
    .unwrap();
}

/// Revokes the operation `id` at `at`, with its revocation operation row.
async fn revoke_operation(pool: &PgPool, id: &str, at: SystemTime) {
    let revocation = format!("{id}_revocation");
    insert_operation(
        pool,
        &revocation,
        "revoke",
        "adm_revoker",
        None,
        None,
        &json!({}),
        "success",
    )
    .await;
    let done = sqlx::query(AssertSqlSafe(format!(
        "UPDATE administrative_operation SET revoked_at = {AT_MICROS}, \
         revocation_operation_id = $3, revision = revision + 1 WHERE id = $1"
    )))
    .bind(id)
    .bind(micros_of(at))
    .bind(&revocation)
    .execute(pool)
    .await
    .unwrap();
    assert_eq!(done.rows_affected(), 1);
}

/// Waits until `count` sessions of the test database wait for a lock.
async fn until_lock_waits(pool: &PgPool, count: i64) {
    let waiting = "SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' \
                   AND datname = current_database()";
    let deadline = Instant::now() + Duration::from_secs(10);
    while sqlx::query_scalar::<_, i64>(waiting)
        .fetch_one(pool)
        .await
        .unwrap()
        < count
    {
        assert!(Instant::now() < deadline, "fewer than {count} lock waits");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// A session of its own on the test database, outside the pool.
async fn holder(pool: &PgPool) -> PgConnection {
    PgConnection::connect_with(&pool.connect_options())
        .await
        .unwrap()
}

fn spawn_call(server: &Arc<Server>, request: Value) -> JoinHandle<Value> {
    let server = Arc::clone(server);
    tokio::spawn(async move { server.call(request).await })
}

async fn stop_shared(server: Arc<Server>) {
    let Ok(server) = Arc::try_unwrap(server) else {
        panic!("the requests hold no server any more")
    };
    server.stop().await;
}

/// A [`SequentialIds`] that counts the IDs it gives, by kind, so a test
/// sees what a request drew of every kind, the audit event's included,
/// which never reaches the wire.
struct CountingIds {
    ids: SequentialIds,
    drawn: Mutex<[u64; IdKind::ALL.len()]>,
}

impl CountingIds {
    fn with_seed(seed: u64) -> Arc<Self> {
        Arc::new(Self {
            ids: SequentialIds::with_seed(seed),
            drawn: Mutex::new([0; IdKind::ALL.len()]),
        })
    }

    /// The IDs given so far of each kind, in [`IdKind::ALL`]'s order.
    fn drawn(&self) -> Vec<(IdKind, u64)> {
        IdKind::ALL
            .into_iter()
            .zip(*self.drawn.lock().unwrap())
            .collect()
    }
}

impl IdGenerator for CountingIds {
    fn new_id(&self, kind: IdKind) -> Result<String, IdError> {
        let id = self.ids.new_id(kind)?;
        let index = IdKind::ALL.iter().position(|each| *each == kind).unwrap();
        self.drawn.lock().unwrap()[index] += 1;
        Ok(id)
    }
}

/// `server.call(request)` for a `status` request, checked to write
/// nothing (every row of every table unchanged, the audit chain's head
/// included) and to draw no ID of any kind.
async fn read(server: &Server, pool: &PgPool, counter: &CountingIds, request: Value) -> Value {
    let rows = snapshot(pool).await;
    let drawn = counter.drawn();
    let reply = server.call(request).await;
    assert_eq!(snapshot(pool).await, rows, "{reply}");
    assert_eq!(counter.drawn(), drawn, "{reply}");
    reply
}

/// Every state of a challenge from a real sequence, in the order of the
/// recovery module's "Reading the state": `not_found` (an unknown ID, an
/// approval, rows with a challenge hash and an expiry that are not an
/// `operator_restoration` by `deployment_operator` of no tenant, and a row
/// with an expiry but no challenge hash), `issued`, `expiring`
/// from `expires_at` with `settles_at` the transaction timeout later,
/// `expired` from `settles_at`, `retired` once another challenge is
/// restored, and `restored` with the replacement and the revoked
/// credentials, revoked afterwards or not (F1). The replies hold nothing
/// of `M`, the signature or the replacement's key, and every read, the
/// first included, writes nothing and draws no ID of any kind (`read`).
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn status_reports_each_challenge_state() {
    let (db, pool) = migrated().await;
    let dir = TempDir::new();
    let clock = TestClock::new();
    let counter = CountingIds::with_seed(1);
    let server = Server::bind(
        LocalTransport::new(
            pool.clone(),
            Arc::<TestClock>::clone(&clock),
            Arc::<CountingIds>::clone(&counter),
            None,
        )
        .with_settings(settings())
        .unwrap(),
        &dir.0.join("a.sock"),
    )
    .await;
    let t0 = UNIX_EPOCH + T0;

    // Before bootstrap: nothing, and an unknown ID is not found.
    assert_eq!(
        read(&server, &pool, &counter, status_request(None, None, None)).await,
        status_reply(t0, &[])
    );
    assert_eq!(
        read(
            &server,
            &pool,
            &counter,
            status_request(Some("oper_unknown"), None, None)
        )
        .await,
        status_reply(t0, &[("operation_state", json!("not_found"))])
    );

    bootstrap(&server).await;
    let (first, first_m) = issue(&server, 2).await;
    let expires = t0 + TTL;
    let issued = state_and(
        1,
        &SEED,
        &[
            ("operation_state", json!("issued")),
            ("expires_at", json!(micros_of(expires))),
        ],
    );
    assert_eq!(
        read(
            &server,
            &pool,
            &counter,
            status_request(Some(&first), None, None)
        )
        .await,
        status_reply(t0, &issued)
    );

    // Rows that are no recovery challenge: an approval of it, and rows with
    // a challenge hash and an expiry of another kind or by another actor,
    // bound to the state, which the filter alone makes `not_found`.
    let plan = plan_of(&first_m);
    insert_operation(
        &pool,
        "oper_approval",
        "approve",
        "adm_approver",
        Some(&first),
        None,
        &json!({}),
        "approved",
    )
    .await;
    insert_operation(
        &pool,
        "oper_other_kind",
        "route_bundle_prepare",
        "deployment_operator",
        None,
        Some(expires),
        &plan,
        "issued",
    )
    .await;
    insert_operation(
        &pool,
        "oper_other_actor",
        "operator_restoration",
        "adm_approver",
        None,
        Some(expires),
        &plan,
        "issued",
    )
    .await;
    // An `operator_restoration` by `deployment_operator` with the first's
    // challenge hash and expiry, but of a tenant (its audit event of that
    // tenant, as the `0005` guard requires), and one with the first's
    // expiry but no challenge hash, as `0005` allows.
    registry::test_support::create_tenant(
        &pool,
        &NewTenant {
            id: "ten_a".into(),
            name: "Tenant A".into(),
            secret_namespace: "ns_a".into(),
            status: registry::Status::Enabled,
        },
    )
    .await
    .unwrap();
    let mut transaction = pool.begin().await.unwrap();
    registry::test_support::append_audit_event(
        &mut transaction,
        &NewAuditEvent {
            id: "evt_tenant".into(),
            tenant_id: Some("ten_a".into()),
            timestamp: t0,
            actor: AuditActor::Operator("deployment_operator".into()),
            action: "administrative_operation.create".into(),
            object_id: "oper_tenant".into(),
            previous_revision: None,
            new_revision: Some(1),
            outcome: "success".into(),
        },
    )
    .await
    .unwrap();
    transaction.commit().await.unwrap();
    for (id, tenant, hash, audit) in [
        ("oper_tenant", Some("ten_a"), true, Some("evt_tenant")),
        ("oper_no_hash", None, false, None),
    ] {
        sqlx::query(
            "INSERT INTO administrative_operation (id, tenant_id, actor_id, kind, \
             request_digest, expected_revision, immutable_plan, challenge_hash, expires_at, \
             outcome, audit_id) SELECT $2, $3, actor_id, kind, request_digest, \
             expected_revision, immutable_plan, CASE WHEN $4 THEN challenge_hash END, \
             expires_at, outcome, coalesce($5, audit_id) \
             FROM administrative_operation WHERE id = $1",
        )
        .bind(&first)
        .bind(id)
        .bind(tenant)
        .bind(hash)
        .bind(audit)
        .execute(&pool)
        .await
        .unwrap();
    }
    for id in [
        "oper_unknown",
        "oper_approval",
        "oper_other_kind",
        "oper_other_actor",
        "oper_tenant",
        "oper_no_hash",
    ] {
        assert_eq!(
            read(
                &server,
                &pool,
                &counter,
                status_request(Some(id), None, None)
            )
            .await,
            status_reply(
                t0,
                &state_and(1, &SEED, &[("operation_state", json!("not_found"))])
            ),
            "{id}"
        );
    }

    // At `expires_at`, and until `settles_at`: expiring.
    let expiring = |now: SystemTime| {
        status_reply(
            now,
            &state_and(
                1,
                &SEED,
                &[
                    ("operation_state", json!("expiring")),
                    ("expires_at", json!(micros_of(expires))),
                    ("settles_at", json!(micros_of(expires + SETTLE))),
                ],
            ),
        )
    };
    clock.advance(TTL);
    assert_eq!(
        read(
            &server,
            &pool,
            &counter,
            status_request(Some(&first), None, None)
        )
        .await,
        expiring(expires)
    );
    clock.advance(SETTLE - Duration::from_micros(1));
    assert_eq!(
        read(
            &server,
            &pool,
            &counter,
            status_request(Some(&first), None, None)
        )
        .await,
        expiring(expires + SETTLE - Duration::from_micros(1))
    );
    // From `settles_at`: expired.
    clock.advance(Duration::from_micros(1));
    let settled = expires + SETTLE;
    assert_eq!(
        read(
            &server,
            &pool,
            &counter,
            status_request(Some(&first), None, None)
        )
        .await,
        status_reply(
            settled,
            &state_and(
                1,
                &SEED,
                &[
                    ("operation_state", json!("expired")),
                    ("expires_at", json!(micros_of(expires))),
                ],
            ),
        )
    );

    // Another challenge, restored: the first is retired, the second
    // restored with the replacement and the revoked credential.
    let (second, second_m) = issue(&server, 3).await;
    let signature = sign(&SEED, &second_m);
    let restore = server.call(signed("restore", &second, &signature)).await;
    let bootstrap_credential = ids(1, IdKind::AdminCredential, 1).remove(0);
    assert_eq!(restore["revoked_credential_count"], 1, "{restore}");
    let retired = status_reply(
        settled,
        &state_and(
            2,
            &NEW_SEED,
            &[
                ("operation_state", json!("retired")),
                ("expires_at", json!(micros_of(expires))),
            ],
        ),
    );
    assert_eq!(
        read(
            &server,
            &pool,
            &counter,
            status_request(Some(&first), None, None)
        )
        .await,
        retired
    );
    let second_plan = plan_of(&second_m);
    let restored = |ids: Value| {
        status_reply(
            settled,
            &state_and(
                2,
                &NEW_SEED,
                &[
                    ("operation_state", json!("restored")),
                    ("expires_at", json!(micros_of(settled + TTL))),
                    ("restored_at", json!(micros_of(settled))),
                    ("admin_id", second_plan["admin_id"].clone()),
                    ("credential_id", second_plan["credential_id"].clone()),
                    ("binding_id", second_plan["binding_id"].clone()),
                    ("revoked_credential_count", json!(1)),
                    ("revoked_credential_ids", ids),
                ],
            ),
        )
    };
    let full = restored(json!([bootstrap_credential]));
    assert_eq!(
        read(
            &server,
            &pool,
            &counter,
            status_request(Some(&second), None, None)
        )
        .await,
        full
    );
    assert_eq!(
        read(
            &server,
            &pool,
            &counter,
            status_request(Some(&second), None, Some(&bootstrap_credential))
        )
        .await,
        restored(json!([]))
    );
    // `revoked_after` is ignored unless restored.
    assert_eq!(
        read(
            &server,
            &pool,
            &counter,
            status_request(Some(&first), None, Some("cred_z"))
        )
        .await,
        retired
    );

    // Nothing of `M`, the plan's key or identity, the digest or the
    // signature.
    let text = full.to_string();
    for secret in [
        hex(&second_m),
        hex(&signature),
        identity_of(3),
        hex(&public_key(&SEED)),
        second_plan["new_recovery_public_key"]
            .as_str()
            .unwrap()
            .to_owned(),
    ] {
        if secret == hex(&public_key(&NEW_SEED)) {
            // The current recovery key is reported (F4).
            continue;
        }
        assert!(!text.contains(&secret), "{secret}");
    }

    // Revoked after its consume, it stays restored (F1).
    revoke_operation(&pool, &second, settled).await;
    assert_eq!(
        read(
            &server,
            &pool,
            &counter,
            status_request(Some(&second), None, None)
        )
        .await,
        full
    );

    // With a credential asked too: each read is checked by `read`.
    for request in [
        status_request(None, None, None),
        status_request(Some(&first), Some(1), None),
        status_request(Some(&second), Some(3), None),
        status_request(Some(&second), Some(9), Some(&bootstrap_credential)),
        status_request(Some("oper_approval"), None, Some("cred_a")),
    ] {
        let reply = read(&server, &pool, &counter, request).await;
        assert!(reply["server_time"].is_i64(), "{reply}");
    }
    // What the writes drew, of every kind: the bootstrap an admin, a
    // credential and a binding, each issue those of its replacement and an
    // operation, and an audit event per write (two of the restore's: the
    // restoration and the key rotation, and one drawn for a flagged-use
    // event, unused when the key is not flagged); the reads nothing.
    let mut expected = vec![0; IdKind::ALL.len()];
    for (kind, count) in [
        (IdKind::AuditEvent, 6),
        (IdKind::AdminIdentity, 3),
        (IdKind::AdminCredential, 3),
        (IdKind::AdminRoleBinding, 3),
        (IdKind::AdministrativeOperation, 2),
    ] {
        expected[IdKind::ALL.iter().position(|each| *each == kind).unwrap()] = count;
    }
    assert_eq!(
        counter.drawn(),
        IdKind::ALL.into_iter().zip(expected).collect::<Vec<_>>()
    );
    server.stop().await;
    db.drop([pool]).await;
}

/// A challenge revoked before any consume is `revoked`, and its restore
/// is `not_restorable` (lead ruling (h)).
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_unconsumed_revoked_challenge_is_revoked() {
    let (db, pool) = migrated().await;
    let dir = TempDir::new();
    let clock = TestClock::new();
    let server = serve(&dir, "a.sock", &pool, &clock, 1).await;
    let t0 = UNIX_EPOCH + T0;
    bootstrap(&server).await;
    let (operation_id, challenge) = issue(&server, 2).await;
    revoke_operation(&pool, &operation_id, t0).await;
    let revoked = status_reply(
        t0,
        &state_and(
            1,
            &SEED,
            &[
                ("operation_state", json!("revoked")),
                ("expires_at", json!(micros_of(t0 + TTL))),
            ],
        ),
    );
    assert_eq!(
        server
            .call(status_request(Some(&operation_id), None, None))
            .await,
        revoked
    );
    assert_eq!(
        server
            .call(signed("restore", &operation_id, &sign(&SEED, &challenge)))
            .await,
        error("not_restorable")
    );
    assert_eq!(
        server
            .call(status_request(Some(&operation_id), None, None))
            .await,
        revoked
    );
    server.stop().await;
    db.drop([pool]).await;
}

/// A recovery state row whose `bootstrap_closed` is false (written by raw
/// SQL past its trigger) is reported, but an operation asked against it,
/// known or not, is `server_error` (F10).
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_unclosed_recovery_state_is_reported_and_its_challenges_are_not() {
    let (db, pool) = migrated().await;
    let dir = TempDir::new();
    let clock = TestClock::new();
    let server = serve(&dir, "a.sock", &pool, &clock, 1).await;
    let t0 = UNIX_EPOCH + T0;
    bootstrap(&server).await;
    let (operation_id, _) = issue(&server, 2).await;
    sqlx::raw_sql(
        "BEGIN; \
         SET CONSTRAINTS ALL IMMEDIATE; \
         ALTER TABLE recovery_state DISABLE TRIGGER recovery_state_set_once; \
         UPDATE recovery_state SET bootstrap_closed = false, revision = revision + 1; \
         ALTER TABLE recovery_state ENABLE ALWAYS TRIGGER recovery_state_set_once; \
         COMMIT",
    )
    .execute(&pool)
    .await
    .unwrap();
    let reply = server.call(status_request(None, Some(1), None)).await;
    assert_eq!(reply["instance_id"], INSTANCE, "{reply}");
    assert_eq!(reply["recovery_key_epoch"], 1, "{reply}");
    assert_eq!(reply["enrolled_state"], "enabled", "{reply}");
    assert_eq!(reply["server_time"], micros_of(t0), "{reply}");
    for id in [operation_id.as_str(), "oper_unknown"] {
        assert_eq!(
            server.call(status_request(Some(id), Some(1), None)).await,
            error("server_error"),
            "{id}"
        );
    }
    server.stop().await;
    db.drop([pool]).await;
}

/// With the recovery state row gone (deleted by raw SQL past its
/// trigger), a recovery challenge is `server_error` whatever its own
/// state, restored, revoked or issued; an ID that is no challenge is still
/// `not_found`, and `status` without an operation reports no state, only
/// the policy row's instance ID, which the deletion left.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_missing_recovery_state_leaves_no_challenge_state() {
    let (db, pool) = migrated().await;
    let dir = TempDir::new();
    let clock = TestClock::new();
    let server = serve(&dir, "a.sock", &pool, &clock, 1).await;
    let t0 = UNIX_EPOCH + T0;
    bootstrap(&server).await;
    let (revoked, _) = issue(&server, 2).await;
    let (restored, challenge) = issue(&server, 3).await;
    revoke_operation(&pool, &revoked, t0).await;
    let reply = server
        .call(signed("restore", &restored, &sign(&SEED, &challenge)))
        .await;
    assert_eq!(reply["recovery_key_epoch"], 2, "{reply}");
    let (issued, _) = issue_with(&server, 4, &public_key(&THIRD_SEED), ANCHOR).await;
    for (id, state) in [
        (&revoked, "revoked"),
        (&restored, "restored"),
        (&issued, "issued"),
    ] {
        let reply = server.call(status_request(Some(id), None, None)).await;
        assert_eq!(reply["operation_state"], state, "{reply}");
    }
    sqlx::raw_sql(
        "BEGIN; \
         ALTER TABLE recovery_state DISABLE TRIGGER recovery_state_no_delete; \
         DELETE FROM recovery_state; \
         ALTER TABLE recovery_state ENABLE ALWAYS TRIGGER recovery_state_no_delete; \
         COMMIT",
    )
    .execute(&pool)
    .await
    .unwrap();
    for id in [&revoked, &restored, &issued] {
        assert_eq!(
            server.call(status_request(Some(id), None, None)).await,
            error("server_error"),
            "{id}"
        );
    }
    assert_eq!(
        server
            .call(status_request(Some("oper_unknown"), None, None))
            .await,
        status_reply(
            t0,
            &[
                ("instance_id", json!(INSTANCE)),
                ("operation_state", json!("not_found")),
            ]
        )
    );
    assert_eq!(
        server.call(status_request(None, None, None)).await,
        status_reply(t0, &[("instance_id", json!(INSTANCE))])
    );
    server.stop().await;
    db.drop([pool]).await;
}

/// An operation of another kind consumed at a restoration's `consumed_at`
/// (written by raw SQL) is `not_found`, and the read's kind gate leaves it
/// no count or page: [`revoked_by_restoration`] finds none for it, and
/// finds the restoration's own.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_consumed_operation_of_another_kind_is_not_found() {
    let (db, pool) = migrated().await;
    let dir = TempDir::new();
    let clock = TestClock::new();
    let server = serve(&dir, "a.sock", &pool, &clock, 1).await;
    let t0 = UNIX_EPOCH + T0;
    bootstrap(&server).await;
    let (restored, challenge) = issue(&server, 2).await;
    let reply = server
        .call(signed("restore", &restored, &sign(&SEED, &challenge)))
        .await;
    assert_eq!(reply["revoked_credential_count"], 1, "{reply}");
    insert_operation(
        &pool,
        "oper_approval",
        "approve",
        "adm_approver",
        Some(&restored),
        None,
        &json!({}),
        "approved",
    )
    .await;
    let done = sqlx::query(
        "UPDATE administrative_operation SET revision = revision + 1, consumed_at = \
         (SELECT consumed_at FROM administrative_operation WHERE id = $2) WHERE id = $1",
    )
    .bind("oper_approval")
    .bind(&restored)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(done.rows_affected(), 1);
    assert_eq!(
        server
            .call(status_request(Some("oper_approval"), None, None))
            .await,
        status_reply(
            t0,
            &state_and(2, &NEW_SEED, &[("operation_state", json!("not_found"))])
        )
    );
    let mut transaction = pool.begin().await.unwrap();
    assert!(matches!(
        revoked_by_restoration(&mut transaction, "oper_approval").await,
        Err(StatusError::Inconsistent)
    ));
    let page = revoked_by_restoration(&mut transaction, &restored)
        .await
        .unwrap();
    assert_eq!(
        (page.count, page.ids),
        (1, ids(1, IdKind::AdminCredential, 1))
    );
    transaction.rollback().await.unwrap();
    server.stop().await;
    db.drop([pool]).await;
}

/// Whether a `status` reply matches the bootstrap `request` that the
/// client sent (lead ruling (b)): the instance, the recovery key, an
/// enrolled mTLS key and the SHA-256 of the trust anchor reference sent.
fn matches_bootstrap(reply: &Value, request: &Value) -> bool {
    reply["instance_id"] == request["instance_id"]
        && reply["recovery_key_algorithm"] == request["recovery_key_algorithm"]
        && reply["recovery_public_key"] == request["recovery_public_key"]
        && !reply["enrolled_state"].is_null()
        && reply["enrolled_state"] != "not_found"
        && reply["enrolled_trust_anchor_sha256"]
            == json!(sha256_hex(request["trust_anchor_ref"].as_str().unwrap()))
}

/// The bootstrap reconcile by the `credential_spki` sent: nothing before
/// it; after it the instance, the recovery key, the enrolled key and the
/// digest of the exact `trust_anchor_ref` match the request sent, and not
/// a request with another recovery key, another anchor or another mTLS
/// key; a credential disabled but not revoked is `disabled`; after a
/// restore the old key is `revoked` and still found, and the
/// replacement's digest is of its own anchor's UTF-8 bytes.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn status_reconciles_a_bootstrap() {
    let (db, pool) = migrated().await;
    let dir = TempDir::new();
    let clock = TestClock::new();
    let server = serve(&dir, "a.sock", &pool, &clock, 1).await;
    let t0 = UNIX_EPOCH + T0;
    let request = bootstrap_request(1, &public_key(&SEED));

    let before = server.call(status_request(None, Some(1), None)).await;
    assert_eq!(
        before,
        status_reply(t0, &[("enrolled_state", json!("not_found"))])
    );
    assert!(!matches_bootstrap(&before, &request));

    bootstrap(&server).await;
    let after = server.call(status_request(None, Some(1), None)).await;
    let enrolled = |state: &str| {
        status_reply(
            t0,
            &state_and(
                1,
                &SEED,
                &[
                    ("enrolled_state", json!(state)),
                    (
                        "enrolled_admin_id",
                        json!(ids(1, IdKind::AdminIdentity, 1)[0]),
                    ),
                    (
                        "enrolled_credential_id",
                        json!(ids(1, IdKind::AdminCredential, 1)[0]),
                    ),
                    ("enrolled_trust_anchor_sha256", json!(sha256_hex(ANCHOR))),
                ],
            ),
        )
    };
    assert_eq!(after, enrolled("enabled"));
    assert!(matches_bootstrap(&after, &request));
    let mut other_key = request.clone();
    other_key["recovery_public_key"] = json!(hex(&public_key(&THIRD_SEED)));
    assert!(!matches_bootstrap(&after, &other_key));
    let mut other_anchor = request.clone();
    other_anchor["trust_anchor_ref"] = json!("deployment/other-ca");
    assert!(!matches_bootstrap(&after, &other_anchor));
    // A credential of the operator disabled but not revoked, written by
    // other means: `disabled`, with its own anchor's digest.
    sqlx::query(
        "INSERT INTO admin_credential \
         (id, admin_id, public_identity, key_algorithm, trust_anchor_ref, status) \
         VALUES ('cred_disabled', $1, $2, 'ed25519', 'deployment/disabled', 'disabled')",
    )
    .bind(ids(1, IdKind::AdminIdentity, 1).remove(0))
    .bind(identity_of(5))
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        server.call(status_request(None, Some(5), None)).await,
        status_reply(
            t0,
            &state_and(
                1,
                &SEED,
                &[
                    ("enrolled_state", json!("disabled")),
                    (
                        "enrolled_admin_id",
                        json!(ids(1, IdKind::AdminIdentity, 1)[0])
                    ),
                    ("enrolled_credential_id", json!("cred_disabled")),
                    (
                        "enrolled_trust_anchor_sha256",
                        json!(sha256_hex("deployment/disabled"))
                    ),
                ],
            ),
        )
    );
    let not_enrolled = server.call(status_request(None, Some(9), None)).await;
    assert_eq!(not_enrolled["enrolled_state"], "not_found");
    assert!(!matches_bootstrap(
        &not_enrolled,
        &bootstrap_request(9, &public_key(&SEED))
    ));

    // After a restore whose replacement has a non-ASCII anchor.
    let anchor = "deployment/caf\u{e9}-ca";
    let (operation_id, challenge) = issue_with(&server, 2, &public_key(&NEW_SEED), anchor).await;
    let reply = server
        .call(signed("restore", &operation_id, &sign(&SEED, &challenge)))
        .await;
    assert_eq!(reply["recovery_key_epoch"], 2, "{reply}");
    let old = server.call(status_request(None, Some(1), None)).await;
    assert_eq!(old["enrolled_state"], "revoked", "{old}");
    assert_eq!(
        old["enrolled_trust_anchor_sha256"],
        json!(sha256_hex(ANCHOR))
    );
    // The old instance key is gone: the bootstrap no longer matches.
    assert!(!matches_bootstrap(&old, &request));
    let new = server.call(status_request(None, Some(2), None)).await;
    let plan = plan_of(&challenge);
    assert_eq!(new["enrolled_state"], "enabled", "{new}");
    assert_eq!(new["enrolled_admin_id"], plan["admin_id"]);
    assert_eq!(new["enrolled_credential_id"], plan["credential_id"]);
    assert_eq!(
        new["enrolled_trust_anchor_sha256"],
        json!(hex(&Sha256::digest("deployment/caf\u{e9}-ca".as_bytes())))
    );
    assert_ne!(
        new["enrolled_trust_anchor_sha256"],
        json!(sha256_hex("deployment/caf\\u00e9-ca"))
    );
    server.stop().await;
    db.drop([pool]).await;
}

/// The instance ID of the golden `status_policy_only` reply of the wire
/// fixture.
const POLICY_INSTANCE: &str = "019a9f3c-5b2e-7c41-9d8e-0000000c1001";

/// The deployment-local transport's wire fixture, read at run time.
fn wire_fixture() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../tests/conformance/fixtures/_wire/local_transport.v1.json");
    let text = fs::read_to_string(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

/// The `line` of the case `name` of the fixture's list `cases`.
fn golden_line(fixture: &Value, cases: &str, name: &str) -> String {
    fixture[cases]
        .as_array()
        .unwrap_or_else(|| panic!("no list {cases}"))
        .iter()
        .find(|case| case["case"] == name)
        .and_then(|case| case["line"].as_str())
        .unwrap_or_else(|| panic!("no line of {cases} {name}"))
        .to_owned()
}

/// `status` before bootstrap (Q7, `docs/proposals/local-socket-binding.md`
/// section 6): on an empty database every state member is `null`; with
/// the policy row alone (inserted by raw SQL, the state a start of the
/// policy mirror leaves), `instance_id` is the row's and the recovery key
/// epoch, the revision and the key stay `null`, whatever is asked; the
/// golden `status_empty` line is then answered with the golden
/// `status_policy_only` line of the wire fixture, byte for byte. Every
/// read writes nothing and draws no ID ([`read`]).
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn status_reports_the_policy_rows_instance_before_bootstrap() {
    let (db, pool) = migrated().await;
    let dir = TempDir::new();
    let clock = TestClock::new();
    let counter = CountingIds::with_seed(1);
    let server = Server::bind(
        LocalTransport::new(
            pool.clone(),
            Arc::<TestClock>::clone(&clock),
            Arc::<CountingIds>::clone(&counter),
            None,
        )
        .with_settings(settings())
        .unwrap(),
        &dir.0.join("a.sock"),
    )
    .await;
    let t0 = UNIX_EPOCH + T0;
    let asked = [
        (status_request(None, None, None), vec![]),
        (
            status_request(None, Some(1), None),
            vec![("enrolled_state", json!("not_found"))],
        ),
        (
            status_request(Some("oper_unknown"), None, None),
            vec![("operation_state", json!("not_found"))],
        ),
    ];

    // An empty database: no instance.
    for (request, members) in &asked {
        assert_eq!(
            read(&server, &pool, &counter, request.clone()).await,
            status_reply(t0, members),
            "{request}"
        );
    }

    // The policy row alone: its instance, and no recovery state.
    sqlx::query("INSERT INTO instance_security_policy (instance_id) VALUES ($1)")
        .bind(POLICY_INSTANCE)
        .execute(&pool)
        .await
        .unwrap();
    for (request, members) in &asked {
        let mut members = members.clone();
        members.push(("instance_id", json!(POLICY_INSTANCE)));
        assert_eq!(
            read(&server, &pool, &counter, request.clone()).await,
            status_reply(t0, &members),
            "{request}"
        );
    }

    // The golden lines, byte for byte.
    let fixture = wire_fixture();
    assert_eq!(fixture["exchange"]["now_micros"], json!(micros_of(t0)));
    let request = golden_line(&fixture, "golden_requests", "status_empty");
    let reply = golden_line(&fixture, "golden_replies", "status_policy_only");
    let rows = snapshot(&pool).await;
    let received = server.raw(request.into_bytes()).await.unwrap();
    assert_eq!(String::from_utf8(received).unwrap(), reply);
    assert_eq!(snapshot(&pool).await, rows);
    server.stop().await;
    db.drop([pool]).await;
}

/// A bootstrap on the policy row the startup mirror created (a generated
/// `instance_id`, no recovery state): `status` reports that ID with the
/// other three state members `null`; a bootstrap of another instance ID
/// is `conflict`, writes nothing and leaves bootstrap open (`status`
/// unchanged, the key not enrolled); one of the reported ID commits and
/// adopts the row; `status` then reports the recovery state, which matches
/// that bootstrap (lead ruling (b)), and a repeat is `conflict`.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_bootstrap_of_the_reported_instance_commits_and_another_is_refused() {
    let (db, pool) = migrated().await;
    let dir = TempDir::new();
    let clock = TestClock::new();
    let t0 = UNIX_EPOCH + T0;
    let mirrored = registry::mirror::sync(
        &pool,
        &registry::mirror::Deployment {
            single_actor_mode: false,
            sink: registry::mirror::MirroredSink::Absent,
        },
        &SequentialIds::with_seed(9),
        t0,
        Duration::from_secs(10),
    )
    .await
    .unwrap();
    assert!(mirrored.created);
    let instance_id = mirrored.instance_id;
    assert_ne!(instance_id, INSTANCE);
    let server = serve(&dir, "a.sock", &pool, &clock, 1).await;
    let open = status_reply(
        t0,
        &[
            ("instance_id", json!(instance_id)),
            ("enrolled_state", json!("not_found")),
        ],
    );
    assert_eq!(server.call(status_request(None, Some(1), None)).await, open);

    // Another instance ID: refused, nothing written, bootstrap still open.
    let other = bootstrap_request(1, &public_key(&SEED));
    let rows = snapshot(&pool).await;
    assert_eq!(server.call(other.clone()).await, error("conflict"));
    assert_eq!(snapshot(&pool).await, rows);
    let still = server.call(status_request(None, Some(1), None)).await;
    assert_eq!(still, open);
    assert!(!matches_bootstrap(&still, &other));

    // The reported ID: committed, the row adopted.
    let mut adopting = other.clone();
    adopting["instance_id"] = json!(instance_id);
    let reply = server.call(adopting.clone()).await;
    assert_eq!(reply["instance_id"], json!(instance_id), "{reply}");
    assert_eq!(reply["recovery_key_epoch"], 1, "{reply}");
    let after = server.call(status_request(None, Some(1), None)).await;
    assert_eq!(
        after,
        status_reply(
            t0,
            &[
                ("instance_id", json!(instance_id)),
                ("recovery_key_epoch", json!(1)),
                ("recovery_state_revision", json!(1)),
                ("recovery_key_algorithm", json!("ed25519")),
                ("recovery_public_key", json!(hex(&public_key(&SEED)))),
                (
                    "recovery_key_identity",
                    json!(registry::recovery_key_identity(
                        registry::RecoveryKeyAlgorithm::Ed25519,
                        &public_key(&SEED)
                    )),
                ),
                ("enrolled_state", json!("enabled")),
                // The refused bootstrap drew the first IDs and wrote
                // nothing: these are the ones the reply names.
                ("enrolled_admin_id", reply["admin_id"].clone()),
                ("enrolled_credential_id", reply["credential_id"].clone()),
                ("enrolled_trust_anchor_sha256", json!(sha256_hex(ANCHOR))),
            ],
        )
    );
    assert!(reply["admin_id"].is_string(), "{reply}");
    assert!(matches_bootstrap(&after, &adopting));
    assert!(!matches_bootstrap(&after, &other));
    let stored: Vec<String> =
        sqlx::query_scalar("SELECT instance_id FROM instance_security_policy")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(stored, [instance_id]);
    assert_eq!(server.call(adopting).await, error("conflict"));
    // The mirror's `create` and the bootstrap's event.
    assert_eq!(
        verify(&pool).await,
        ChainVerdict::Intact { last_sequence: 2 }
    );
    server.stop().await;
    db.drop([pool]).await;
}

/// Walks the revoked credentials of the restored `operation_id` with
/// `status`, from `held` (the restore reply's list, or nothing): every
/// page has the same `count`, exactly `min(page, count - held)` IDs, in
/// byte order and after the `revoked_after` sent. Returns every ID.
async fn walk(
    server: &Server,
    operation_id: &str,
    count: usize,
    mut held: Vec<String>,
) -> Vec<String> {
    let mut pages = 0;
    while held.len() < count || pages == 0 {
        let after = held.last().cloned();
        let reply = server
            .call(status_request(Some(operation_id), None, after.as_deref()))
            .await;
        assert_eq!(reply["operation_state"], "restored", "{reply}");
        assert_eq!(reply["revoked_credential_count"], count, "{reply}");
        let page = ids_of(&reply["revoked_credential_ids"]);
        assert_eq!(page.len(), PAGE.min(count - held.len()));
        assert!(page.windows(2).all(|pair| pair[0] < pair[1]));
        if let (Some(after), Some(first)) = (&after, page.first()) {
            assert!(first > after, "{first} after {after}");
        }
        held.extend(page);
        pages += 1;
    }
    held
}

/// Restores revoking 999, 1000, 1001 and 2001 credentials, the clock
/// advanced between them (F5): each restore reply has the exact count and
/// the first `min(count, 1000)` IDs in byte order (upper case before lower
/// case), and the `status` pages after it join to exactly that
/// restoration's set, without repeats, and so does a walk from `status`
/// alone; past the last ID a page is empty.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_restore_reply_and_status_page_the_revoked_credentials() {
    let (db, pool) = migrated().await;
    let dir = TempDir::new();
    let clock = TestClock::new();
    let server = serve(&dir, "a.sock", &pool, &clock, 1).await;
    bootstrap(&server).await;
    let seeds = [SEED, [0x61; 32], [0x62; 32], [0x63; 32], [0x64; 32]];
    let mut restorations: Vec<String> = Vec::new();
    for (round, count) in [999_usize, 1000, 1001, 2001].into_iter().enumerate() {
        clock.advance(Duration::from_secs(1));
        let mut expected: Vec<String> =
            sqlx::query_scalar("SELECT id FROM admin_credential WHERE revoked_at IS NULL")
                .fetch_all(&pool)
                .await
                .unwrap();
        assert_eq!(expected.len(), 1);
        let extra = count - 1;
        expected.extend(insert_credentials(&pool, &format!("cred_{round}a"), extra / 2).await);
        expected
            .extend(insert_credentials(&pool, &format!("cred_{round}B"), extra - extra / 2).await);
        expected.sort_unstable();
        assert_eq!(expected.len(), count);
        let credential = u8::try_from(round + 2).unwrap();
        let (operation_id, challenge) =
            issue_with(&server, credential, &public_key(&seeds[round + 1]), ANCHOR).await;
        let reply = server
            .call(signed(
                "restore",
                &operation_id,
                &sign(&seeds[round], &challenge),
            ))
            .await;
        assert_eq!(reply["revoked_credential_count"], count, "round {round}");
        let first = ids_of(&reply["revoked_credential_ids"]);
        assert_eq!(first, expected[..count.min(PAGE)], "round {round}");
        assert_eq!(
            walk(&server, &operation_id, count, first).await,
            expected,
            "round {round}"
        );
        assert_eq!(
            walk(&server, &operation_id, count, Vec::new()).await,
            expected,
            "round {round}"
        );
        let past = server
            .call(status_request(
                Some(&operation_id),
                None,
                expected.last().map(String::as_str),
            ))
            .await;
        assert_eq!(past["revoked_credential_count"], count);
        assert_eq!(past["revoked_credential_ids"], json!([]));
        restorations.push(operation_id);
    }
    // Earlier restorations still list only their own credentials.
    let first = server
        .call(status_request(Some(&restorations[0]), None, None))
        .await;
    assert_eq!(first["revoked_credential_count"], 999, "{first}");
    server.stop().await;
    db.drop([pool]).await;
}

/// The documented tie (lead ruling (a)), with a clock that never moves: a
/// credential revoked at the restore's own microsecond before it is
/// counted and listed by the restore reply and by `status`, which take
/// them from the same predicate, not from the restore's revoke; one
/// revoked at that microsecond between two `status` pages raises the count
/// on the second page, and a walk restarted from `status` alone lists it.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_tie_at_the_restores_microsecond_is_listed() {
    let (db, pool) = migrated().await;
    let dir = TempDir::new();
    let clock = TestClock::new();
    let server = serve(&dir, "a.sock", &pool, &clock, 1).await;
    let t0 = UNIX_EPOCH + T0;
    bootstrap(&server).await;
    let mut expected = insert_credentials(&pool, "cred_b", PAGE).await;
    expected.push(ids(1, IdKind::AdminCredential, 1).remove(0));
    let early = insert_credentials(&pool, "cred_!early", 1).await.remove(0);
    revoke_credential_at(&pool, &early, t0).await;
    expected.push(early.clone());
    expected.sort_unstable();
    assert_eq!(expected[0], early);

    let (operation_id, challenge) = issue(&server, 2).await;
    let reply = server
        .call(signed("restore", &operation_id, &sign(&SEED, &challenge)))
        .await;
    assert_eq!(reply["revoked_credential_count"], PAGE + 2, "{reply}");
    assert_eq!(ids_of(&reply["revoked_credential_ids"]), expected[..PAGE]);

    let first = server
        .call(status_request(Some(&operation_id), None, None))
        .await;
    assert_eq!(first["revoked_credential_count"], PAGE + 2);
    assert_eq!(ids_of(&first["revoked_credential_ids"]), expected[..PAGE]);
    // Revoked at the same microsecond between two pages.
    let late = insert_credentials(&pool, "cred_~late", 1).await.remove(0);
    revoke_credential_at(&pool, &late, t0).await;
    let second = server
        .call(status_request(
            Some(&operation_id),
            None,
            Some(&expected[PAGE - 1]),
        ))
        .await;
    assert_eq!(second["revoked_credential_count"], PAGE + 3, "{second}");
    expected.push(late);
    assert_eq!(ids_of(&second["revoked_credential_ids"]), expected[PAGE..]);
    // The count changed: the walk restarts from `status` alone.
    assert_eq!(
        walk(&server, &operation_id, PAGE + 3, Vec::new()).await,
        expected
    );
    server.stop().await;
    db.drop([pool]).await;
}

/// The barrier (F6): `status` waits for a restore that holds the recovery
/// state (here blocked at its audit append, from another transport), and
/// sees `issued` once that restore is rolled back (cancelled), then
/// `restored` once the next one commits.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn status_waits_at_the_barrier_for_a_restore() {
    let (db, pool) = migrated().await;
    let dir = TempDir::new();
    let clock = TestClock::new();
    let writer = Arc::new(serve(&dir, "a.sock", &pool, &clock, 1).await);
    let reader = Arc::new(serve(&dir, "b.sock", &pool, &clock, 2).await);
    bootstrap(&writer).await;
    let (operation_id, challenge) = issue(&writer, 2).await;
    let restore = signed("restore", &operation_id, &sign(&SEED, &challenge));
    let status = status_request(Some(&operation_id), None, None);
    let mut holder = holder(&pool).await;

    for commit in [false, true] {
        let mut head = holder.begin().await.unwrap();
        sqlx::query("SELECT FROM audit_chain_head FOR UPDATE")
            .execute(&mut *head)
            .await
            .unwrap();
        let restored = spawn_call(&writer, restore.clone());
        until_lock_waits(&pool, 1).await;
        let read = spawn_call(&reader, status.clone());
        until_lock_waits(&pool, 2).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!read.is_finished(), "the status did not wait");
        if commit {
            head.commit().await.unwrap();
            let restored = restored.await.unwrap();
            assert_eq!(restored["recovery_key_epoch"], 2, "{restored}");
            let read = read.await.unwrap();
            assert_eq!(read["operation_state"], "restored", "{read}");
            assert_eq!(read["revoked_credential_count"], 1, "{read}");
        } else {
            let cancelled: Vec<bool> = sqlx::query_scalar(
                "SELECT pg_cancel_backend(pid) FROM pg_stat_activity \
                 WHERE wait_event_type = 'Lock' AND datname = current_database() \
                 AND query LIKE '%audit_chain_head%'",
            )
            .fetch_all(&pool)
            .await
            .unwrap();
            assert_eq!(cancelled, [true]);
            assert_eq!(restored.await.unwrap(), error("auth_unavailable"));
            let read = read.await.unwrap();
            assert_eq!(read["operation_state"], "issued", "{read}");
            head.rollback().await.unwrap();
        }
    }
    holder.close().await.unwrap();
    stop_shared(writer).await;
    stop_shared(reader).await;
    db.drop([pool]).await;
}

/// No cycle (F2): with the recovery state held elsewhere, a restore waits
/// at its step 2 holding every credential's lock, and a `status` for one
/// of those credentials waits at the barrier; on release all end, none
/// with a deadlock.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn status_and_a_waiting_restore_do_not_deadlock() {
    let (db, pool) = migrated().await;
    let dir = TempDir::new();
    let clock = TestClock::new();
    let writer = Arc::new(serve(&dir, "a.sock", &pool, &clock, 1).await);
    let reader = Arc::new(serve(&dir, "b.sock", &pool, &clock, 2).await);
    bootstrap(&writer).await;
    let (operation_id, challenge) = issue(&writer, 2).await;
    let mut holder = holder(&pool).await;
    let mut state = holder.begin().await.unwrap();
    sqlx::query("SELECT FROM recovery_state FOR NO KEY UPDATE")
        .execute(&mut *state)
        .await
        .unwrap();
    let restored = spawn_call(
        &writer,
        signed("restore", &operation_id, &sign(&SEED, &challenge)),
    );
    until_lock_waits(&pool, 1).await;
    let read = spawn_call(&reader, status_request(Some(&operation_id), Some(1), None));
    until_lock_waits(&pool, 2).await;
    state.rollback().await.unwrap();
    let restored = restored.await.unwrap();
    assert_eq!(restored["recovery_key_epoch"], 2, "{restored}");
    let read = read.await.unwrap();
    assert!(
        read["operation_state"] == "restored" || read["operation_state"] == "issued",
        "{read}"
    );
    holder.close().await.unwrap();
    stop_shared(writer).await;
    stop_shared(reader).await;
    db.drop([pool]).await;
}

/// No lock after the barrier (F2, (h)): with a credential's row held
/// `FOR NO KEY UPDATE` elsewhere and the recovery state free, a `status`
/// for that credential completes at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn status_takes_no_credential_lock() {
    let (db, pool) = migrated().await;
    let dir = TempDir::new();
    let clock = TestClock::new();
    let server = serve(&dir, "a.sock", &pool, &clock, 1).await;
    bootstrap(&server).await;
    let (operation_id, _) = issue(&server, 2).await;
    let mut holder = holder(&pool).await;
    let mut credential = holder.begin().await.unwrap();
    sqlx::query("SELECT FROM admin_credential WHERE public_identity = $1 FOR NO KEY UPDATE")
        .bind(identity_of(1))
        .execute(&mut *credential)
        .await
        .unwrap();
    let reply = tokio::time::timeout(
        Duration::from_secs(5),
        server.call(status_request(Some(&operation_id), Some(1), None)),
    )
    .await
    .expect("the status waited for the credential's lock");
    assert_eq!(reply["enrolled_state"], "enabled", "{reply}");
    assert_eq!(reply["operation_state"], "issued", "{reply}");
    credential.rollback().await.unwrap();
    holder.close().await.unwrap();
    server.stop().await;
    db.drop([pool]).await;
}

/// `server_time` is read after the barrier (F3): a `status` held at the
/// barrier while the clock moves past `settles_at` reports the moved time
/// and `expired`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn server_time_is_read_after_the_barrier() {
    let (db, pool) = migrated().await;
    let dir = TempDir::new();
    let clock = TestClock::new();
    let server = Arc::new(serve(&dir, "a.sock", &pool, &clock, 1).await);
    let t0 = UNIX_EPOCH + T0;
    bootstrap(&server).await;
    let (operation_id, _) = issue(&server, 2).await;
    let mut holder = holder(&pool).await;
    let mut state = holder.begin().await.unwrap();
    sqlx::query("SELECT FROM recovery_state FOR NO KEY UPDATE")
        .execute(&mut *state)
        .await
        .unwrap();
    let read = spawn_call(&server, status_request(Some(&operation_id), None, None));
    until_lock_waits(&pool, 1).await;
    clock.advance(TTL + SETTLE);
    state.rollback().await.unwrap();
    assert_eq!(
        read.await.unwrap(),
        status_reply(
            t0 + TTL + SETTLE,
            &state_and(
                1,
                &SEED,
                &[
                    ("operation_state", json!("expired")),
                    ("expires_at", json!(micros_of(t0 + TTL))),
                ],
            ),
        )
    );
    holder.close().await.unwrap();
    stop_shared(server).await;
    db.drop([pool]).await;
}

/// A clock that, once armed, blocks its next read until the test releases
/// it: a `status` is then held between its barrier and its statement.
struct HeldClock {
    time: SystemTime,
    hold: Mutex<Option<(std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>)>>,
}

impl Clock for HeldClock {
    fn now(&self) -> SystemTime {
        let held = self.hold.lock().unwrap().take();
        if let Some((entered, release)) = held {
            entered.send(()).unwrap();
            // Off the runtime's worker, whose other tasks must go on.
            tokio::task::block_in_place(|| release.recv().unwrap());
        }
        self.time
    }
}

/// The barrier's lock is released before the read (the savepoint is
/// rolled back): while a `status` is held after the barrier, another
/// session locks the recovery state `NOWAIT`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_barrier_is_released_before_the_read() {
    let (db, pool) = migrated().await;
    let dir = TempDir::new();
    let clock = Arc::new(HeldClock {
        time: UNIX_EPOCH + T0,
        hold: Mutex::new(None),
    });
    let transport = LocalTransport::new(
        pool.clone(),
        Arc::clone(&clock) as Arc<dyn Clock + Send>,
        Arc::new(SequentialIds::with_seed(1)),
        None,
    )
    .with_settings(settings())
    .unwrap();
    let server = Arc::new(Server::bind(transport, &dir.socket()).await);
    bootstrap(&server).await;
    let mut holder = holder(&pool).await;
    let (entered, entered_here) = std::sync::mpsc::channel();
    let (release_here, release) = std::sync::mpsc::channel();
    *clock.hold.lock().unwrap() = Some((entered, release));
    let read = spawn_call(&server, status_request(None, Some(1), None));
    tokio::task::spawn_blocking(move || entered_here.recv_timeout(Duration::from_secs(10)))
        .await
        .unwrap()
        .expect("the status never read the clock");
    let mut state = holder.begin().await.unwrap();
    let locked = sqlx::query("SELECT FROM recovery_state FOR UPDATE NOWAIT")
        .execute(&mut *state)
        .await;
    state.rollback().await.unwrap();
    release_here.send(()).unwrap();
    let read = read.await.unwrap();
    locked.expect("the barrier's lock was still held after the barrier");
    assert_eq!(read["enrolled_state"], "enabled", "{read}");
    holder.close().await.unwrap();
    stop_shared(server).await;
    db.drop([pool]).await;
}

/// The refusals of a `status` request, before the store: a missing,
/// mistyped or extra member, `revoked_after` without `operation_id`, a NUL
/// in an ID, and a `credential_spki` that is not lowercase hexadecimal of
/// one DER `SubjectPublicKeyInfo`; a valid request reaches the
/// (unreachable) store, `auth_unavailable`.
#[tokio::test]
async fn status_requests_are_checked_before_the_store() {
    let dir = TempDir::new();
    let server = Server::bind(
        transport(&unreachable_pool(), TestClock::new(), 1, None),
        &dir.socket(),
    )
    .await;
    for request in [
        status_request(None, None, None),
        status_request(Some("oper_1"), Some(1), Some("cred_1")),
        status_request(Some(""), None, Some("")),
    ] {
        assert_eq!(
            server.call(request.clone()).await,
            error("auth_unavailable"),
            "{request}"
        );
    }
    let mut refused = vec![
        status_request(None, None, Some("cred_1")),
        status_request(Some("oper\u{0}1"), None, None),
        status_request(Some("oper_1"), None, Some("cred\u{0}1")),
        json!({"op": "status", "operation_id": null, "credential_spki": null}),
        json!({"op": "status", "operation_id": null, "credential_spki": null, "revoked_after": null, "now": 1}),
        json!({"op": "status", "operation_id": 1, "credential_spki": null, "revoked_after": null}),
    ];
    for spki in [
        "zz",
        "0",
        "00",
        &spki(1).to_uppercase(),
        &format!("{}00", spki(1)),
    ] {
        refused.push(json!({
            "op": "status", "operation_id": null, "credential_spki": spki, "revoked_after": null,
        }));
    }
    for request in refused {
        assert_eq!(
            server.call(request.clone()).await,
            error("invalid_request"),
            "{request}"
        );
    }
    server.stop().await;
}
