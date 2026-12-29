//! The service's real deployment-local transport
//! (`skyoauth_service::local_transport`, [`LocalTransport`]) served on a
//! Unix socket in a private directory, on a test's database, for the A32
//! tests over that socket (`security::a32_local`, with the library's
//! client, and the `security::a32_binary*` modules, with the built
//! `skyoauth-operator`, through `security::binary_local_fixture`) and the
//! A48 chain with the built operator (`security::a48_chain`, which runs the
//! binary's `status` and `bootstrap` at [`Server::path`]); a helper module of
//! the `pg` target, not a scenario (no test, no name matching `a\d\d_`).
//!
//! **A copy, not a move.** [`TestClock`], [`TempDir`], [`Server`] (but its
//! `counted` client) and [`call`] are copied from the socket-server fixture
//! of `harness::local_client_round_trip`, which keeps its own: the two are
//! duplicates, and a fix to one belongs in the other. What differs here:
//! the directory's name says `a32`, [`Server::connector`] gives the checked
//! connector itself, so a test can open a connection before it sends
//! anything on it, [`Server::start_with_seed`] takes the seed of the
//! transport's IDs (two transports on one database, as two replicas), and
//! [`Server::path`] and [`Server::service_uid`] give what the built
//! `skyoauth-operator`'s `--socket` and `--service-uid` name
//! (`security::binary_local_fixture`). The clock moves only by
//! [`TestClock::advance`]: `security::a32_binary_recovery` calls it to
//! reach a challenge's expiry, `security::a32_binary` and
//! `security::a32_binary_bootstrap` to keep two revocations a second
//! apart; `security::a32_local` never does.
//!
//! **Shared by the two.** The operator keys of fixed seeds ([`spki`]), the
//! recovery key of a seed ([`recovery_key`]), every admin role
//! ([`ROLES`]) and a raw exchange on the socket ([`exchange`], with its
//! timeouts [`RAW_WAIT`]).
//!
//! The transport binds as this process's UID in a fresh private directory
//! under the system's temporary directory (mode 0700, its symbolic links
//! resolved; a short path, well within `sun_path`), and the client is the
//! one a real caller uses, [`LocalClient::new`], which checks the socket
//! path before every connect: the socket of this process's UID with mode
//! 0600, the directories trusted as [`AncestorTrust::ServiceOrRoot`]. The
//! transport's IDs come from [`SequentialIds`] with seed 1 (another seed
//! by [`Server::start_with_seed`]), so two
//! transports on two databases that are sent the same requests in the same
//! order generate the same IDs. Every test stops the transport and joins
//! its task ([`Server::stop`]); nothing sleeps.

use std::{
    fs,
    io::{Read as _, Write as _},
    net::Shutdown,
    os::unix::fs::{DirBuilderExt as _, MetadataExt as _},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU32, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use ed25519_dalek::SigningKey;
use skyoauth_operator::{
    local::{
        AncestorTrust, CheckedSocketPath, Connector as _, LocalClient, SocketExpectations, Timeouts,
    },
    recovery::{RecoveryPublicKey, RecoverySigner as _, SoftwareSigner},
};
use skyoauth_service::{
    ids::test_support::SequentialIds,
    local_transport::LocalTransport,
    operation::Clock,
    persistence::{PgPool, registry::AdminRole},
};
use tokio::{sync::oneshot, task::JoinHandle};

/// The transport's clock at the start of every test.
pub(crate) const T0: Duration = Duration::from_secs(1_790_000_000);

/// The transport's clock: [`T0`], until a test moves it with
/// [`TestClock::advance`].
pub(crate) struct TestClock(Mutex<SystemTime>);

impl TestClock {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self(Mutex::new(UNIX_EPOCH + T0)))
    }

    /// Moves the clock forward by `by`.
    pub(crate) fn advance(&self, by: Duration) {
        *self.0.lock().unwrap() += by;
    }
}

impl Clock for TestClock {
    fn now(&self) -> SystemTime {
        *self.0.lock().unwrap()
    }
}

/// A fresh private directory under the system's temporary directory, its
/// symbolic links resolved, mode 0700, owned by this process's UID,
/// removed when dropped.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let path = fs::canonicalize(std::env::temp_dir())
            .unwrap()
            .join(format!(
                "skyoauth-a32-{}-{}",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::Relaxed)
            ));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The transport served on its own task at a socket in a private
/// directory, and what the client expects of that socket.
pub(crate) struct Server {
    path: PathBuf,
    expectations: SocketExpectations,
    shutdown: oneshot::Sender<()>,
    task: JoinHandle<()>,
    _dir: TempDir,
}

impl Server {
    /// Serves a transport on `pool` with `clock`, binding as this
    /// process's UID.
    pub(crate) async fn start(pool: &PgPool, clock: &Arc<TestClock>) -> Self {
        Self::start_with_seed(pool, clock, 1).await
    }

    /// [`Server::start`] whose transport's IDs carry `seed`, so two
    /// transports on one database (two replicas) never generate the same ID.
    pub(crate) async fn start_with_seed(pool: &PgPool, clock: &Arc<TestClock>, seed: u64) -> Self {
        let dir = TempDir::new();
        let transport = LocalTransport::new(
            pool.clone(),
            Arc::<TestClock>::clone(clock),
            Arc::new(SequentialIds::with_seed(seed)),
            None,
        );
        let listener = transport.bind(&dir.0.join("local.sock")).await.unwrap();
        let path = listener.path().to_path_buf();
        let expectations = SocketExpectations {
            owner_uid: fs::symlink_metadata(&dir.0).unwrap().uid(),
            ancestors: AncestorTrust::ServiceOrRoot,
        };
        let (shutdown, stopped) = oneshot::channel::<()>();
        let task = tokio::spawn(listener.serve(async move {
            let _ = stopped.await;
        }));
        Self {
            path,
            expectations,
            shutdown,
            task,
            _dir: dir,
        }
    }

    /// The client a real caller uses: the socket path checked before every
    /// connect.
    pub(crate) fn client(&self) -> LocalClient {
        LocalClient::new(&self.path, self.expectations, Timeouts::default())
    }

    /// The connector [`Server::client`] uses: the socket path checked
    /// before every connect.
    pub(crate) fn connector(&self) -> CheckedSocketPath {
        CheckedSocketPath::new(&self.path, self.expectations)
    }

    /// The socket's path, the built operator's `--socket`.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// The UID the socket is owned by: this process's, the service's, the
    /// built operator's `--service-uid`.
    pub(crate) fn service_uid(&self) -> u32 {
        self.expectations.owner_uid
    }

    /// Stops the transport and joins its task.
    pub(crate) async fn stop(self) {
        let _ = self.shutdown.send(());
        tokio::time::timeout(Duration::from_secs(30), self.task)
            .await
            .unwrap()
            .unwrap();
    }
}

/// Runs a blocking client call on this worker thread, handing its other
/// work to the runtime meanwhile (the server runs on it).
pub(crate) fn call<T>(f: impl FnOnce() -> T) -> T {
    tokio::task::block_in_place(f)
}

/// The DER prefix of an Ed25519 `SubjectPublicKeyInfo`.
pub(crate) const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// Every role: a revoked key authorizes none of them.
pub(crate) const ROLES: [AdminRole; 5] = [
    AdminRole::SecurityAdmin,
    AdminRole::TrustAdmin,
    AdminRole::ClientAdmin,
    AdminRole::ProviderAdmin,
    AdminRole::Auditor,
];

/// The read and write timeouts of a raw exchange on the socket.
pub(crate) const RAW_WAIT: Duration = Duration::from_secs(30);

/// The DER `SubjectPublicKeyInfo` of the operator key numbered `n`: the
/// Ed25519 public key of the seed of 32 bytes `n`, a valid point (keys no
/// TLS leaf holds).
pub(crate) fn spki(n: u8) -> Vec<u8> {
    let mut der = ED25519_SPKI_PREFIX.to_vec();
    der.extend_from_slice(SigningKey::from_bytes(&[n; 32]).verifying_key().as_bytes());
    der
}

/// The recovery public key of `seed`, as the workstation's signer reports
/// it.
pub(crate) fn recovery_key(seed: [u8; 32]) -> RecoveryPublicKey {
    let mut seed = seed;
    SoftwareSigner::from_seed(&mut seed).unwrap().public_key()
}

/// Writes `line` on a connection of its own to `server` (its socket path
/// checked), ends the write half and reads the reply to the end.
pub(crate) fn exchange(server: &Server, line: &[u8]) -> Vec<u8> {
    let mut stream = server.connector().connect().unwrap();
    stream.set_read_timeout(Some(RAW_WAIT)).unwrap();
    stream.set_write_timeout(Some(RAW_WAIT)).unwrap();
    stream.write_all(line).unwrap();
    stream.shutdown(Shutdown::Write).unwrap();
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply).unwrap();
    reply
}
