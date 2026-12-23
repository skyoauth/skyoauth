//! The service's real deployment-local transport
//! (`skyoauth_service::local_transport`, [`LocalTransport`]) served on a
//! Unix socket in a private directory, on a test's database, for the A32
//! tests over that socket (`security::a32_local`) and the A48 chain with
//! the built operator (`security::a48_chain`, which runs the binary's
//! `status` and `bootstrap` at [`Server::path`]); a helper module of the
//! `pg` target, not a scenario (no test, no name matching `a\d\d_`).
//!
//! **A copy, not a move.** [`TestClock`], [`TempDir`], [`Server`] (but its
//! `counted` client) and [`call`] are copied from the socket-server fixture
//! of `harness::local_client_round_trip`, which keeps its own: the two are
//! duplicates, and a fix to one belongs in the other. What differs here:
//! the clock does not move (no `advance`), the directory's name says
//! `a32`, and [`Server::connector`] gives the checked connector itself, so a
//! test can open a connection before it sends anything on it.
//!
//! The transport binds as this process's UID in a fresh private directory
//! under the system's temporary directory (mode 0700, its symbolic links
//! resolved; a short path, well within `sun_path`), and the client is the
//! one a real caller uses, [`LocalClient::new`], which checks the socket
//! path before every connect: the socket of this process's UID with mode
//! 0600, the directories trusted as [`AncestorTrust::ServiceOrRoot`]. The
//! transport's IDs come from [`SequentialIds`] with seed 1, so two
//! transports on two databases that are sent the same requests in the same
//! order generate the same IDs. Every test stops the transport and joins
//! its task ([`Server::stop`]); nothing sleeps.

use std::{
    fs,
    os::unix::fs::{DirBuilderExt as _, MetadataExt as _},
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU32, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use skyoauth_operator::local::{
    AncestorTrust, CheckedSocketPath, LocalClient, SocketExpectations, Timeouts,
};
use skyoauth_service::{
    ids::test_support::SequentialIds, local_transport::LocalTransport, operation::Clock,
    persistence::PgPool,
};
use tokio::{sync::oneshot, task::JoinHandle};

/// The transport's clock at the start of every test.
pub(crate) const T0: Duration = Duration::from_secs(1_790_000_000);

/// The transport's clock: [`T0`], fixed.
pub(crate) struct TestClock(Mutex<SystemTime>);

impl TestClock {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self(Mutex::new(UNIX_EPOCH + T0)))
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
        let dir = TempDir::new();
        let transport = LocalTransport::new(
            pool.clone(),
            Arc::<TestClock>::clone(clock),
            Arc::new(SequentialIds::with_seed(1)),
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

    /// The socket's path, the built operator's `--socket`
    /// (`security::a48_chain`).
    pub(crate) fn path(&self) -> &std::path::Path {
        &self.path
    }

    /// The UID the socket's directory belongs to, the built operator's
    /// `--service-uid` (`security::a48_chain`).
    pub(crate) fn owner_uid(&self) -> u32 {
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
