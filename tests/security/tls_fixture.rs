//! The real admin listener for the stages over mutual TLS
//! (`security::a22_tls`, `security::a22_tls_write_refusals`,
//! `security::a48_tls`, `security::a48_chain` and `security::a49_tls`;
//! docs/proposals/s7-admin-listener.md, 7.5 step 6):
//! a helper module of the `pg` target, not a scenario (no test, no name
//! matching `a\d\d_`). It names the service's types, which the client
//! harness `harness::admin_tls` does not.
//!
//! - [`ServedListener::start`] starts the listener as `main` does, through
//!   the public serve entry point of `skyoauth_service::admin_http`:
//!   [`AdminListener::from_lookup`] over a map of the `SKYOAUTH_ADMIN_*`
//!   variables (never the process environment), whose files it writes into
//!   a private directory from the TLS fixture's PEM text (the
//!   `server_localhost` chain and key; a trust anchors file naming the
//!   references a stage gives, each with a bundle file of fixture CAs,
//!   by default [`DEFAULT_BUNDLES`]: [`CLIENT_CA_REF`], the bundle of
//!   `client_ca`, and [`CLIENT_CA_2_REF`], that of `client_ca_2`), bound
//!   on `127.0.0.1:0`, serving
//!   `AdminState::new(pool, FixedClock)` (the wire tests' router clock;
//!   [`ServedListener::start_with_clock`] takes another) on
//!   a task of the test's runtime, on a pool of at least
//!   [`MIN_SERVED_CONNECTIONS`] connections. [`ServedListener::stop`] resolves the
//!   shutdown future and joins that task, which returns once the drain
//!   ends: no sleep.
//! - [`enroll`]: an operator whose credential is a given public identity
//!   under a given trust anchor reference, with a binding or none, through
//!   the registry's bare writers (`registry::test_support`), as the A22
//!   wire tests seed theirs. The anchored check (D5) compares the
//!   credential's `trust_anchor_ref` with the references the presented
//!   chain verified under, byte for byte, so a credential of a leaf under
//!   `client_ca` names [`CLIENT_CA_REF`] and one under `client_ca_2`
//!   [`CLIENT_CA_2_REF`].
//! - [`oneshot_router`]: the same router state driven with
//!   `tower::ServiceExt::oneshot` (`security::wire_fixture::get_with`), the
//!   answer a TLS exchange is compared with ([`same_answer_modulo_date`]).
//! - [`exchanges`]: requests over one connection of the blocking client of
//!   `harness::admin_tls`, on a blocking thread, the connection closed
//!   before it returns (used by `security::a22_tls` and
//!   `security::a49_tls`); [`exchanges_across`] runs a change between two of
//!   its batches with the connection still open (`security::a22_tls`).
//!
//! The server runs on the system clock (`AdminTls::new`), the client on
//! the fixture's: `harness::admin_tls` says why no stage outcome differs.

use std::{
    collections::HashMap,
    ffi::OsString,
    future::Future,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use axum::{Router, http::header};
use rustls::ClientConfig;
use serde_json::{Map, Value};
use skyoauth_service::{
    admin_http::{AdminListener, AdminState, admin_router},
    ids::IdGenerator,
    operation::Clock,
    persistence::{
        PgPool,
        registry::{
            self, AdminRole, NewAdminCredential, NewAdminIdentity, NewAdminRoleBinding, Status,
        },
    },
};
use tokio::{sync::oneshot, task::JoinHandle};

use super::wire_fixture::{Answer, FixedClock, at};
use crate::harness::admin_tls::{
    Fixture, HttpConnection, HttpError, IO_TIMEOUT, Request, TlsStream, open_tls,
};

/// The trust anchor reference of `client_ca`'s bundle (the reference the
/// A22 wire tests' credentials name).
pub(crate) const CLIENT_CA_REF: &str = "deployment/operator-ca";
/// The trust anchor reference of `client_ca_2`'s bundle.
pub(crate) const CLIENT_CA_2_REF: &str = "deployment/operator-ca-2";
/// The trust anchors of most stages: [`CLIENT_CA_REF`], the bundle of
/// `client_ca`, and [`CLIENT_CA_2_REF`], that of `client_ca_2`.
pub(crate) const DEFAULT_BUNDLES: &[(&str, &[&str])] = &[
    (CLIENT_CA_REF, &["client_ca"]),
    (CLIENT_CA_2_REF, &["client_ca_2"]),
];
/// The fewest connections the pool of the listener's state may hold: the
/// listener caps its requests in flight at the pool's size less 2 (at
/// least 1: `BoundAdminListener::serve` clamps it), and `main` refuses a
/// pool below its `ADMIN_MIN_POOL_SIZE`; a stage's pool keeps that floor.
pub(crate) const MIN_SERVED_CONNECTIONS: u32 = 3;

/// The admin listener's variables of the server with the TLS fixture's
/// server certificate and key and the trust anchors `bundles`, their files
/// written to `files`, on `127.0.0.1:0` (also the server binary's
/// environment: `security::a48_server_start`).
pub(crate) fn listener_variables(
    fixture: &Fixture,
    files: &PrivateDir,
    bundles: &[(&str, &[&str])],
) -> HashMap<&'static str, OsString> {
    let chain = format!(
        "{}{}",
        fixture.certificate_pem("server_localhost"),
        fixture.certificate_pem("server_ca")
    );
    let cert = files.file("server-chain.pem", &chain);
    let key = files.file(
        "server-key.pem",
        fixture.private_key_pem("server_localhost"),
    );
    let mut anchors = Map::new();
    for (index, (reference, cas)) in bundles.iter().enumerate() {
        let pem: String = cas.iter().map(|ca| fixture.certificate_pem(ca)).collect();
        let bundle = files.file(&format!("bundle-{index}.pem"), &pem);
        let previous = anchors.insert((*reference).to_owned(), Value::from(utf8(&bundle)));
        assert!(previous.is_none(), "the reference {reference} twice");
    }
    let anchors = files.file(
        "trust-anchors.json",
        &serde_json::to_string(&Value::Object(anchors)).unwrap(),
    );
    [
        ("SKYOAUTH_ADMIN_ADDR", OsString::from("127.0.0.1:0")),
        ("SKYOAUTH_ADMIN_TLS_CERT_FILE", cert.into_os_string()),
        ("SKYOAUTH_ADMIN_TLS_KEY_FILE", key.into_os_string()),
        (
            "SKYOAUTH_ADMIN_TRUST_ANCHORS_FILE",
            anchors.into_os_string(),
        ),
    ]
    .into_iter()
    .collect()
}

/// A directory only this process's user can enter, removed with what it
/// holds when dropped.
pub(crate) struct PrivateDir(PathBuf);

impl PrivateDir {
    pub(crate) fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "skyoauth-admin-tls-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder
            .create(&path)
            .unwrap_or_else(|err| panic!("the private directory {}: {err}", path.display()));
        Self(path)
    }

    /// The path of the entry `name` of the directory, which this creates
    /// nothing at: for a file another process writes.
    pub(crate) fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    /// Writes `text` into the file `name` of the directory: its path.
    pub(crate) fn file(&self, name: &str, text: &str) -> PathBuf {
        let path = self.path(name);
        std::fs::write(&path, text)
            .unwrap_or_else(|err| panic!("the file {}: {err}", path.display()));
        path
    }
}

impl Drop for PrivateDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn utf8(path: &Path) -> String {
    path.to_str().expect("a UTF-8 temporary path").to_owned()
}

/// The admin listener, started by [`ServedListener::start`] and serving
/// on a task of the test's runtime until [`ServedListener::stop`].
pub(crate) struct ServedListener {
    address: SocketAddr,
    stop: oneshot::Sender<()>,
    task: JoinHandle<()>,
    _files: PrivateDir,
}

impl ServedListener {
    /// Starts the admin listener of the TLS fixture's `server_localhost`
    /// (chain `server_localhost`, `server_ca`) whose trust anchors are
    /// `bundles`, each a reference and the fixture CA entries of its
    /// bundle file (in that order; [`DEFAULT_BUNDLES`] for most stages),
    /// on `127.0.0.1:0`, serving the admin router of `pool` at the wire
    /// tests' clock. `pool` must hold at least [`MIN_SERVED_CONNECTIONS`]
    /// connections.
    pub(crate) async fn start(pool: &PgPool, bundles: &[(&str, &[&str])]) -> Self {
        Self::start_with_ids(pool, bundles, None).await
    }

    /// [`ServedListener::start`] whose state generates the writes' IDs with
    /// `ids` when given (`AdminState::with_ids`; the state's own random IDs
    /// otherwise), so two stages that send the same writes get the same
    /// answers (`security::a22_tls_write_refusals`).
    pub(crate) async fn start_with_ids(
        pool: &PgPool,
        bundles: &[(&str, &[&str])],
        ids: Option<Arc<dyn IdGenerator>>,
    ) -> Self {
        Self::start_with(pool, bundles, ids, Arc::new(FixedClock)).await
    }

    /// [`ServedListener::start`] whose state reads `clock` instead of the
    /// wire tests' (`security::a48_tls`: a listener at an operation's
    /// expiry, on the same database).
    pub(crate) async fn start_with_clock(
        pool: &PgPool,
        bundles: &[(&str, &[&str])],
        clock: Arc<dyn Clock + Send>,
    ) -> Self {
        Self::start_with(pool, bundles, None, clock).await
    }

    async fn start_with(
        pool: &PgPool,
        bundles: &[(&str, &[&str])],
        ids: Option<Arc<dyn IdGenerator>>,
        clock: Arc<dyn Clock + Send>,
    ) -> Self {
        let connections = pool.options().get_max_connections();
        assert!(
            connections >= MIN_SERVED_CONNECTIONS,
            "the listener's pool has {connections} connections, fewer than {MIN_SERVED_CONNECTIONS}"
        );
        let fixture = Fixture::load();
        let files = PrivateDir::new();
        let variables = listener_variables(&fixture, &files, bundles);
        // It blocks (the files, the resolver): off the runtime's workers.
        let listener = tokio::task::spawn_blocking(move || {
            AdminListener::from_lookup(|variable| variables.get(variable).cloned())
        })
        .await
        .expect("the configuration task")
        .unwrap_or_else(|err| panic!("the admin listener's configuration: {err}"))
        .expect("an admin listener is configured");
        let bound = listener
            .bind(&[])
            .await
            .unwrap_or_else(|err| panic!("the admin listener's bind: {err}"));
        let addrs = bound.local_addrs().expect("the bound addresses");
        let [address] = addrs[..] else {
            panic!("one bound address: {addrs:?}")
        };
        let (stop, stopped) = oneshot::channel::<()>();
        let mut state = AdminState::new(pool.clone(), clock);
        if let Some(ids) = ids {
            state = state.with_ids(ids);
        }
        let task = tokio::spawn(bound.serve(state, async move {
            // A dropped sender stops it too.
            let _ = stopped.await;
        }));
        Self {
            address,
            stop,
            task,
            _files: files,
        }
    }

    /// The address it listens on.
    pub(crate) fn address(&self) -> SocketAddr {
        self.address
    }

    /// Whether the serve task is still running (it returns only after its
    /// shutdown, or by a panic).
    pub(crate) fn is_serving(&self) -> bool {
        !self.task.is_finished()
    }

    /// Resolves the shutdown future and waits for the serve task to drain
    /// and return; panics if it panicked. Every client connection should be
    /// closed first, or the drain waits for its grace.
    pub(crate) async fn stop(self) {
        // The task may have ended already, which the join reports.
        let _ = self.stop.send(());
        self.task.await.expect("the serve task");
    }
}

/// The admin router of `pool` at the wire tests' clock, for
/// `wire_fixture::get_with`: the oneshot answer of the same state the
/// listener serves.
pub(crate) fn oneshot_router(pool: &PgPool) -> Router {
    admin_router(AdminState::new(pool.clone(), Arc::new(FixedClock)))
}

/// Each of `requests` over `tls`, in order; the first error ends the run
/// (it is the last result), so a request after a failed one is never sent.
fn run_requests(
    tls: &mut HttpConnection<TlsStream>,
    requests: &[Request],
) -> Vec<Result<Answer, HttpError>> {
    let mut results = Vec::new();
    for request in requests {
        let result = tls.exchange(request);
        let failed = result.is_err();
        results.push(result);
        if failed {
            break;
        }
    }
    results
}

/// Each of `requests` over one connection to `address` with `config`, on a
/// blocking thread (the listener serves on the test's runtime); the first
/// error ends the connection, which is closed before this returns.
pub(crate) async fn exchanges(
    address: SocketAddr,
    config: Arc<ClientConfig>,
    requests: Vec<Request>,
) -> Vec<Result<Answer, HttpError>> {
    tokio::task::spawn_blocking(move || {
        let mut tls = open_tls(address, config, IO_TIMEOUT).expect("a TCP connection");
        run_requests(&mut tls, &requests)
    })
    .await
    .expect("the client thread")
}

/// One connection to `address` with `config` across a change: the
/// `before` requests, then `lever` (run to completion on the test's runtime
/// from the blocking thread, the connection still open; what it returns,
/// the middle result, is the caller's, e.g. the ledger taken right after
/// the change), then the `after` requests over the same connection, which
/// is closed before this returns. The `after` requests are not sent when a
/// `before` request failed (that error is in the first vector, the second
/// is empty): a caller checks both lengths, so no batch passes vacuously.
pub(crate) async fn exchanges_across<T: Send + 'static>(
    address: SocketAddr,
    config: Arc<ClientConfig>,
    before: Vec<Request>,
    lever: impl Future<Output = T> + Send + 'static,
    after: Vec<Request>,
) -> (
    Vec<Result<Answer, HttpError>>,
    T,
    Vec<Result<Answer, HttpError>>,
) {
    let runtime = tokio::runtime::Handle::current();
    tokio::task::spawn_blocking(move || {
        let mut tls = open_tls(address, config, IO_TIMEOUT).expect("a TCP connection");
        let first = run_requests(&mut tls, &before);
        let intact = first.len() == before.len() && first.iter().all(Result::is_ok);
        let changed = runtime.block_on(lever);
        let second = if intact {
            run_requests(&mut tls, &after)
        } else {
            Vec::new()
        };
        (first, changed, second)
    })
    .await
    .expect("the client thread")
}

/// Enrolls the operator `adm_<name>`: an enabled identity, the enabled
/// credential `crd_<name>` of `public_identity` under `trust_anchor_ref`,
/// and, for `Some((role, tenant))`, the enabled binding `rb_<name>` of
/// `role` in `tenant` (`None`: the instance); no binding for `None`.
pub(crate) async fn enroll(
    pool: &PgPool,
    name: &str,
    public_identity: &str,
    trust_anchor_ref: &str,
    binding: Option<(AdminRole, Option<&str>)>,
) {
    enroll_with_credential_status(
        pool,
        name,
        public_identity,
        trust_anchor_ref,
        binding,
        Status::Enabled,
    )
    .await;
}

/// [`enroll`] with the credential created with `credential_status`.
pub(crate) async fn enroll_with_credential_status(
    pool: &PgPool,
    name: &str,
    public_identity: &str,
    trust_anchor_ref: &str,
    binding: Option<(AdminRole, Option<&str>)>,
    credential_status: Status,
) {
    let admin_id = format!("adm_{name}");
    registry::test_support::create_admin_identity(
        pool,
        &NewAdminIdentity {
            id: admin_id.clone(),
            status: Status::Enabled,
            created_at: at(0),
        },
    )
    .await
    .unwrap();
    registry::test_support::create_admin_credential(
        pool,
        &NewAdminCredential {
            id: format!("crd_{name}"),
            admin_id: admin_id.clone(),
            public_identity: public_identity.to_owned(),
            trust_anchor_ref: trust_anchor_ref.to_owned(),
            status: credential_status,
        },
    )
    .await
    .unwrap();
    if let Some((role, tenant)) = binding {
        registry::test_support::create_admin_role_binding(
            pool,
            &NewAdminRoleBinding {
                id: format!("rb_{name}"),
                admin_id,
                role,
                tenant_id: tenant.map(Into::into),
                status: Status::Enabled,
            },
        )
        .await
        .unwrap();
    }
}

/// Every header of `answer` but `date`, as `(name, value)` pairs, sorted:
/// the header set, a repeated field counted each time.
fn header_set(answer: &Answer) -> Vec<(String, Vec<u8>)> {
    let mut set: Vec<(String, Vec<u8>)> = answer
        .headers
        .iter()
        .filter(|(name, _)| **name != header::DATE)
        .map(|(name, value)| (name.as_str().to_owned(), value.as_bytes().to_vec()))
        .collect();
    set.sort();
    set
}

/// `Ok` when `left` and `right` have the same status, body bytes and header
/// set (names and values, each repeated field as often), ignoring only
/// `date`; else every difference, one per line (a header with its value,
/// shown as text where it is).
pub(crate) fn same_answer_modulo_date(left: &Answer, right: &Answer) -> Result<(), String> {
    let mut differences = Vec::new();
    if left.status != right.status {
        differences.push(format!("status {} != {}", left.status, right.status));
    }
    if left.body != right.body {
        differences.push(format!("body {:?} != {:?}", left.body, right.body));
    }
    let (left_set, right_set) = (header_set(left), header_set(right));
    let shown =
        |(name, value): &(String, Vec<u8>)| format!("{name}: {}", String::from_utf8_lossy(value));
    for field in &left_set {
        if !right_set.contains(field) {
            differences.push(format!("only left: {}", shown(field)));
        }
    }
    for field in &right_set {
        if !left_set.contains(field) {
            differences.push(format!("only right: {}", shown(field)));
        }
    }
    if differences.is_empty() && left_set != right_set {
        differences.push("a header repeated a different number of times".to_owned());
    }
    if differences.is_empty() {
        Ok(())
    } else {
        Err(differences.join("\n"))
    }
}
