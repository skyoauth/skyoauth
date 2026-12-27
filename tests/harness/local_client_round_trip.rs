//! The round trip of the workstation's local client
//! (`skyoauth_operator::local::LocalClient`) against the service's real
//! deployment-local transport (`skyoauth_service::local_transport`,
//! [`LocalTransport`]) on a Unix socket, on a database: the two sides
//! otherwise meet only through the shared fixtures
//! (`harness::local_transport_wire`, `harness::socket_path_fixture` and
//! the `skyoauth-operator` tests of the same files). They test the client
//! and the transport together, not a scenario: no name here matches
//! `a\d\d_`, and no stage of `tests/conformance/scenarios.toml` lists them
//! (layout §3).
//!
//! The transport binds as this process's UID in a private directory
//! (mode 0700, its symbolic links resolved), and the client is the one a
//! real caller uses, [`LocalClient::new`], which checks the socket path
//! before every connect: the socket of this process's UID with mode 0600,
//! the directories trusted as [`AncestorTrust::ServiceOrRoot`]. Signatures
//! are the workstation's: [`check_challenge`] of the issued `M` against
//! what the operator approves, then [`sign_challenge`] with a
//! [`SoftwareSigner`] of a test seed.
//!
//! - the journey: `status` before the bootstrap is
//!   [`BootstrapVerdict::RepeatBootstrap`]; the bootstrap, and its
//!   reconcile [`BootstrapVerdict::Matches`] (enabled, the credential the
//!   bootstrap enrolled); a repeat is `conflict`; the issue, the signature,
//!   the preview and the restore, each naming the plan's replacement; a
//!   repeat of the restore is `not_restorable`; the restore's reconcile is
//!   [`RestoreVerdict::Committed`] with the replacement's IDs, and the
//!   page walk ([`LocalClient::revoked_credential_ids`]) lists every
//!   credential the restore revoked, with the restore reply and without;
//! - the walk over more than a page: 2002 credentials revoked by one
//!   restore, one of them revoked before it at the restore's own
//!   microsecond (the documented tie, listed and counted by the reply), and
//!   one more revoked at that microsecond while the walk runs (before its
//!   first `status` request, after the restore reply), so that page's count
//!   is above the reply's and the walk restarts from `status` alone, once; it
//!   returns every ID in byte order, the late one included, in exactly the
//!   pages of 1000 the restart needs, and a walk from `status` alone agrees;
//!   credentials revoked one microsecond before and after the restore are
//!   in neither;
//! - every operation state through a real `status` and its
//!   [`RestoreVerdict`]: `not_found`, `issued`, `revoked`, `expiring` (with
//!   its `settles_at`) and `expired` through the transport's clock,
//!   `restored` and `retired`.
//!
//! The built `skyoauth-operator` binary runs the journey as a process,
//! against the same transport (`docs/proposals/operator-cli-online.md`,
//! "Testing plan" and ruling 8). Its absolute path comes from the variable
//! `SKYOAUTH_OPERATOR_BIN`: Cargo sets `CARGO_BIN_EXE_<name>` only for the
//! binary's own package, so the job that runs this target builds the
//! binary and sets the variable, and these tests fail when it is unset,
//! empty, not absolute or names no file. The workstation's files are in a
//! private directory of their own; the issue goes through a relay that
//! keeps the bytes the service sent, which `--out` must equal; its accept
//! blocks until the binary connects or the test, after the run, wakes it
//! (nothing sleeps). Each run goes through coreutils `timeout` (120 s,
//! then `SIGKILL` 10 s later), so a hung binary fails the test instead of
//! hanging it. Every exit code must be within 0 to 6 and every output
//! printable ASCII. No output of any run may hold, raw, in lowercase or
//! uppercase hexadecimal (whole or its first 8 bytes) or as the start of
//! the `Debug` of its bytes (decimal or hexadecimal): the seed `sign`
//! reads, the signature (also in base64), an operator key's DER or public
//! key, `M`, `C` (`M` after its prefix), or the hashes of `C` the service
//! stored with the challenge (`request_digest`, `challenge_hash`); nor the
//! recovery public keys raw or as `Debug`, nor a path. The recovery
//! public keys in hexadecimal are allowed in `status` and
//! `verify-challenge`, which print them by design, and in no other
//! command's output:
//!
//! - the binary's journey: `status --reconcile bootstrap` before and after
//!   the bootstrap (`repeat_bootstrap`, then `matches (enabled: yes)`, the
//!   library's verdict of the same state), the bootstrap and its refused
//!   repeat (`conflict`, exit 1), `issue-challenge --out`,
//!   `verify-challenge` (its whole output built from the challenge's plan)
//!   and `sign` (its whole output, the clock line included) offline,
//!   `preview`, `restore`
//!   (`revoked_credential_ids_complete: yes`), its refused repeat
//!   (`not_restorable`, exit 1), `status --reconcile restore` (`committed`,
//!   every revoked ID), and the bootstrap's reconcile then
//!   `does_not_match`;
//! - the binary over more than a page: a restore that revoked 2001
//!   credentials lists the first 1000 (`revoked_credential_ids_complete:
//!   no`), and `status`, with the reconcile and without, lists all 2001,
//!   read over three pages.

use std::{
    ffi::OsString,
    fs,
    io::{self, Read as _, Write as _},
    net::Shutdown,
    os::unix::{
        fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _},
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    process::Command,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use crate::security::ledger::{assert_unchanged, audit_head, ledger};
use ed25519_dalek::SigningKey;
use skyoauth_operator::{
    identity::public_identity_of_spki,
    local::{
        AncestorTrust, BootstrapRequest, BootstrapVerdict, CallError, CheckedSocketPath, Connector,
        ErrorCode, IssueChallengeRequest, LocalClient, Op, OperationState, Reply, ResponseRequest,
        RestoreVerdict, SocketExpectations, Status, StatusRequest, Timeouts, parse_reply,
    },
    recovery::{
        CHALLENGE_PREFIX, ChallengeV2, ExpectationsV2, RecoveryKey, RecoveryPublicKey,
        RecoverySigner as _, SoftwareSigner, check_challenge_v2, parse_challenge_v2,
        sign_challenge_v2,
    },
};
use skyoauth_scenarios::pg::TestDb;
use skyoauth_service::{
    ids::test_support::SequentialIds, local_transport::LocalTransport, operation::Clock,
    persistence::PgPool,
};
use tokio::{sync::oneshot, task::JoinHandle};

/// The instance, a lowercase hyphenated UUIDv7.
const INSTANCE: &str = "019a9f3c-5b2e-7c41-9d8e-0123456789ab";
/// The seed of the bootstrap recovery key, a test key.
const SEED: [u8; 32] = [0x51; 32];
/// The seed of the key a restore rotates to.
const NEW_SEED: [u8; 32] = [0x52; 32];
/// The recovery identities of the keys of [`SEED`] and [`NEW_SEED`], as
/// `tests/conformance/fixtures/_wire/local_transport.v2.json` has them.
const IDENTITY: &str = "recovery-sha384:f462331048bc8fd7263277a4730888b8c786bab3fdc7f4198cec84bb46a1434c3314a7ce9b6cf4aaea2f30408762f522";
const NEW_IDENTITY: &str = "recovery-sha384:b0d6eea281234a4bad45b06f6ee0ecf4d8d1af08318c846ac0870fcc8c5ad7dc4bc0547c5aac19289a7056e4550ccf9f";
const ANCHOR: &str = "deployment/operator-ca";
/// The DER prefix of an Ed25519 `SubjectPublicKeyInfo`.
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];
/// The transport's clock at the start of every test.
const T0: Duration = Duration::from_secs(1_790_000_000);
/// The default challenge TTL of the transport.
const TTL: Duration = Duration::from_secs(300);
/// The default transaction timeout of the transport: `settles_at` is
/// `expires_at` plus it.
const SETTLE: Duration = Duration::from_secs(60);
/// The transport's page of revoked credential IDs.
const PAGE: usize = 1000;

/// The DER `SubjectPublicKeyInfo` of the operator key numbered `n`: the
/// Ed25519 public key of the seed of 32 bytes `n`, a valid point.
fn spki(n: u8) -> Vec<u8> {
    let mut der = ED25519_SPKI_PREFIX.to_vec();
    der.extend_from_slice(SigningKey::from_bytes(&[n; 32]).verifying_key().as_bytes());
    der
}

/// The recovery public key of `seed`, as the workstation's signer reports
/// it.
fn recovery_key(seed: [u8; 32]) -> RecoveryPublicKey {
    let mut seed = seed;
    SoftwareSigner::from_seed(&mut seed).unwrap().public_key()
}

fn micros_of(time: SystemTime) -> i64 {
    i64::try_from(time.duration_since(UNIX_EPOCH).unwrap().as_micros()).unwrap()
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
                "skyoauth-round-trip-{}-{}",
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
struct Server {
    path: PathBuf,
    expectations: SocketExpectations,
    shutdown: oneshot::Sender<()>,
    task: JoinHandle<()>,
    _dir: TempDir,
}

impl Server {
    /// Serves a transport on `pool` with `clock`, binding as this
    /// process's UID.
    async fn start(pool: &PgPool, clock: &Arc<TestClock>) -> Self {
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
    fn client(&self) -> LocalClient {
        LocalClient::new(&self.path, self.expectations, Timeouts::default())
    }

    /// The checked client through a [`Counted`] connector, which runs
    /// `hook`, if any, before the connect numbered `at` (from 0).
    fn counted(&self, hook: Option<(usize, Hook)>) -> (LocalClient<Counted>, Arc<AtomicUsize>) {
        let connects = Arc::new(AtomicUsize::new(0));
        let connector = Counted {
            inner: CheckedSocketPath::new(&self.path, self.expectations),
            connects: Arc::clone(&connects),
            hook: Mutex::new(hook),
        };
        (
            LocalClient::with_connector(connector, Timeouts::default()),
            connects,
        )
    }

    async fn stop(self) {
        let _ = self.shutdown.send(());
        tokio::time::timeout(Duration::from_secs(30), self.task)
            .await
            .unwrap()
            .unwrap();
    }
}

/// What a [`Counted`] connector runs before one of its connects.
type Hook = Box<dyn FnOnce() + Send>;

/// The checked connector that counts its connects and may run a hook
/// before one of them, on the call's own thread.
struct Counted {
    inner: CheckedSocketPath,
    connects: Arc<AtomicUsize>,
    hook: Mutex<Option<(usize, Hook)>>,
}

impl Connector for Counted {
    type Stream = UnixStream;

    fn connect(&self) -> std::io::Result<UnixStream> {
        let at = self.connects.fetch_add(1, Ordering::SeqCst);
        let mut hook = self.hook.lock().unwrap();
        if hook.as_ref().is_some_and(|(when, _)| *when == at)
            && let Some((_, run)) = hook.take()
        {
            run();
        }
        drop(hook);
        self.inner.connect()
    }
}

/// Runs a blocking client call on this worker thread, handing its other
/// work to the runtime meanwhile (the server runs on it).
fn call<T>(f: impl FnOnce() -> T) -> T {
    tokio::task::block_in_place(f)
}

/// The bootstrap of the tests: operator key 1, the recovery key of
/// [`SEED`].
fn bootstrap_request() -> BootstrapRequest {
    BootstrapRequest {
        instance_id: INSTANCE.into(),
        credential_spki: spki(1),
        trust_anchor_ref: ANCHOR.into(),
        recovery_public_key: recovery_key(SEED),
    }
}

/// The issue of a challenge for the replacement with operator key
/// `credential`, rotating to the recovery key of [`NEW_SEED`].
fn issue_request(credential: u8) -> IssueChallengeRequest {
    IssueChallengeRequest {
        credential_spki: spki(credential),
        trust_anchor_ref: ANCHOR.into(),
        new_recovery_public_key: recovery_key(NEW_SEED),
    }
}

/// The signed response to `challenge`, as the workstation makes it: `M`
/// checked against the replacement with operator key `credential` the
/// operator approves (at epoch 1, the bootstrap's, at the time `now`),
/// then signed by the [`SoftwareSigner`] of [`SEED`].
fn signed(challenge: &ChallengeV2, credential: u8, now: SystemTime) -> ResponseRequest {
    let identity = public_identity_of_spki(&spki(credential)).unwrap();
    let new_key = RecoveryKey::Ed25519(recovery_key(NEW_SEED));
    let verified = check_challenge_v2(
        challenge,
        &ExpectationsV2 {
            instance_id: INSTANCE,
            now_micros: micros_of(now),
            recovery_key_epoch: Some(1),
            replacement_public_identity: Some(&identity),
            trust_anchor_ref: Some(ANCHOR),
            new_recovery_public_key: Some(&new_key),
        },
    )
    .unwrap();
    assert!(verified.replacement_confirmed());
    let mut seed = SEED;
    let signer = SoftwareSigner::from_seed(&mut seed).unwrap();
    let response = sign_challenge_v2(&verified, &signer).unwrap();
    ResponseRequest {
        operation_id: response.operation_id().to_owned(),
        signature: response.signature().to_vec(),
    }
}

/// `status` of the operation `id` alone.
fn of_operation(id: &str) -> StatusRequest {
    StatusRequest {
        operation_id: Some(id.to_owned()),
        ..StatusRequest::default()
    }
}

/// Inserts `count` enabled credentials of the first operator, IDs `prefix`
/// and five digits; returns their IDs.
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

/// Revokes the credential `id` at `at`, exactly to the microsecond, as
/// another writer would.
async fn revoke_credential_at(pool: &PgPool, id: &str, at: SystemTime) {
    let done = sqlx::query(
        "UPDATE admin_credential SET status = 'disabled', \
         revoked_at = timestamptz 'epoch' + $2::bigint * interval '1 microsecond' WHERE id = $1",
    )
    .bind(id)
    .bind(micros_of(at))
    .execute(pool)
    .await
    .unwrap();
    assert_eq!(done.rows_affected(), 1);
}

/// Revokes the operation `id` at `at`, with a revocation operation row of
/// its own (by raw SQL, as `service/tests/local_transport.rs` does).
async fn revoke_operation(pool: &PgPool, id: &str, at: SystemTime) {
    let revocation = format!("{id}_revocation");
    let audit_id: String =
        sqlx::query_scalar("SELECT min(id) FROM audit_event WHERE tenant_id IS NULL")
            .fetch_one(pool)
            .await
            .unwrap();
    sqlx::query(
        "INSERT INTO administrative_operation (id, tenant_id, actor_id, kind, request_digest, \
         expected_revision, immutable_plan, outcome, audit_id) \
         VALUES ($1, NULL, 'adm_revoker', 'revoke', $2, 1, '{}'::jsonb, 'success', $3)",
    )
    .bind(&revocation)
    .bind(vec![0xab_u8; 32])
    .bind(audit_id)
    .execute(pool)
    .await
    .unwrap();
    let done = sqlx::query(
        "UPDATE administrative_operation SET \
         revoked_at = timestamptz 'epoch' + $2::bigint * interval '1 microsecond', \
         revocation_operation_id = $3, revision = revision + 1 WHERE id = $1",
    )
    .bind(id)
    .bind(micros_of(at))
    .bind(&revocation)
    .execute(pool)
    .await
    .unwrap();
    assert_eq!(done.rows_affected(), 1);
}

/// The journey of the operator's library through the real transport: the
/// bootstrap and its reconcile, the issue, a signature of the
/// workstation's signer, the preview, the restore, its refused repeat,
/// and the restore's reconcile with every credential it revoked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_operators_client_bootstraps_restores_and_reconciles_through_the_transport() {
    let db = TestDb::create().await;
    let pool = db.pool().await;
    let clock = TestClock::new();
    let server = Server::start(&pool, &clock).await;
    let client = server.client();
    let bootstrap = bootstrap_request();

    // Before the bootstrap: no recovery state, repeat it.
    let before = call(|| client.status(&StatusRequest::reconciling_bootstrap(&bootstrap))).unwrap();
    assert_eq!(before.instance_id, None);
    assert_eq!(
        BootstrapVerdict::of(&bootstrap, &before),
        BootstrapVerdict::RepeatBootstrap
    );

    let bootstrapped = call(|| client.bootstrap(&bootstrap)).unwrap();
    assert_eq!(bootstrapped.instance_id, INSTANCE);
    assert_eq!(bootstrapped.recovery_key_epoch, 1);
    // Its reconcile: the state matches, the credential enabled.
    let after = call(|| client.status(&StatusRequest::reconciling_bootstrap(&bootstrap))).unwrap();
    assert_eq!(
        BootstrapVerdict::of(&bootstrap, &after),
        BootstrapVerdict::Matches { enabled: true }
    );
    assert_eq!(
        after.enrolled_credential_id.as_deref(),
        Some(bootstrapped.credential_id.as_str())
    );
    assert_eq!(
        after.enrolled_admin_id.as_deref(),
        Some(bootstrapped.admin_id.as_str())
    );
    // A repeat is refused: bootstrap closes once.
    assert_eq!(
        call(|| client.bootstrap(&bootstrap)),
        Err(CallError::Refused(ErrorCode::Conflict))
    );

    // More credentials of the first operator, for the restore to revoke.
    let mut revoked = insert_credentials(&pool, "cred_extra", 5).await;
    revoked.push(bootstrapped.credential_id.clone());
    revoked.sort_unstable();

    let challenge = call(|| client.issue_challenge(&issue_request(2))).unwrap();
    let plan = challenge.plan().clone();
    assert_eq!(plan.instance_id, INSTANCE);
    assert_eq!(plan.recovery_key_epoch, 1);
    let response = signed(&challenge, 2, clock.now());

    let previewed = call(|| client.preview(&response)).unwrap();
    assert_eq!(
        (
            &previewed.admin_id,
            &previewed.credential_id,
            &previewed.binding_id
        ),
        (&plan.admin_id, &plan.credential_id, &plan.binding_id)
    );
    assert_eq!(previewed.new_recovery_key_epoch, 2);
    assert_eq!(previewed.expires_at, challenge.expires_at_micros());

    let restored = call(|| client.restore(&response)).unwrap();
    assert_eq!(
        (
            &restored.admin_id,
            &restored.credential_id,
            &restored.binding_id
        ),
        (&plan.admin_id, &plan.credential_id, &plan.binding_id)
    );
    assert_eq!(restored.recovery_key_epoch, 2);
    assert_eq!(
        restored.revoked_credential_count,
        i64::try_from(revoked.len()).unwrap()
    );
    assert_eq!(restored.revoked_credential_ids, revoked);
    // The restore is single use.
    assert_eq!(
        call(|| client.restore(&response)),
        Err(CallError::Refused(ErrorCode::NotRestorable))
    );

    // Its reconcile: committed, with the replacement and every credential
    // it revoked, read with the restore reply and without it.
    let status = call(|| client.status(&StatusRequest::reconciling_restore(&response))).unwrap();
    assert_eq!(RestoreVerdict::of(&status), RestoreVerdict::Committed);
    assert_eq!(
        (
            status.admin_id.as_ref(),
            status.credential_id.as_ref(),
            status.binding_id.as_ref()
        ),
        (
            Some(&plan.admin_id),
            Some(&plan.credential_id),
            Some(&plan.binding_id)
        )
    );
    assert_eq!(
        status.revoked_credential_count,
        Some(restored.revoked_credential_count)
    );
    let with_reply =
        call(|| client.revoked_credential_ids(&response.operation_id, Some(&restored)));
    let from_status = call(|| client.revoked_credential_ids(&response.operation_id, None));
    assert_eq!(with_reply, Ok(revoked.clone()));
    assert_eq!(from_status, with_reply);
    // The bootstrap no longer matches: the recovery key was rotated.
    let rotated =
        call(|| client.status(&StatusRequest::reconciling_bootstrap(&bootstrap))).unwrap();
    assert_eq!(
        BootstrapVerdict::of(&bootstrap, &rotated),
        BootstrapVerdict::DoesNotMatch
    );

    server.stop().await;
    db.drop([pool]).await;
}

/// A bootstrap whose reply is lost, on a database that holds only the
/// policy row (Q7, `docs/proposals/local-socket-binding.md` section 6):
/// `status` reports the row's instance ID and no recovery state, so the
/// reconcile before the bootstrap is [`BootstrapVerdict::RepeatBootstrap`]
/// for a bootstrap of that ID and [`BootstrapVerdict::OtherInstance`] for
/// another, whose bootstrap is `conflict` and leaves bootstrap open; the
/// bootstrap of the row's ID commits, its reply dropped as if lost; the
/// reconcile after it is [`BootstrapVerdict::Matches`], enabled.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lost_bootstrap_on_a_policy_only_row_reconciles_through_the_transport() {
    let db = TestDb::create().await;
    let pool = db.pool().await;
    sqlx::query("INSERT INTO instance_security_policy (instance_id) VALUES ($1)")
        .bind(INSTANCE)
        .execute(&pool)
        .await
        .unwrap();
    let clock = TestClock::new();
    let server = Server::start(&pool, &clock).await;
    let client = server.client();
    let bootstrap = bootstrap_request();
    let other = BootstrapRequest {
        instance_id: "019a9f3c-5b2e-7c41-9d8e-00000000ffff".into(),
        ..bootstrap.clone()
    };
    let reconcile = StatusRequest::reconciling_bootstrap(&bootstrap);

    let before = call(|| client.status(&reconcile)).unwrap();
    assert_eq!(before.instance_id.as_deref(), Some(INSTANCE));
    assert_eq!(
        (before.recovery_key_epoch, before.recovery_state_revision),
        (None, None)
    );
    assert_eq!(
        BootstrapVerdict::of(&bootstrap, &before),
        BootstrapVerdict::RepeatBootstrap
    );
    assert_eq!(
        BootstrapVerdict::of(&other, &before),
        BootstrapVerdict::OtherInstance
    );
    assert_eq!(
        call(|| client.bootstrap(&other)).unwrap_err(),
        CallError::Refused(ErrorCode::Conflict)
    );
    assert!(call(|| client.status(&reconcile)).unwrap() == before);

    // The bootstrap commits; its reply is dropped, as if lost.
    let _lost = call(|| client.bootstrap(&bootstrap)).unwrap();
    let after = call(|| client.status(&reconcile)).unwrap();
    assert_eq!(
        BootstrapVerdict::of(&bootstrap, &after),
        BootstrapVerdict::Matches { enabled: true }
    );
    assert_eq!(after.instance_id.as_deref(), Some(INSTANCE));

    server.stop().await;
    db.drop([pool]).await;
}

/// The walk over more than a page, with the documented tie (lead ruling
/// (a)) built through the database, the transport's clock fixed: 2000
/// credentials, the bootstrap's and one revoked at the restore's own
/// microsecond before it are the 2002 the restore reply counts; one more
/// revoked at that microsecond while the walk runs raises the count on the
/// walk's first `status` page, and the walk restarts from `status` alone,
/// once. One revoked a microsecond before the restore, and one a
/// microsecond after it, are in no list.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_walk_reads_every_page_and_restarts_on_a_tie_through_the_transport() {
    let db = TestDb::create().await;
    let pool = db.pool().await;
    let clock = TestClock::new();
    let t0 = clock.now();
    let server = Server::start(&pool, &clock).await;
    let client = server.client();
    let bootstrapped = call(|| client.bootstrap(&bootstrap_request())).unwrap();

    let mut expected = insert_credentials(&pool, "cred_b", 2 * PAGE).await;
    expected.push(bootstrapped.credential_id.clone());
    // The tie before the restore, first in byte order.
    let early = insert_credentials(&pool, "cred_!early", 1).await.remove(0);
    revoke_credential_at(&pool, &early, t0).await;
    expected.push(early);
    // A microsecond before the restore: not the restore's.
    let before = insert_credentials(&pool, "cred_!before", 1).await.remove(0);
    revoke_credential_at(&pool, &before, t0 - Duration::from_micros(1)).await;
    expected.sort_unstable();
    assert_eq!(expected.len(), 2 * PAGE + 2);

    let challenge = call(|| client.issue_challenge(&issue_request(2))).unwrap();
    let response = signed(&challenge, 2, t0);
    let restored = call(|| client.restore(&response)).unwrap();
    assert_eq!(
        restored.revoked_credential_count,
        i64::try_from(expected.len()).unwrap()
    );
    assert_eq!(restored.revoked_credential_ids, expected[..PAGE]);
    // A microsecond after the restore: not the restore's either.
    let after = insert_credentials(&pool, "cred_~after", 1).await.remove(0);
    revoke_credential_at(&pool, &after, t0 + Duration::from_micros(1)).await;

    // A credential revoked at the restore's microsecond while the walk
    // runs: before its first `status` request, after the restore reply.
    let late = Arc::new(Mutex::new(None));
    let hook: Hook = {
        let pool = pool.clone();
        let late = Arc::clone(&late);
        let runtime = tokio::runtime::Handle::current();
        Box::new(move || {
            runtime.block_on(async {
                let id = insert_credentials(&pool, "cred_!late", 1).await.remove(0);
                revoke_credential_at(&pool, &id, t0).await;
                *late.lock().unwrap() = Some(id);
            });
        })
    };
    let (walker, connects) = server.counted(Some((0, hook)));
    let walked = call(|| walker.revoked_credential_ids(&response.operation_id, Some(&restored)));
    expected.push(late.lock().unwrap().take().expect("the hook ran"));
    expected.sort_unstable();
    assert_eq!(expected.len(), 2 * PAGE + 3);
    assert_eq!(walked, Ok(expected.clone()));
    // The page after the reply's (its count above the reply's), then the
    // restart from `status` alone: three pages of 1000, 1000 and 3.
    assert_eq!(connects.load(Ordering::SeqCst), 4);
    // The late credential sorts before the reply's cursor, so the walk
    // that only appended it to the reply's page would lose its place.
    assert_eq!(expected[1], "cred_!late00001");
    assert_eq!(expected[PAGE], restored.revoked_credential_ids[PAGE - 1]);

    // From `status` alone, with nothing changing: the same list, in its
    // three pages.
    let (walker, connects) = server.counted(None);
    assert_eq!(
        call(|| walker.revoked_credential_ids(&response.operation_id, None)),
        Ok(expected)
    );
    assert_eq!(connects.load(Ordering::SeqCst), 3);

    server.stop().await;
    db.drop([pool]).await;
}

/// Every operation state, through a real `status` and its restore
/// verdict: an unknown ID is `not_found`; a fresh challenge `issued`; a
/// challenge revoked unconsumed `revoked`; at `expires_at` `expiring`,
/// asked again after `settles_at` (the transaction timeout later), from
/// which on `expired`; a restored challenge `restored`, and once it is,
/// another unconsumed challenge `retired` (the revoked one stays
/// `revoked`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_operation_state_reaches_the_client_through_the_transport() {
    let db = TestDb::create().await;
    let pool = db.pool().await;
    let clock = TestClock::new();
    let t0 = clock.now();
    let server = Server::start(&pool, &clock).await;
    let client = server.client();
    let state_of = |id: &str| {
        let status = call(|| client.status(&of_operation(id))).unwrap();
        (status.operation_state, RestoreVerdict::of(&status), status)
    };

    let (state, verdict, _) = state_of("oper_unknown");
    assert_eq!(
        (state, verdict),
        (Some(OperationState::NotFound), RestoreVerdict::Unknown)
    );
    call(|| client.bootstrap(&bootstrap_request())).unwrap();
    let (state, verdict, _) = state_of("oper_unknown");
    assert_eq!(
        (state, verdict),
        (Some(OperationState::NotFound), RestoreVerdict::Unknown)
    );

    let first = call(|| client.issue_challenge(&issue_request(2))).unwrap();
    let first_id = first.operation_id().to_owned();
    let expires = t0 + TTL;
    assert_eq!(first.expires_at_micros(), micros_of(expires));
    let (state, verdict, status) = state_of(&first_id);
    assert_eq!(
        (state, verdict),
        (Some(OperationState::Issued), RestoreVerdict::RepeatRestore)
    );
    assert_eq!(status.expires_at, Some(micros_of(expires)));

    let second = call(|| client.issue_challenge(&issue_request(3))).unwrap();
    let second_id = second.operation_id().to_owned();
    revoke_operation(&pool, &second_id, t0).await;
    let (state, verdict, _) = state_of(&second_id);
    assert_eq!(
        (state, verdict),
        (Some(OperationState::Revoked), RestoreVerdict::NeverCommits)
    );

    // From `expires_at` until `settles_at`: expiring.
    clock.advance(TTL);
    let settles = micros_of(expires + SETTLE);
    let (state, verdict, status) = state_of(&first_id);
    assert_eq!(
        (state, verdict),
        (
            Some(OperationState::Expiring),
            RestoreVerdict::AskAgainAfter(settles)
        )
    );
    assert_eq!(status.settles_at, Some(settles));
    clock.advance(SETTLE - Duration::from_micros(1));
    let (state, verdict, _) = state_of(&first_id);
    assert_eq!(
        (state, verdict),
        (
            Some(OperationState::Expiring),
            RestoreVerdict::AskAgainAfter(settles)
        )
    );
    // From `settles_at`: expired.
    clock.advance(Duration::from_micros(1));
    let (state, verdict, status) = state_of(&first_id);
    assert_eq!(
        (state, verdict),
        (Some(OperationState::Expired), RestoreVerdict::Expired)
    );
    assert_eq!(status.settles_at, None);

    // Another challenge, restored: it is `restored`, the first `retired`,
    // the revoked one still `revoked`.
    let third = call(|| client.issue_challenge(&issue_request(4))).unwrap();
    let response = signed(&third, 4, clock.now());
    let restored = call(|| client.restore(&response)).unwrap();
    let (state, verdict, status) = state_of(&response.operation_id);
    assert_eq!(
        (state, verdict),
        (Some(OperationState::Restored), RestoreVerdict::Committed)
    );
    assert_eq!(status.credential_id, Some(restored.credential_id));
    assert_eq!(status.restored_at, Some(micros_of(clock.now())));
    let (state, verdict, _) = state_of(&first_id);
    assert_eq!(
        (state, verdict),
        (Some(OperationState::Retired), RestoreVerdict::NeverCommits)
    );
    let (state, verdict, _) = state_of(&second_id);
    assert_eq!(
        (state, verdict),
        (Some(OperationState::Revoked), RestoreVerdict::NeverCommits)
    );

    server.stop().await;
    db.drop([pool]).await;
}

// The built binary: `skyoauth-operator` run as a process, as the operator
// runs it, against the same transport.

/// The variable that names the built `skyoauth-operator` binary by its
/// absolute path. Cargo sets `CARGO_BIN_EXE_<name>` only for the tests of
/// the binary's own package, so the job that runs this target builds the
/// binary (`cargo build -p skyoauth-operator --locked`) and sets this.
pub(crate) const OPERATOR_BIN: &str = "SKYOAUTH_OPERATOR_BIN";

/// The coreutils `timeout` every run of the binary goes through (this
/// module is compiled on Linux only).
pub(crate) const TIMEOUT: &str = "/usr/bin/timeout";
/// How long a run may take before `timeout` stops it with `SIGTERM`, and
/// then how long until it sends `SIGKILL`: a hung binary ends the run
/// with exit 124, outside 0 to 6, or, if it ignores `SIGTERM`, with
/// `timeout` itself killed by `SIGKILL` (no exit code), so the test fails
/// instead of hanging.
pub(crate) const RUN_LIMIT: &str = "120s";
pub(crate) const KILL_AFTER: &str = "10s";

/// The end of every `status` that succeeded.
const STATUS_OK: &str = "result: ok; the service answered; status changes nothing\n";

/// The base64 alphabets, standard and URL-safe.
const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const BASE64_URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// The built binary [`OPERATOR_BIN`] names. A test of the binary calls
/// this first, and fails here when the variable is unset, empty or not an
/// absolute path, or names no file: it never passes without running the
/// binary.
pub(crate) fn operator_bin() -> PathBuf {
    let how = "build it with `cargo build -p skyoauth-operator --locked` and set \
               SKYOAUTH_OPERATOR_BIN to the absolute path of target/debug/skyoauth-operator";
    let value = std::env::var_os(OPERATOR_BIN).unwrap_or_else(|| {
        panic!(
            "{OPERATOR_BIN} is not set: this test runs the built skyoauth-operator binary; {how}"
        )
    });
    assert!(
        !value.is_empty(),
        "{OPERATOR_BIN} is empty: this test runs the built skyoauth-operator binary; {how}"
    );
    let path = PathBuf::from(value);
    assert!(
        path.is_absolute(),
        "{OPERATOR_BIN} is not an absolute path ({}); {how}",
        path.display()
    );
    assert!(
        path.is_file(),
        "{OPERATOR_BIN} names no file ({}); {how}",
        path.display()
    );
    path
}

/// Bytes in lowercase hexadecimal.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Bytes in base64 of `alphabet`, without padding (a prefix of the padded
/// form).
fn base64(bytes: &[u8], alphabet: &[u8; 64]) -> String {
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let bits = chunk.iter().enumerate().fold(0_u32, |bits, (at, byte)| {
            bits | u32::from(*byte) << (16 - 8 * at)
        });
        for at in 0..=chunk.len() {
            out.push(char::from(alphabet[(bits >> (18 - 6 * at)) as usize & 63]));
        }
    }
    out
}

/// Whether `needle` is in `haystack`.
fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// Runs the binary `bin` with `arguments` under [`TIMEOUT`] with an empty
/// environment, on this worker thread (a server on the test's runtime
/// serves meanwhile), and checks it as every run of the binary is checked:
/// an exit code from 0 to 6, and standard output and error that are
/// printable ASCII only. Its exit code and both outputs; `command` names
/// the run in a failure.
pub(crate) fn run_checked(
    bin: &Path,
    arguments: &[OsString],
    command: &str,
) -> (i32, String, String) {
    let output = call(|| {
        Command::new(TIMEOUT)
            .args(["-k", KILL_AFTER, "--", RUN_LIMIT])
            .arg(bin)
            .args(arguments)
            .env_clear()
            .output()
    })
    .unwrap_or_else(|err| panic!("{command}: {TIMEOUT} could not run the binary: {err}"));
    let code = output.status.code().unwrap_or_else(|| {
        panic!(
            "{command}: ended without an exit code: {} (SIGKILL: it ran past {RUN_LIMIT} \
                 and then {KILL_AFTER} more, and {TIMEOUT} killed it)",
            output.status
        )
    });
    assert!(
        (0..=6).contains(&code),
        "{command}: exit code {code} (124: it ran past {RUN_LIMIT} and {TIMEOUT} stopped \
         it; 125 to 127: {TIMEOUT} could not run it; 128 + N: signal N ended it); stdout \
         {:?}, stderr {:?}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    (
        code,
        printable(output.stdout, "standard output", command),
        printable(output.stderr, "standard error", command),
    )
}

/// One run of the binary: its command, exit code and outputs.
#[derive(Debug, Clone)]
struct Run {
    command: String,
    code: i32,
    stdout: String,
    stderr: String,
}

impl Run {
    /// The exit code and both outputs, to compare at once.
    fn result(&self) -> (i32, &str, &str) {
        (self.code, &self.stdout, &self.stderr)
    }
}

/// The output `bytes` of a run, which must be printable ASCII and
/// newlines.
fn printable(bytes: Vec<u8>, what: &str, command: &str) -> String {
    assert!(
        bytes
            .iter()
            .all(|byte| *byte == b'\n' || (b' '..=b'~').contains(byte)),
        "{command}: its {what} is not printable ASCII: {:?}",
        String::from_utf8_lossy(&bytes)
    );
    String::from_utf8(bytes).unwrap()
}

/// The operator's workstation: the built binary, a private directory for
/// the files it reads and writes, the service's UID, and every run, for
/// the redaction check at the end.
struct Workstation {
    bin: PathBuf,
    dir: TempDir,
    service_uid: u32,
    runs: Vec<Run>,
}

impl Workstation {
    fn new(bin: PathBuf, server: &Server) -> Self {
        Self {
            bin,
            dir: TempDir::new(),
            service_uid: server.expectations.owner_uid,
            runs: Vec::new(),
        }
    }

    /// The path of the file `name` in the directory.
    fn path(&self, name: &str) -> PathBuf {
        self.dir.0.join(name)
    }

    /// Writes `bytes` to the new file `name` in the directory.
    fn file(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.path(name);
        fs::write(&path, bytes).unwrap();
        path
    }

    /// The seed file of `seed`, as `sign` reads it: 64 lowercase
    /// hexadecimal digits and a newline, in a new file of mode 0600.
    fn seed_file(&self, seed: [u8; 32]) -> PathBuf {
        let path = self.path("recovery.seed");
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        file.write_all(format!("{}\n", hex(&seed)).as_bytes())
            .unwrap();
        path
    }

    /// Runs the binary with `arguments` (the command first), with an
    /// empty environment, under [`TIMEOUT`] (its output is the binary's);
    /// checks that it exited with a code from 0 to 6 and printed printable
    /// ASCII only, and keeps the run.
    fn run(&mut self, arguments: Vec<OsString>) -> Run {
        let command = arguments[0].to_string_lossy().into_owned();
        let (code, stdout, stderr) = run_checked(&self.bin, &arguments, &command);
        let run = Run {
            code,
            stdout,
            stderr,
            command,
        };
        self.runs.push(run.clone());
        run
    }

    /// Runs the online `command` at `socket`, the service's UID its
    /// `--service-uid` (the trusted ancestors the default,
    /// `service-or-root`), with `rest`.
    fn online(&mut self, command: &str, socket: &Path, rest: Vec<OsString>) -> Run {
        let mut arguments: Vec<OsString> = vec![
            command.into(),
            "--socket".into(),
            socket.into(),
            "--service-uid".into(),
            self.service_uid.to_string().into(),
        ];
        arguments.extend(rest);
        self.run(arguments)
    }

    /// Checks every run for what it must never print: in each run
    /// `secret`, and in each run but `status` and `verify-challenge` also
    /// `given` (those two print the recovery public keys by design: the
    /// service's state, and the plan to compare).
    fn assert_redacted(&self, secret: &[Vec<u8>], given: &[Vec<u8>]) {
        assert!(!self.runs.is_empty());
        for run in &self.runs {
            let prints_keys = matches!(run.command.as_str(), "status" | "verify-challenge");
            let needles = secret.iter().chain(given.iter().filter(|_| !prints_keys));
            for needle in needles {
                assert!(!needle.is_empty());
                for (name, output) in [("stdout", &run.stdout), ("stderr", &run.stderr)] {
                    assert!(
                        !contains(output.as_bytes(), needle),
                        "{}: its {name} shows {:?}: {run:?}",
                        run.command,
                        String::from_utf8_lossy(needle)
                    );
                }
            }
        }
    }
}

/// The hexadecimal forms of `bytes`, lowercase and uppercase, whole and
/// its first 8 bytes (as `needles_of` in `operator/tests/redaction/mod.rs`
/// lists them).
fn hex_forms(bytes: &[u8]) -> Vec<Vec<u8>> {
    let whole = hex(bytes);
    vec![
        whole.as_bytes()[..16].to_vec(),
        whole[..16].to_ascii_uppercase().into_bytes(),
        whole.to_ascii_uppercase().into_bytes(),
        whole.into_bytes(),
    ]
}

/// The starts of the `Debug` of `bytes` as a byte slice, decimal and
/// hexadecimal, without the closing bracket (`[81, 81, 81, 81` and
/// `[51, 51, 51, 51` for bytes 0x51), as `needles_of` in
/// `operator/tests/redaction/mod.rs` lists them: an array, a slice and a
/// type that wraps one (`Zeroizing([81, …])`) all print it.
fn debug_forms(bytes: &[u8]) -> Vec<Vec<u8>> {
    [format!("{:?}", &bytes[..4]), format!("{:x?}", &bytes[..4])]
        .map(|shown| shown.trim_end_matches(']').as_bytes().to_vec())
        .to_vec()
}

/// What no run may print, each raw, in [`hex_forms`] and in
/// [`debug_forms`]: the seed of the recovery key the bootstrap enrolled,
/// [`SEED`] (`sign` reads it from its file; the binary is never given the
/// other test seeds, only their public keys, so it could print none of
/// them); the operator keys' DER and their raw public keys; the signature
/// (also in base64, standard and URL-safe); `M`, whole, and `C`, `M` after
/// [`CHALLENGE_PREFIX`]; `hashes`, the hashes of `C` the service stored
/// with the challenge (its `request_digest` and `challenge_hash`); the
/// recovery public keys raw and in their `Debug` forms (their hexadecimal
/// is [`recovery_keys`]); and the paths of the sockets and of the
/// workstation's files.
fn secrets(signature: &[u8], message: &[u8], hashes: &[Vec<u8>], paths: &[&Path]) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = Vec::new();
    let mut add = |bytes: &[u8]| {
        out.push(bytes.to_vec());
        out.extend(hex_forms(bytes));
        out.extend(debug_forms(bytes));
    };
    add(&SEED);
    for n in [1, 2] {
        let der = spki(n);
        add(&der);
        add(&der[ED25519_SPKI_PREFIX.len()..]);
    }
    add(signature);
    add(message);
    assert!(message.starts_with(CHALLENGE_PREFIX));
    add(&message[CHALLENGE_PREFIX.len()..]);
    assert_eq!(hashes.len(), 2);
    for hash in hashes {
        add(hash);
    }
    for seed in [SEED, NEW_SEED] {
        let key = recovery_key(seed);
        out.push(key.as_bytes().to_vec());
        out.extend(debug_forms(key.as_bytes()));
    }
    out.push(base64(signature, BASE64).into_bytes());
    out.push(base64(signature, BASE64_URL).into_bytes());
    for path in paths {
        out.push(path.as_os_str().as_encoded_bytes().to_vec());
    }
    out
}

/// The hashes of `C` the service stored with the challenge of the
/// operation `id`: its `request_digest` and its `challenge_hash`.
async fn challenge_hashes(pool: &PgPool, id: &str) -> Vec<Vec<u8>> {
    let (request_digest, challenge_hash): (Vec<u8>, Vec<u8>) = sqlx::query_as(
        "SELECT request_digest, challenge_hash FROM administrative_operation WHERE id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .unwrap();
    vec![request_digest, challenge_hash]
}

/// The recovery public keys of the tests in [`hex_forms`]: given on the
/// command line, printed only by `status` and `verify-challenge`, by
/// design.
fn recovery_keys() -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for seed in [SEED, NEW_SEED] {
        out.extend(hex_forms(recovery_key(seed).as_bytes()));
    }
    out
}

/// The value of the line `name: value` of `output`, its quotes removed.
fn value<'a>(output: &'a str, name: &str) -> &'a str {
    let prefix = format!("{name}: ");
    output
        .lines()
        .find_map(|line| line.strip_prefix(prefix.as_str()))
        .unwrap_or_else(|| panic!("no {name}: in {output}"))
        .trim_matches('"')
}

/// The response artifact of `response`, as `sign` writes it: the `restore`
/// request line of the transport's codec without its `op` member.
fn response_artifact(response: &ResponseRequest) -> Vec<u8> {
    format!(
        "{{\"operation_id\":{},\"signature\":\"{}\"}}\n",
        serde_json::to_string(&response.operation_id).unwrap(),
        hex(&response.signature)
    )
    .into_bytes()
}

/// The end of a `status --reconcile bootstrap` with `verdict`: its
/// `verdict:` and `next:` lines (the proposal's, written here, not read
/// from the binary) and the result.
fn bootstrap_verdict_end(verdict: BootstrapVerdict) -> String {
    let (name, next) = match verdict {
        BootstrapVerdict::Matches { enabled: true } => (
            "matches (enabled: yes)",
            "do not repeat; the credential is usable only when enabled",
        ),
        BootstrapVerdict::Matches { enabled: false } => (
            "matches (enabled: no)",
            "do not repeat; the credential is usable only when enabled",
        ),
        BootstrapVerdict::RepeatBootstrap => ("repeat_bootstrap", "run the same bootstrap"),
        BootstrapVerdict::OtherInstance => (
            "other_instance",
            "bootstrap is still open on another instance ID: this bootstrap did not commit; \
             check the instance ID status prints, then bootstrap with it",
        ),
        BootstrapVerdict::DoesNotMatch => (
            "does_not_match",
            "do not claim the bootstrap committed; stop",
        ),
    };
    format!("verdict: {name}\nnext: {next}\n{STATUS_OK}")
}

/// The end of a `status --reconcile restore` whose verdict is
/// `committed`.
const COMMITTED_END: &str = "verdict: committed\nnext: the replacement's IDs and every revoked ID \
                             are listed; do not repeat\nresult: ok; the service answered; status \
                             changes nothing\n";

/// The lines of a `status` that list `ids`, every revoked ID, followed by
/// the next member.
fn revoked_lines(ids: &[String]) -> String {
    let mut out = format!("\nrevoked_credential_ids: {}\n", ids.len());
    for id in ids {
        out.push_str(&format!("revoked_credential_id: \"{id}\"\n"));
    }
    out.push_str("enrolled_state: ");
    out
}

/// The output of a `restore` of `plan` that revoked `count` credentials
/// and listed `listed`, at the recovery state revision `revision`.
fn restore_output(
    challenge: &ChallengeV2,
    count: usize,
    listed: &[String],
    revision: i64,
) -> String {
    let plan = challenge.plan();
    let complete = listed.len() == count;
    let mut out = format!(
        "admin_id: \"{}\"\ncredential_id: \"{}\"\nbinding_id: \"{}\"\n\
         revoked_credential_count: {count}\nrevoked_credential_ids: {}\n",
        plan.admin_id,
        plan.credential_id,
        plan.binding_id,
        listed.len()
    );
    for id in listed {
        out.push_str(&format!("revoked_credential_id: \"{id}\"\n"));
    }
    out.push_str(&format!(
        "revoked_credential_ids_complete: {}\nrecovery_key_epoch: 2\n\
         recovery_state_revision: {revision}\nresult: ok; the restore committed; do not repeat it",
        if complete { "yes" } else { "no" }
    ));
    if !complete {
        out.push_str(
            "; not every revoked ID is listed: skyoauth-operator status --response FILE with the \
             same socket flags lists every one",
        );
    }
    out.push('\n');
    out
}

/// A relay between the binary and the transport, at a socket of its own
/// (mode 0600, this process's UID, the transport's) in a private
/// directory: it passes the bytes of one connection both ways, unchanged,
/// and keeps the bytes the service sent. Its accept blocks, without a
/// deadline: once the run is over, [`Tap::finish`] wakes an accept still
/// waiting with a connection of its own.
struct Tap {
    path: PathBuf,
    stopped: Arc<AtomicBool>,
    relay: thread::JoinHandle<Vec<u8>>,
    dir: TempDir,
}

impl Tap {
    fn start(server: &Server) -> Self {
        let dir = TempDir::new();
        let path = dir.0.join("tap.sock");
        let listener = UnixListener::bind(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let service = server.path.clone();
        let stopped = Arc::new(AtomicBool::new(false));
        let stop = Arc::clone(&stopped);
        let relay = thread::spawn(move || {
            let (client, _) = listener.accept().expect("the tap's accept");
            drop(listener);
            // Set before `finish`'s own connection: this one is not the
            // binary's, which never came.
            assert!(
                !stop.load(Ordering::SeqCst),
                "the tap accepted no connection from the binary"
            );
            let upstream = UnixStream::connect(&service).unwrap();
            let (mut from_client, mut to_service) =
                (client.try_clone().unwrap(), upstream.try_clone().unwrap());
            let forward = thread::spawn(move || {
                let _ = io::copy(&mut from_client, &mut to_service);
                let _ = to_service.shutdown(Shutdown::Write);
            });
            let (mut from_service, mut to_client) = (upstream, client);
            let mut served = Vec::new();
            let mut buffer = [0_u8; 4096];
            loop {
                let read = from_service.read(&mut buffer).unwrap();
                if read == 0 {
                    break;
                }
                served.extend_from_slice(&buffer[..read]);
                let _ = to_client.write_all(&buffer[..read]);
            }
            let _ = to_client.shutdown(Shutdown::Write);
            forward.join().unwrap();
            served
        });
        Self {
            path,
            stopped,
            relay,
            dir,
        }
    }

    /// The bytes the service sent, once the run is over. A relay still in
    /// its accept is woken by a connection of this test's, after the stop
    /// flag is set, and fails: the binary never connected. Once the relay
    /// has accepted the binary's connection, that connection is refused
    /// (the listener is closed) and ignored.
    fn finish(self) -> Vec<u8> {
        self.stopped.store(true, Ordering::SeqCst);
        let _ = UnixStream::connect(&self.path);
        self.relay.join().expect("the tap's relay")
    }
}

/// The journey of the built binary through the transport, every write and
/// read a run of the binary, the files on the workstation: `status
/// --reconcile bootstrap` before the bootstrap is `repeat_bootstrap`; the
/// bootstrap prints what the service wrote; a repeat is `conflict` (exit
/// 1, with the hint to reconcile); the reconcile with the same flags
/// `matches (enabled: yes)`, the library's verdict of the same state; the
/// issue writes the service's reply line to `--out` verbatim (as a relay
/// saw it), a new file of mode 0600, which `verify-challenge` confirms
/// offline and `sign` signs with a seed file into the response the
/// library would make; the preview and the restore print the plan's
/// replacement, the restore every ID it revoked
/// (`revoked_credential_ids_complete: yes`); a repeat is `not_restorable`
/// (exit 1, with the hint); the restore's reconcile is `committed` and
/// lists every revoked ID through the walk; the bootstrap's then
/// `does_not_match`. Every `status` prints the transport's clock as
/// `server_time`. Every exit code is within 0 to 6, every output
/// printable ASCII, and no output holds what [`secrets`] lists, in the
/// forms it lists (the recovery public keys in hexadecimal aside, which
/// `status` and `verify-challenge` print by design).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_operator_binary_bootstraps_restores_and_reconciles_through_the_transport() {
    let bin = operator_bin();
    let db = TestDb::create().await;
    let pool = db.pool().await;
    let clock = TestClock::new();
    let now = micros_of(clock.now()).to_string();
    let server = Server::start(&pool, &clock).await;
    let socket = server.path.clone();
    let client = server.client();
    let mut ws = Workstation::new(bin, &server);
    let bootstrap = bootstrap_request();
    let reconciling_bootstrap = StatusRequest::reconciling_bootstrap(&bootstrap);
    let spki_1 = ws.file("operator-1.der", &spki(1));
    let spki_2 = ws.file("operator-2.der", &spki(2));
    let bootstrap_flags: Vec<OsString> = vec![
        "--instance-id".into(),
        INSTANCE.into(),
        "--credential-spki".into(),
        spki_1.into(),
        "--trust-anchor".into(),
        ANCHOR.into(),
        "--recovery-key".into(),
        recovery_key(SEED).to_hex().into(),
    ];
    let mut reconcile_bootstrap: Vec<OsString> = vec!["--reconcile".into(), "bootstrap".into()];
    reconcile_bootstrap.extend(bootstrap_flags.iter().cloned());

    // Before the bootstrap: the binary's verdict is the library's.
    let run = ws.online("status", &socket, reconcile_bootstrap.clone());
    assert_server_time(&run, &clock);
    let state = call(|| client.status(&reconciling_bootstrap)).unwrap();
    let verdict = BootstrapVerdict::of(&bootstrap, &state);
    assert_eq!(verdict, BootstrapVerdict::RepeatBootstrap);
    assert_eq!(run.code, 0, "{run:?}");
    assert!(run.stdout.contains("\ninstance_id: null\n"), "{run:?}");
    assert!(
        run.stdout.ends_with(&bootstrap_verdict_end(verdict)),
        "{run:?}"
    );

    // The bootstrap: what the service wrote, which its state names.
    let run = ws.online("bootstrap", &socket, bootstrap_flags.clone());
    let state = call(|| client.status(&reconciling_bootstrap)).unwrap();
    let admin_id = state.enrolled_admin_id.clone().expect("an enrolled admin");
    let credential_id = state
        .enrolled_credential_id
        .clone()
        .expect("an enrolled credential");
    let binding_id = value(&run.stdout, "binding_id").to_owned();
    let binding_admin: String =
        sqlx::query_scalar("SELECT admin_id FROM admin_role_binding WHERE id = $1")
            .bind(&binding_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(binding_admin, admin_id);
    let printed = format!(
        "instance_id: \"{INSTANCE}\"\nadmin_id: \"{admin_id}\"\ncredential_id: \
         \"{credential_id}\"\nbinding_id: \"{binding_id}\"\nrecovery_key_epoch: 1\nresult: ok; \
         the bootstrap committed; keep this output: verify-challenge needs the instance ID and \
         the epoch\n"
    );
    assert_eq!(run.result(), (0, printed.as_str(), ""), "{run:?}");

    // A repeat is refused: bootstrap closes once.
    let run = ws.online("bootstrap", &socket, bootstrap_flags.clone());
    let refused = format!(
        "skyoauth-operator: refused (conflict): {}; if an earlier bootstrap may have committed, \
         run status --reconcile bootstrap with the same flags; or the instance ID may not be \
         the one status prints\n",
        CallError::Refused(ErrorCode::Conflict)
    );
    assert_eq!(run.result(), (1, "", refused.as_str()), "{run:?}");

    // Its reconcile with the same flags: the library's verdict, matches.
    let run = ws.online("status", &socket, reconcile_bootstrap.clone());
    assert_server_time(&run, &clock);
    let state = call(|| client.status(&reconciling_bootstrap)).unwrap();
    let verdict = BootstrapVerdict::of(&bootstrap, &state);
    assert_eq!(verdict, BootstrapVerdict::Matches { enabled: true });
    assert_eq!(run.code, 0, "{run:?}");
    for line in [
        format!("\ninstance_id: \"{INSTANCE}\"\n"),
        "\nrecovery_key_epoch: 1\n".to_owned(),
        "\nenrolled_state: enabled\n".to_owned(),
        format!("\nenrolled_admin_id: \"{admin_id}\"\n"),
        format!("\nenrolled_credential_id: \"{credential_id}\"\n"),
    ] {
        assert!(run.stdout.contains(&line), "{line}: {run:?}");
    }
    assert!(
        run.stdout.ends_with(&bootstrap_verdict_end(verdict)),
        "{run:?}"
    );
    assert_eq!(run.stderr, "");

    // More credentials of the first operator, for the restore to revoke.
    let mut revoked = insert_credentials(&pool, "cred_extra", 5).await;
    revoked.push(credential_id.clone());
    revoked.sort_unstable();

    // The issue, through a relay that keeps what the service sent: `--out`
    // is that line, verbatim, a new file of mode 0600.
    let tap = Tap::start(&server);
    let tap_path = tap.path.clone();
    let tap_dir = tap.dir.0.clone();
    let out = ws.path("challenge");
    let new_key = recovery_key(NEW_SEED).to_hex();
    let identity = public_identity_of_spki(&spki(2)).unwrap();
    let issue_flags: Vec<OsString> = vec![
        "--credential-spki".into(),
        spki_2.into(),
        "--trust-anchor".into(),
        ANCHOR.into(),
        "--new-recovery-key".into(),
        new_key.clone().into(),
        "--out".into(),
        out.clone().into(),
    ];
    let run = ws.online("issue-challenge", &tap_path, issue_flags);
    let served = tap.finish();
    assert!(
        served.ends_with(b"\n"),
        "{:?}",
        String::from_utf8_lossy(&served)
    );
    let line = fs::read(&out).unwrap();
    assert_eq!(
        String::from_utf8_lossy(&line),
        String::from_utf8_lossy(&served),
        "--out is the service's reply line, verbatim"
    );
    assert_eq!(line, served);
    let metadata = fs::symlink_metadata(&out).unwrap();
    assert!(metadata.is_file());
    assert_eq!(metadata.mode() & 0o7777, 0o600);
    let issued = match parse_reply(Op::IssueChallenge, &line) {
        Ok(Reply::Issued(issued)) => issued,
        Ok(_) => panic!("--out is not an issue_challenge reply"),
        Err(err) => panic!("--out is refused: {err:?}"),
    };
    let challenge = parse_challenge_v2(&issued.challenge).unwrap();
    assert_eq!(challenge.operation_id(), issued.operation_id);
    assert_eq!(issued.expires_at, micros_of(clock.now() + TTL));
    let printed = format!(
        "operation_id: \"{}\"\nexpires_at: {}\nexpected_revision: {}\nreplacement_identity: \
         \"{identity}\"\nresult: ok; the challenge was issued and written to --out; check it on \
         the workstation with verify-challenge\n",
        issued.operation_id, issued.expires_at, issued.expected_revision
    );
    assert_eq!(run.result(), (0, printed.as_str(), ""), "{run:?}");

    // Offline: `verify-challenge` confirms the file, and `sign` signs it
    // with the seed file into the response the library would make.
    let expectations: Vec<OsString> = vec![
        "--instance-id".into(),
        INSTANCE.into(),
        "--epoch".into(),
        "1".into(),
        "--replacement-identity".into(),
        identity.clone().into(),
        "--trust-anchor".into(),
        ANCHOR.into(),
        "--new-recovery-key".into(),
        new_key.into(),
        "--now".into(),
        now.clone().into(),
    ];
    let mut arguments: Vec<OsString> = vec![
        "verify-challenge".into(),
        "--challenge".into(),
        out.clone().into(),
    ];
    arguments.extend(expectations.iter().cloned());
    let run = ws.run(arguments);
    let plan = challenge.plan();
    // The keys `M` names: the bootstrap's, which signs, and the new one.
    assert_eq!(
        (
            plan.recovery_public_key.to_hex(),
            plan.new_recovery_public_key.to_hex()
        ),
        (recovery_key(SEED).to_hex(), recovery_key(NEW_SEED).to_hex())
    );
    let printed = format!(
        "clock: --now {now}\noperation_id: \"{}\"\nexpected_revision: {}\nexpires_at: {}\n\
         instance_id: \"{}\"\nrecovery_key_epoch: {}\nadmin_id: \"{}\"\ncredential_id: \"{}\"\n\
         binding_id: \"{}\"\npublic_identity: \"{}\"\ntrust_anchor_ref: \"{}\"\n\
         recovery_key_algorithm: {}\nrecovery_key_identity: {}\n\
         new_recovery_key_algorithm: {}\nnew_recovery_key_identity: {}\n\
         given: instance_id, expires_at, recovery_key_epoch, \
         public_identity, trust_anchor_ref, new_recovery_public_key\nnot checked (generated by \
         the service): admin_id, credential_id, binding_id\nreplacement_confirmed: yes\nresult: \
         ok; every check passed, the replacement is confirmed\n",
        issued.operation_id,
        issued.expected_revision,
        issued.expires_at,
        plan.instance_id,
        plan.recovery_key_epoch,
        plan.admin_id,
        plan.credential_id,
        plan.binding_id,
        plan.public_identity,
        plan.trust_anchor_ref,
        "ed25519",
        IDENTITY,
        "ed25519",
        NEW_IDENTITY,
    );
    assert_eq!(run.result(), (0, printed.as_str(), ""), "{run:?}");

    let seed_file = ws.seed_file(SEED);
    let response_file = ws.path("response");
    let mut arguments: Vec<OsString> = vec![
        "sign".into(),
        "--challenge".into(),
        out.into(),
        "--seed-file".into(),
        seed_file.into(),
        "--out".into(),
        response_file.clone().into(),
    ];
    arguments.extend(expectations);
    let run = ws.run(arguments);
    let printed = format!(
        "clock: --now {now}\noperation_id: \"{}\"\nreplacement_confirmed: yes\nresult: ok; the \
         challenge is signed, the response artifact is written to --out\n",
        issued.operation_id
    );
    assert_eq!(run.result(), (0, printed.as_str(), ""), "{run:?}");
    let response = signed(&challenge, 2, clock.now());
    assert_eq!(
        fs::read(&response_file).unwrap(),
        response_artifact(&response)
    );
    let response_flag: Vec<OsString> = vec!["--response".into(), response_file.into()];

    // The preview and the restore: the plan's replacement.
    let run = ws.online("preview", &socket, response_flag.clone());
    let printed = format!(
        "admin_id: \"{}\"\ncredential_id: \"{}\"\nbinding_id: \"{}\"\nnew_recovery_key_epoch: \
         2\nexpires_at: {}\nresult: ok; the service previewed the restore of this response; \
         nothing was written\n",
        plan.admin_id, plan.credential_id, plan.binding_id, issued.expires_at
    );
    assert_eq!(run.result(), (0, printed.as_str(), ""), "{run:?}");

    let run = ws.online("restore", &socket, response_flag.clone());
    let status = call(|| client.status(&of_operation(&response.operation_id))).unwrap();
    let printed = restore_output(
        &challenge,
        revoked.len(),
        &revoked,
        status.recovery_state_revision.unwrap(),
    );
    assert_eq!(run.result(), (0, printed.as_str(), ""), "{run:?}");
    assert!(
        run.stdout
            .contains("\nrevoked_credential_ids_complete: yes\n")
    );

    // The restore is single use.
    let run = ws.online("restore", &socket, response_flag.clone());
    let refused = format!(
        "skyoauth-operator: refused (not_restorable): {}; if an earlier restore of this challenge \
         may have committed, run status --reconcile restore on the original response\n",
        CallError::Refused(ErrorCode::NotRestorable)
    );
    assert_eq!(run.result(), (1, "", refused.as_str()), "{run:?}");

    // Its reconcile: committed, the library's verdict, with the
    // replacement and every revoked ID, walked.
    let mut rest: Vec<OsString> = vec!["--reconcile".into(), "restore".into()];
    rest.extend(response_flag);
    let run = ws.online("status", &socket, rest);
    assert_server_time(&run, &clock);
    assert_eq!(RestoreVerdict::of(&status), RestoreVerdict::Committed);
    assert_reconciled_restore(&run, &status, &revoked);

    // The bootstrap no longer matches: the recovery key was rotated.
    let run = ws.online("status", &socket, reconcile_bootstrap);
    assert_server_time(&run, &clock);
    let state = call(|| client.status(&reconciling_bootstrap)).unwrap();
    let verdict = BootstrapVerdict::of(&bootstrap, &state);
    assert_eq!(verdict, BootstrapVerdict::DoesNotMatch);
    assert_eq!(run.code, 0, "{run:?}");
    assert!(
        run.stdout.ends_with(&bootstrap_verdict_end(verdict)),
        "{run:?}"
    );

    assert_eq!(ws.runs.len(), 12);
    let hashes = challenge_hashes(&pool, &issued.operation_id).await;
    let mut secret = secrets(
        &response.signature,
        &issued.challenge,
        &hashes,
        &[&socket, &server._dir.0, &tap_path, &tap_dir, &ws.dir.0],
    );
    secret.push(served);
    ws.assert_redacted(&secret, &recovery_keys());

    server.stop().await;
    db.drop([pool]).await;
}

/// The DER `SubjectPublicKeyInfo` prefix of an uncompressed P-256 key; the
/// point's 64 coordinate bytes follow.
const P256_SPKI_PREFIX: [u8; 27] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04,
];

/// Two P-256 keys, as their coordinates: RFC 6979 A.2.5's and RFC 7517 A.1's.
const P256_POINTS: [[u8; 64]; 2] = [
    [
        0x60, 0xfe, 0xd4, 0xba, 0x25, 0x5a, 0x9d, 0x31, 0xc9, 0x61, 0xeb, 0x74, 0xc6, 0x35, 0x6d,
        0x68, 0xc0, 0x49, 0xb8, 0x92, 0x3b, 0x61, 0xfa, 0x6c, 0xe6, 0x69, 0x62, 0x2e, 0x60, 0xf2,
        0x9f, 0xb6, 0x79, 0x03, 0xfe, 0x10, 0x08, 0xb8, 0xbc, 0x99, 0xa4, 0x1a, 0xe9, 0xe9, 0x56,
        0x28, 0xbc, 0x64, 0xf2, 0xf1, 0xb2, 0x0c, 0x2d, 0x7e, 0x9f, 0x51, 0x77, 0xa3, 0xc2, 0x94,
        0xd4, 0x46, 0x22, 0x99,
    ],
    [
        0x30, 0xa0, 0x42, 0x4c, 0xd2, 0x1c, 0x29, 0x44, 0x83, 0x8a, 0x2d, 0x75, 0xc9, 0x2b, 0x37,
        0xe7, 0x6e, 0xa2, 0x0d, 0x9f, 0x00, 0x89, 0x3a, 0x3b, 0x4e, 0xee, 0x8a, 0x3c, 0x0a, 0xaf,
        0xec, 0x3e, 0xe0, 0x4b, 0x65, 0xe9, 0x24, 0x56, 0xd9, 0x88, 0x8b, 0x52, 0xb3, 0x79, 0xbd,
        0xfb, 0xd5, 0x1e, 0xe8, 0x69, 0xef, 0x1f, 0x0f, 0xc6, 0x5b, 0x66, 0x59, 0x69, 0x5b, 0x6c,
        0xce, 0x08, 0x17, 0x23,
    ],
];

/// The DER `SubjectPublicKeyInfo` of the P-256 key `n` of [`P256_POINTS`].
fn p256_spki(n: usize) -> Vec<u8> {
    [&P256_SPKI_PREFIX[..], &P256_POINTS[n][..]].concat()
}

/// The `admin_credential.use_flagged_algorithm` events, oldest first.
async fn flagged_events(pool: &PgPool) -> Vec<(i64, Option<String>, String, String)> {
    sqlx::query_as(
        "SELECT sequence, tenant_id, actor, object_id FROM audit_event \
         WHERE action = 'admin_credential.use_flagged_algorithm' ORDER BY sequence",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

/// A policy that flags P-256, through the binary end to end: bootstrap of a
/// P-256 key and issue of a challenge for a P-256 replacement each succeed and
/// write no flagged-use event (WARN only); `verify-challenge` and `sign` are
/// offline and unchanged; the preview succeeds and writes nothing; the restore
/// succeeds and appends `admin_credential.use_flagged_algorithm` last,
/// instance-scoped, its object the replacement credential, its actor the
/// restore's. It is the only flagged-use event of the run.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_flagged_p256_key_bootstraps_issues_and_restores_through_the_binary() {
    let bin = operator_bin();
    let db = TestDb::create().await;
    let pool = db.pool().await;
    sqlx::query(
        "INSERT INTO instance_security_policy (instance_id, signature_algorithm_policy) \
         VALUES ($1, 'ed25519=allowed,p256=flagged,p384=allowed,p521=allowed,rsa=allowed,\
         rsa2048=allowed')",
    )
    .bind(INSTANCE)
    .execute(&pool)
    .await
    .unwrap();
    let clock = TestClock::new();
    let now = micros_of(clock.now()).to_string();
    let server = Server::start(&pool, &clock).await;
    let socket = server.path.clone();
    let mut ws = Workstation::new(bin, &server);
    let spki_0 = ws.file("operator-p256-0.der", &p256_spki(0));
    let spki_1 = ws.file("operator-p256-1.der", &p256_spki(1));

    // The bootstrap of a P-256 key: committed, no flagged-use event.
    let run = ws.online(
        "bootstrap",
        &socket,
        vec![
            "--instance-id".into(),
            INSTANCE.into(),
            "--credential-spki".into(),
            spki_0.into(),
            "--trust-anchor".into(),
            ANCHOR.into(),
            "--recovery-key".into(),
            recovery_key(SEED).to_hex().into(),
        ],
    );
    assert_eq!((run.code, run.stderr.as_str()), (0, ""), "{run:?}");
    let bootstrapped = value(&run.stdout, "credential_id").to_owned();
    assert!(flagged_events(&pool).await.is_empty());

    // The issue for a P-256 replacement: issued, no flagged-use event.
    let out = ws.path("challenge");
    let new_key = recovery_key(NEW_SEED).to_hex();
    let identity = public_identity_of_spki(&p256_spki(1)).unwrap();
    let run = ws.online(
        "issue-challenge",
        &socket,
        vec![
            "--credential-spki".into(),
            spki_1.into(),
            "--trust-anchor".into(),
            ANCHOR.into(),
            "--new-recovery-key".into(),
            new_key.clone().into(),
            "--out".into(),
            out.clone().into(),
        ],
    );
    assert_eq!((run.code, run.stderr.as_str()), (0, ""), "{run:?}");
    assert_eq!(value(&run.stdout, "replacement_identity"), identity);
    let operation_id = value(&run.stdout, "operation_id").to_owned();
    let expires_at: i64 = value(&run.stdout, "expires_at").parse().unwrap();
    assert_eq!(expires_at, micros_of(clock.now() + TTL));
    assert!(flagged_events(&pool).await.is_empty());

    // Offline: the challenge is confirmed and signed, as for any key.
    let expectations: Vec<OsString> = vec![
        "--instance-id".into(),
        INSTANCE.into(),
        "--epoch".into(),
        "1".into(),
        "--replacement-identity".into(),
        identity.into(),
        "--trust-anchor".into(),
        ANCHOR.into(),
        "--new-recovery-key".into(),
        new_key.into(),
        "--now".into(),
        now.into(),
    ];
    let mut arguments: Vec<OsString> = vec![
        "verify-challenge".into(),
        "--challenge".into(),
        out.clone().into(),
    ];
    arguments.extend(expectations.iter().cloned());
    let run = ws.run(arguments);
    assert_eq!((run.code, run.stderr.as_str()), (0, ""), "{run:?}");
    assert!(
        run.stdout.contains("\nreplacement_confirmed: yes\n"),
        "{run:?}"
    );
    let replacement = value(&run.stdout, "credential_id").to_owned();
    assert_ne!(replacement, bootstrapped);

    let seed_file = ws.seed_file(SEED);
    let response_file = ws.path("response");
    let mut arguments: Vec<OsString> = vec![
        "sign".into(),
        "--challenge".into(),
        out.clone().into(),
        "--seed-file".into(),
        seed_file.into(),
        "--out".into(),
        response_file.clone().into(),
    ];
    arguments.extend(expectations);
    let run = ws.run(arguments);
    assert_eq!((run.code, run.stderr.as_str()), (0, ""), "{run:?}");
    let response_flag: Vec<OsString> = vec!["--response".into(), response_file.clone().into()];

    // The preview: the replacement, and nothing written.
    let before = ledger(&pool).await;
    let run = ws.online("preview", &socket, response_flag.clone());
    assert_eq!((run.code, run.stderr.as_str()), (0, ""), "{run:?}");
    assert_eq!(value(&run.stdout, "credential_id"), replacement);
    assert_unchanged("the preview", &before, &ledger(&pool).await);
    assert!(flagged_events(&pool).await.is_empty());

    // The restore: committed, its flagged-use event last.
    let run = ws.online("restore", &socket, response_flag);
    assert_eq!((run.code, run.stderr.as_str()), (0, ""), "{run:?}");
    assert_eq!(value(&run.stdout, "credential_id"), replacement);
    let last = audit_head(&pool).await;
    let restore_actor: String =
        sqlx::query_scalar("SELECT actor FROM audit_event WHERE action = 'admin_identity.restore'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        flagged_events(&pool).await,
        [(last, None, restore_actor, replacement.clone())]
    );
    let key_algorithm: String =
        sqlx::query_scalar("SELECT key_algorithm FROM admin_credential WHERE id = $1")
            .bind(&replacement)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(key_algorithm, "p256");

    // Nothing printed shows a secret: the P-256 keys' DER and points too.
    let hashes = challenge_hashes(&pool, &operation_id).await;
    let (message, signature) = challenge_and_signature(&out, &response_file);
    let mut secret = secrets(
        &signature,
        &message,
        &hashes,
        &[&socket, &server._dir.0, &ws.dir.0],
    );
    for n in 0..2 {
        let der = p256_spki(n);
        // The DER, the SEC1 point (its leading 0x04 byte too) and its
        // 64 coordinate bytes.
        for bytes in [
            &der[..],
            &der[P256_SPKI_PREFIX.len() - 1..],
            &der[P256_SPKI_PREFIX.len()..],
        ] {
            secret.push(bytes.to_vec());
            secret.extend(hex_forms(bytes));
            secret.extend(debug_forms(bytes));
        }
    }
    ws.assert_redacted(&secret, &recovery_keys());

    server.stop().await;
    db.drop([pool]).await;
}

/// The message `M` of the challenge file `challenge` (the `--out` of
/// `issue-challenge`: the reply line) and the signature of the response
/// file `response` (`sign`'s `--out`: its hexadecimal).
fn challenge_and_signature(challenge: &Path, response: &Path) -> (Vec<u8>, [u8; 64]) {
    let line = std::fs::read(challenge).unwrap();
    let issued = match parse_reply(Op::IssueChallenge, &line) {
        Ok(Reply::Issued(issued)) => issued,
        other => panic!("--out is not an issue_challenge reply: {other:?}"),
    };
    let artifact: serde_json::Value =
        serde_json::from_slice(&std::fs::read(response).unwrap()).unwrap();
    let shown = artifact["signature"].as_str().unwrap();
    let mut signature = [0u8; 64];
    assert_eq!(shown.len(), 128);
    for (byte, pair) in signature.iter_mut().zip(shown.as_bytes().chunks(2)) {
        *byte = u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap();
    }
    (
        parse_challenge_v2(&issued.challenge)
            .unwrap()
            .message()
            .to_vec(),
        signature,
    )
}

/// The member names of the JSON object `line`, in the order it sends
/// them: the reply's shape, which the operator's parser takes exactly
/// (`operator/src/local/wire.rs`: the success's members in their order, or
/// the single `error`).
fn member_names(line: &[u8]) -> Vec<String> {
    serde_json::from_slice::<serde_json::Value>(line)
        .unwrap()
        .as_object()
        .expect("a reply is a JSON object");
    // `serde_json` here keeps no member order: scan the text. A member
    // name is a string at depth 1 that a colon follows.
    let (mut names, mut depth, mut at) = (Vec::new(), 0_usize, 0_usize);
    while at < line.len() {
        match line[at] {
            b'{' | b'[' => depth += 1,
            b'}' | b']' => depth -= 1,
            b'"' => {
                let start = at;
                at += 1;
                while line[at] != b'"' {
                    at += if line[at] == b'\\' { 2 } else { 1 };
                }
                let after = line[at + 1..]
                    .iter()
                    .find(|byte| !byte.is_ascii_whitespace());
                if depth == 1 && after == Some(&b':') {
                    let quoted = std::str::from_utf8(&line[start..=at]).unwrap();
                    names.push(serde_json::from_str::<String>(quoted).unwrap());
                }
            }
            _ => {}
        }
        at += 1;
    }
    names
}

/// One run of `command` through a relay: the run and the line the service
/// sent for it.
fn tapped(
    ws: &mut Workstation,
    server: &Server,
    command: &str,
    flags: Vec<OsString>,
) -> (Run, Vec<u8>) {
    let tap = Tap::start(server);
    let run = ws.online(command, &tap.path.clone(), flags);
    let served = tap.finish();
    assert!(served.ends_with(b"\n"), "{run:?}");
    (run, served)
}

/// The journey of a P-256 key through the binary (bootstrap, issue, sign,
/// restore) under `policy` (the policy row's text, or none: the defaults):
/// the member names of each of the three replies the service sent, in
/// order.
async fn p256_reply_shapes(policy: Option<&str>) -> (Vec<(&'static str, Vec<String>)>, Vec<Run>) {
    let bin = operator_bin();
    let db = TestDb::create().await;
    let pool = db.pool().await;
    if let Some(policy) = policy {
        sqlx::query(
            "INSERT INTO instance_security_policy (instance_id, signature_algorithm_policy) \
             VALUES ($1, $2)",
        )
        .bind(INSTANCE)
        .bind(policy)
        .execute(&pool)
        .await
        .unwrap();
    }
    let clock = TestClock::new();
    let now = micros_of(clock.now()).to_string();
    let server = Server::start(&pool, &clock).await;
    let mut ws = Workstation::new(bin, &server);
    let spki_0 = ws.file("operator-p256-0.der", &p256_spki(0));
    let spki_1 = ws.file("operator-p256-1.der", &p256_spki(1));
    let (mut shapes, mut runs) = (Vec::new(), Vec::new());

    let (run, served) = tapped(
        &mut ws,
        &server,
        "bootstrap",
        vec![
            "--instance-id".into(),
            INSTANCE.into(),
            "--credential-spki".into(),
            spki_0.into(),
            "--trust-anchor".into(),
            ANCHOR.into(),
            "--recovery-key".into(),
            recovery_key(SEED).to_hex().into(),
        ],
    );
    shapes.push(("bootstrap", member_names(&served)));
    runs.push(run);

    let out = ws.path("challenge");
    let new_key = recovery_key(NEW_SEED).to_hex();
    let identity = public_identity_of_spki(&p256_spki(1)).unwrap();
    let (run, served) = tapped(
        &mut ws,
        &server,
        "issue-challenge",
        vec![
            "--credential-spki".into(),
            spki_1.into(),
            "--trust-anchor".into(),
            ANCHOR.into(),
            "--new-recovery-key".into(),
            new_key.clone().into(),
            "--out".into(),
            out.clone().into(),
        ],
    );
    shapes.push(("issue-challenge", member_names(&served)));
    let issued = run.code == 0;
    runs.push(run);
    if !issued {
        // The shapes are compared first, then the runs: a reply of
        // another shape is named before the exit code of the parser.
        return (shapes, runs);
    }

    let seed_file = ws.seed_file(SEED);
    let response_file = ws.path("response");
    let signed_run = ws.run(vec![
        "sign".into(),
        "--challenge".into(),
        out.into(),
        "--seed-file".into(),
        seed_file.into(),
        "--out".into(),
        response_file.clone().into(),
        "--instance-id".into(),
        INSTANCE.into(),
        "--epoch".into(),
        "1".into(),
        "--replacement-identity".into(),
        identity.into(),
        "--trust-anchor".into(),
        ANCHOR.into(),
        "--new-recovery-key".into(),
        new_key.into(),
        "--now".into(),
        now.into(),
    ]);
    assert_eq!(
        (signed_run.code, signed_run.stderr.as_str()),
        (0, ""),
        "{signed_run:?}"
    );

    let (run, served) = tapped(
        &mut ws,
        &server,
        "restore",
        vec!["--response".into(), response_file.into()],
    );
    shapes.push(("restore", member_names(&served)));
    runs.push(run);

    server.stop().await;
    db.drop([pool]).await;
    (shapes, runs)
}

/// The local socket's v1 replies keep their shape under `p256 = flagged`
/// (`docs/proposals/signature-algorithm-policy.md`, section 4: no
/// `warnings` member). The member names of the bootstrap's, the issue's
/// and the restore's replies, in order, for a P-256 key, are the same
/// under the defaults and under the flagged policy, so a member added
/// under a flagged key fails here by its name, not as an exit code of the
/// binary's exact parser.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_local_replies_for_a_flagged_p256_key_have_the_members_of_the_defaults() {
    let (defaults, default_runs) = p256_reply_shapes(None).await;
    let (flagged, flagged_runs) = p256_reply_shapes(Some(
        "ed25519=allowed,p256=flagged,p384=allowed,p521=allowed,rsa=allowed,rsa2048=allowed",
    ))
    .await;
    for (command, members) in &defaults {
        assert!(members.len() > 1, "{command}: {members:?}");
        assert!(
            !members.iter().any(|name| name == "warnings"),
            "{command}: {members:?}"
        );
    }
    assert_eq!(flagged, defaults);
    assert_eq!(defaults.len(), 3);
    // And the binary's exact parser took every reply.
    assert_eq!(default_runs.len(), 3);
    for run in default_runs.iter().chain(&flagged_runs) {
        assert_eq!((run.code, run.stderr.as_str()), (0, ""), "{run:?}");
    }
}

/// The first line of a `status` of the binary: `server_time`, the
/// transport's clock in microseconds, exactly.
fn assert_server_time(run: &Run, clock: &TestClock) {
    let line = format!("server_time: {}\n", micros_of(clock.now()));
    assert!(run.stdout.starts_with(&line), "{line}: {run:?}");
}

/// A `status --reconcile restore` of the binary that succeeded on the
/// restored operation `status` (the library's read of it): `committed`,
/// with the replacement and `revoked`, every revoked ID in byte order.
fn assert_reconciled_restore(run: &Run, status: &Status, revoked: &[String]) {
    assert_eq!(run.code, 0, "{run:?}");
    assert_eq!(run.stderr, "");
    for line in [
        "\noperation_state: restored\n".to_owned(),
        format!("\nadmin_id: \"{}\"\n", status.admin_id.as_deref().unwrap()),
        format!(
            "\ncredential_id: \"{}\"\n",
            status.credential_id.as_deref().unwrap()
        ),
        format!(
            "\nbinding_id: \"{}\"\n",
            status.binding_id.as_deref().unwrap()
        ),
        format!("\nrevoked_credential_count: {}\n", revoked.len()),
        revoked_lines(revoked),
    ] {
        assert!(run.stdout.contains(&line), "{line}: {run:?}");
    }
    assert!(run.stdout.ends_with(COMMITTED_END), "{run:?}");
}

/// The binary's restore and walk over more than a page: a restore that
/// revoked 2001 credentials (2000 and the bootstrap's) prints the first
/// page of 1000 and `revoked_credential_ids_complete: no`, with the
/// command that lists every one; `status --reconcile restore` and `status
/// --response` list all 2001, in byte order, read over three pages. The
/// bootstrap, the issue and the signature are the library's here.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_operator_binary_lists_every_page_of_a_restore_through_the_transport() {
    let bin = operator_bin();
    let db = TestDb::create().await;
    let pool = db.pool().await;
    let clock = TestClock::new();
    let server = Server::start(&pool, &clock).await;
    let socket = server.path.clone();
    let client = server.client();
    let mut ws = Workstation::new(bin, &server);
    let bootstrapped = call(|| client.bootstrap(&bootstrap_request())).unwrap();
    let mut revoked = insert_credentials(&pool, "cred_b", 2 * PAGE).await;
    revoked.push(bootstrapped.credential_id);
    revoked.sort_unstable();
    let challenge = call(|| client.issue_challenge(&issue_request(2))).unwrap();
    let response = signed(&challenge, 2, clock.now());
    let response_file = ws.file("response", &response_artifact(&response));
    let response_flag: Vec<OsString> = vec!["--response".into(), response_file.into()];

    let run = ws.online("restore", &socket, response_flag.clone());
    let status = call(|| client.status(&of_operation(&response.operation_id))).unwrap();
    let printed = restore_output(
        &challenge,
        revoked.len(),
        &revoked[..PAGE],
        status.recovery_state_revision.unwrap(),
    );
    assert_eq!(run.result(), (0, printed.as_str(), ""), "{run:?}");
    assert!(
        run.stdout
            .contains("\nrevoked_credential_ids_complete: no\n")
    );

    let mut rest: Vec<OsString> = vec!["--reconcile".into(), "restore".into()];
    rest.extend(response_flag.iter().cloned());
    let run = ws.online("status", &socket, rest);
    assert_server_time(&run, &clock);
    assert_eq!(RestoreVerdict::of(&status), RestoreVerdict::Committed);
    assert_eq!(revoked.len(), 2 * PAGE + 1);
    assert_reconciled_restore(&run, &status, &revoked);

    // Without the reconcile: the same list, and no verdict.
    let run = ws.online("status", &socket, response_flag);
    assert_server_time(&run, &clock);
    assert_eq!(run.code, 0, "{run:?}");
    assert!(run.stdout.contains(&revoked_lines(&revoked)), "{run:?}");
    assert!(run.stdout.ends_with(&format!("\n{STATUS_OK}")), "{run:?}");
    assert!(!run.stdout.contains("verdict:"), "{run:?}");

    let hashes = challenge_hashes(&pool, challenge.operation_id()).await;
    ws.assert_redacted(
        &secrets(
            &response.signature,
            challenge.message(),
            &hashes,
            &[&socket, &server._dir.0, &ws.dir.0],
        ),
        &recovery_keys(),
    );

    server.stop().await;
    db.drop([pool]).await;
}
