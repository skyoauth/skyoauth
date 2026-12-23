//! A32's concurrent and reopened bootstrap with the built
//! `skyoauth-operator` binary as the client of the deployment-local
//! transport.
//!
//! The binary, the stage and the stored-state checks are
//! [`super::binary_local_fixture`]'s: the transport on a socket of this
//! process's UID and the admin listener over mutual TLS, on one fresh
//! database per test; every refusal is checked against the shared ledger
//! (`security::ledger`), taken before it. The binary is the file
//! `SKYOAUTH_OPERATOR_BIN` names, which must be set: the tests fail, never
//! skip, without it.
//!
//! - 8 binary bootstraps released together by a gate across two transports
//!   on one database (two replicas): exactly one wins
//!   (`a32_neg_concurrent_binary_bootstraps_across_replicas_have_one_winner`).
//! - A closed bootstrap that no binary bootstrap reopens: as enrolled,
//!   after each lever, after a restore and on a new transport over a fresh
//!   pool (`a32_neg_a_closed_bootstrap_is_not_reopened_through_the_binary`).

use std::{
    ffi::OsString,
    fs,
    io::{Read as _, Write as _},
    net::Shutdown,
    os::unix::{
        fs::PermissionsExt as _,
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    sync::{
        Arc, Barrier,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, UNIX_EPOCH},
};

use skyoauth_operator::local::BootstrapRequest;
use skyoauth_scenarios::pg::TestDb;
use skyoauth_service::persistence::registry::{self, AdminRole, AdminRoleBindingChanges};

use super::{
    a22_binary::Run,
    binary_local_fixture::{
        Bootstrapped, Dir, INSTANCE, Local, NEW_LEAF, NEW_SEED, SEED, Stage, assert_only_bootstrap,
        authorize, bootstrap_conflict, instance, recovery_seed, stage,
    },
    ledger::{assert_unchanged, ledger},
    local_fixture::{RAW_WAIT, ROLES, Server, T0, TestClock, call, recovery_key, spki},
    tls_fixture::{CLIENT_CA_2_REF, CLIENT_CA_REF},
};

// ---------------------------------------------------------------------------
// Concurrent bootstrap

/// A relay at a socket of its own (mode 0600, this process's UID, in a
/// private directory) that holds the binaries' connections until `clients`
/// have connected and sent their request (each binary writes its line and
/// ends its write half), then sends every request upstream at once, from a
/// thread of its own released by a barrier, connection `i` to
/// `upstreams[i % len]`, and relays each reply back unchanged. Its accept
/// blocks without a deadline: once the runs are over, [`Gate::finish`]
/// wakes an accept still waiting with a connection of its own, and fails.
struct Gate {
    path: PathBuf,
    stopped: Arc<AtomicBool>,
    relay: thread::JoinHandle<usize>,
    _dir: Dir,
}

impl Gate {
    fn start(clients: usize, upstreams: Vec<PathBuf>) -> Self {
        let dir = Dir::new("gate");
        let path = dir.0.join("gate.sock");
        let listener = UnixListener::bind(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let stopped = Arc::new(AtomicBool::new(false));
        let stop = Arc::clone(&stopped);
        let relay = thread::spawn(move || {
            let mut held = Vec::new();
            while held.len() < clients {
                let (mut stream, _) = listener.accept().expect("the gate's accept");
                assert!(
                    !stop.load(Ordering::SeqCst),
                    "the gate held {} of {clients} connections when the runs ended",
                    held.len()
                );
                stream.set_read_timeout(Some(RAW_WAIT)).unwrap();
                let mut request = Vec::new();
                stream.read_to_end(&mut request).unwrap();
                held.push((stream, request));
            }
            drop(listener);
            let barrier = Barrier::new(clients);
            thread::scope(|scope| {
                for (at, (mut client, request)) in held.into_iter().enumerate() {
                    let upstream = &upstreams[at % upstreams.len()];
                    let barrier = &barrier;
                    scope.spawn(move || {
                        barrier.wait();
                        let mut service = UnixStream::connect(upstream).unwrap();
                        service.set_read_timeout(Some(RAW_WAIT)).unwrap();
                        service.write_all(&request).unwrap();
                        service.shutdown(Shutdown::Write).unwrap();
                        let mut reply = Vec::new();
                        service.read_to_end(&mut reply).unwrap();
                        let _ = client.write_all(&reply);
                        let _ = client.shutdown(Shutdown::Write);
                    });
                }
            });
            clients
        });
        Self {
            path,
            stopped,
            relay,
            _dir: dir,
        }
    }

    /// The number of connections relayed, once the runs are over.
    fn finish(self) -> usize {
        self.stopped.store(true, Ordering::SeqCst);
        let _ = UnixStream::connect(&self.path);
        self.relay.join().expect("the gate's relay")
    }
}

/// 8 bootstraps through the binary, each a process of its own with its own
/// operator key, recovery key and instance ID (in the first database) or
/// one instance ID shared by all (in the second, so a loser is refused by
/// the closure and not by the instance), held by a [`Gate`] until all 8
/// have sent their request, then released together, alternately to two
/// transports on one database, each on a pool of its own with IDs of its
/// own seed (two replicas). In each database exactly one run exits 0 with
/// the IDs the service wrote and the 7 others are `conflict`; the database
/// holds the winner's rows only, no loser's key authorizes any role, the
/// recovery state is the winner's and the audit chain is intact at 1. The
/// gate relays exactly 8 connections: one per run. Which run wins is not
/// asserted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a32_neg_concurrent_binary_bootstraps_across_replicas_have_one_winner() {
    const CLIENTS: u8 = 8;
    for round in 0..2u8 {
        let mut db = TestDb::create().await;
        let pool = db.pool().await;
        let pools = [db.runtime_pool(4).await.1, db.runtime_pool(4).await.1];
        let clock = TestClock::new();
        let replicas = [
            Server::start_with_seed(&pools[0], &clock, 1).await,
            Server::start_with_seed(&pools[1], &clock, 2).await,
        ];
        let local = Local::new(&replicas[0]);
        let base = 40 + round * CLIENTS;
        let requests: Vec<BootstrapRequest> = (base..base + CLIENTS)
            .map(|n| BootstrapRequest {
                instance_id: instance(if round == 1 { base } else { n }),
                credential_spki: spki(n),
                trust_anchor_ref: CLIENT_CA_REF.into(),
                recovery_public_key: recovery_key(recovery_seed(n)),
            })
            .collect();
        let empty = ledger(&pool).await;
        let gate = Gate::start(
            usize::from(CLIENTS),
            replicas
                .iter()
                .map(|replica| replica.path().to_path_buf())
                .collect(),
        );
        let arguments: Vec<Vec<OsString>> = requests
            .iter()
            .map(|request| local.arguments("bootstrap", &gate.path, local.bootstrap_flags(request)))
            .collect();
        let runs: Vec<Run> = call(|| {
            thread::scope(|scope| {
                let threads: Vec<_> = arguments
                    .into_iter()
                    .map(|arguments| {
                        let (local, gate_path) = (&local, gate.path.as_path());
                        scope.spawn(move || local.run_at(arguments, Some(gate_path)))
                    })
                    .collect();
                threads
                    .into_iter()
                    .map(|thread| thread.join().unwrap())
                    .collect()
            })
        });
        assert_eq!(gate.finish(), usize::from(CLIENTS), "round {round}");

        let winners: Vec<usize> = (0..runs.len()).filter(|&at| runs[at].code == 0).collect();
        assert_eq!(winners.len(), 1, "round {round}: {runs:?}");
        let winner = winners[0];
        for (at, run) in runs.iter().enumerate() {
            if at != winner {
                assert_eq!(*run, bootstrap_conflict(), "round {round}: run {at}");
            }
        }
        let ids = Bootstrapped::of(&runs[winner].stdout);
        assert_eq!(
            runs[winner].stdout,
            ids.printed(&requests[winner].instance_id),
            "round {round}"
        );
        assert_only_bootstrap(&pool, &empty, &ids, &requests[winner]).await;
        for (at, request) in requests.iter().enumerate() {
            if at == winner {
                continue;
            }
            for role in ROLES {
                assert_eq!(
                    authorize(&pool, &request.credential_spki, role).await,
                    None,
                    "round {round}: loser {at}: {role}"
                );
            }
        }
        let [first, second] = replicas;
        first.stop().await;
        second.stop().await;
        let [first_pool, second_pool] = pools;
        db.drop([pool, first_pool, second_pool]).await;
    }
}

// ---------------------------------------------------------------------------
// Reopened bootstrap

/// Valid bootstraps against the closed bootstrap of `first`: the same
/// request, one with new keys and a new instance ID, one that reuses the
/// first operator key (with a new instance ID and recovery key), and one of
/// the first instance ID with new keys; `step` keeps each call's new keys
/// apart.
fn attempts(first: &BootstrapRequest, step: u8) -> Vec<(&'static str, BootstrapRequest)> {
    let n = 100 + 4 * step;
    let fresh = |n: u8, instance_id: &str| BootstrapRequest {
        instance_id: instance_id.into(),
        credential_spki: spki(n),
        trust_anchor_ref: CLIENT_CA_REF.into(),
        recovery_public_key: recovery_key(recovery_seed(n)),
    };
    vec![
        ("the same request", first.clone()),
        ("new keys and a new instance ID", fresh(n, &instance(n))),
        (
            "the first operator key",
            BootstrapRequest {
                credential_spki: first.credential_spki.clone(),
                ..fresh(n + 1, &instance(n + 1))
            },
        ),
        (
            "the first instance ID with new keys",
            fresh(n + 2, &first.instance_id),
        ),
    ]
}

/// Every bootstrap of [`attempts`] through the binary is `conflict` and
/// writes nothing; the binary's `status --reconcile bootstrap` of `first`
/// is `matches` (enabled as `enabled` says) or, once a restore rotated the
/// recovery key, `does_not_match`, never `repeat_bootstrap`.
async fn assert_stays_closed(
    stage: &Stage,
    socket: &Path,
    first: &BootstrapRequest,
    verdict: &str,
    step: u8,
) {
    let before = ledger(&stage.pool).await;
    for (what, attempt) in attempts(first, step) {
        let run = stage.local.bootstrap(socket, &attempt);
        assert_eq!(run, bootstrap_conflict(), "step {step}: {what}");
    }
    let mut rest: Vec<OsString> = vec!["--reconcile".into(), "bootstrap".into()];
    rest.extend(stage.local.bootstrap_flags(first));
    let run = stage.local.online("status", socket, rest);
    assert_eq!(
        (run.code, run.stderr.as_str()),
        (0, ""),
        "step {step}: {run:?}"
    );
    assert!(
        run.stdout.contains(&format!("\nverdict: {verdict}\n")),
        "step {step}: {run:?}"
    );
    assert!(
        run.stdout
            .ends_with("result: ok; the service answered; status changes nothing\n"),
        "step {step}: {run:?}"
    );
    assert_unchanged(&format!("step {step}"), &before, &ledger(&stage.pool).await);
}

/// A bootstrap through the binary closes it for good: with the operator as
/// enrolled, after its identity is disabled, its credential revoked and
/// its binding disabled (one after another, through
/// `registry::test_support`, so no key authorizes a `security_admin`),
/// after a restore through the binary (which needs no enabled operator),
/// and through a new transport on a fresh pool of the same database, as
/// after a restart of the transport, every valid bootstrap of
/// [`attempts`] is `conflict` and writes nothing, and the bootstrap's
/// reconcile never says to repeat it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a32_neg_a_closed_bootstrap_is_not_reopened_through_the_binary() {
    let mut stage = stage().await;
    let first = stage.first_bootstrap();
    let ids = stage.bootstrap(&first).await;
    let socket = stage.server.path().to_path_buf();
    assert_stays_closed(&stage, &socket, &first, "matches (enabled: yes)", 0).await;

    registry::test_support::disable_admin_identity(&stage.pool, &ids.admin_id)
        .await
        .unwrap();
    assert_stays_closed(&stage, &socket, &first, "matches (enabled: yes)", 1).await;
    registry::test_support::revoke_admin_credential(
        &stage.pool,
        &ids.credential_id,
        UNIX_EPOCH + T0,
    )
    .await
    .unwrap();
    assert_stays_closed(&stage, &socket, &first, "matches (enabled: no)", 2).await;
    let binding = registry::get_admin_role_binding(&stage.pool, &ids.binding_id)
        .await
        .unwrap();
    registry::test_support::update_admin_role_binding(
        &stage.pool,
        &ids.binding_id,
        binding.revision,
        &AdminRoleBindingChanges {
            status: registry::Status::Disabled,
        },
    )
    .await
    .unwrap();
    assert_eq!(
        authorize(
            &stage.pool,
            &first.credential_spki,
            AdminRole::SecurityAdmin
        )
        .await,
        None
    );
    assert_stays_closed(&stage, &socket, &first, "matches (enabled: no)", 3).await;

    // The restore revokes no credential: the only one is revoked already,
    // a second before it (a restore lists the credentials revoked at its
    // own microsecond: identity-registry 5.2, "Restoration").
    stage.clock.advance(Duration::from_secs(1));
    let new_spki = stage.leaf_spki(NEW_LEAF);
    let issue = stage.issue(&new_spki, CLIENT_CA_2_REF, NEW_SEED, 1);
    let response = stage.sign(&issue, SEED);
    stage.restore(&issue, &response, &[], 2);
    assert_stays_closed(&stage, &socket, &first, "does_not_match", 4).await;

    // A new transport on a fresh pool of the same database.
    let (_, pool) = stage.db.runtime_pool(4).await;
    let server = Server::start(&pool, &stage.clock).await;
    let socket = server.path().to_path_buf();
    let old = std::mem::replace(&mut stage.server, server);
    old.stop().await;
    let old_pool = std::mem::replace(&mut stage.socket_pool, pool);
    old_pool.close().await;
    assert_stays_closed(&stage, &socket, &first, "does_not_match", 5).await;
    let state = stage.state();
    assert_eq!(
        (state.instance_id.as_deref(), state.recovery_key_epoch),
        (Some(INSTANCE), Some(2))
    );
    stage.finish().await;
}
