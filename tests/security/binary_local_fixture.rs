//! The stage of the A32 tests with the built `skyoauth-operator` binary:
//! bootstrap and recovery run as the operator runs them, as processes,
//! against the service's deployment-local transport
//! ([`LocalTransport`](skyoauth_service::local_transport::LocalTransport))
//! served on a Unix socket (`security::local_fixture`), and the operator
//! the bootstrap or the restore enrolled checked at the service's real admin
//! listener over mutual TLS (`security::tls_fixture`), both on one fresh
//! database per test. Its tests are [`super::a32_binary`] (one bootstrap
//! and a signed recovery; the key a restore revoked),
//! [`super::a32_binary_bootstrap`] (concurrent and reopened bootstrap),
//! [`super::a32_binary_recovery`] (replayed and expired recovery) and
//! [`super::a32_binary_forged`] (forged IdP admin input). A helper module
//! with no tests of its own, not a scenario.
//!
//! **The binary** is the file `SKYOAUTH_OPERATOR_BIN` names
//! (`harness::local_client_round_trip::operator_bin`, which fails when the
//! variable is unset, empty, not absolute or names no file: no test here
//! passes or is skipped without running the binary). Each run goes through
//! coreutils `timeout` with an empty environment and must exit with a code
//! of 0 to 6 and print printable ASCII only
//! (`harness::local_client_round_trip::run_checked`); no run may print a
//! path of the workstation's files or the socket. The local commands' flags,
//! outputs and exit codes are those of `docs/proposals/operator-cli-online.md`
//! ("Commands", "Exit codes", "Unknown outcomes and reconciling"), the
//! remote reads' those of `security::a22_binary` (`Workstation`,
//! `refused`).
//!
//! **The stage** ([`stage`]): the transport at a socket of this process's
//! UID (mode 0600, in a private directory), its clock fixed at
//! [`T0`](super::local_fixture::T0) until a test advances it, its IDs
//! sequential; the admin listener with the fixture's trust anchors
//! [`CLIENT_CA_REF`] (`client_ca`) and [`CLIENT_CA_2_REF`] (`client_ca_2`).
//! The bootstrapped operator's key is the TLS fixture leaf [`BOOT_LEAF`]'s
//! (under [`CLIENT_CA_REF`]) and the replacement a recovery enrolls is
//! [`NEW_LEAF`]'s (under [`CLIENT_CA_2_REF`]), so the binary's remote reads
//! show which key the service accepts; the recovery keys are Ed25519 keys
//! of fixed test seeds, and `sign` reads them from seed files.
//!
//! **Stored state.** Every refusal is checked against the shared ledger
//! (`security::ledger`: every table of the schema and the audit chain's
//! head), taken before it, and the state a success wrote is read through
//! the registry's getters, `authorize_operator` and the transport's
//! `status` (with the library's client).

use std::{
    ffi::OsString,
    fs,
    io::Write as _,
    os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
    time::{Duration, UNIX_EPOCH},
};

use ed25519_dalek::SigningKey;
use serde_json::Value;
use skyoauth_operator::{
    identity::public_identity_of_spki,
    local::{
        BootstrapRequest, CallError, ErrorCode, Issued, Op, OperationState, Reply, ResponseRequest,
        StatusRequest, parse_reply,
    },
    recovery::{ChallengeV2, parse_challenge_v2},
};
use skyoauth_scenarios::pg::TestDb;
use skyoauth_service::persistence::{
    PgPool,
    registry::{self, AdminRole, AuthorizedOperator, ChainVerdict, OperatorRequest, OperatorScope},
};

use super::{
    a22_binary::{Run, Workstation as Remote, refused},
    ledger::{Ledger, assert_unchanged, changed_tables, ledger},
    local_fixture::{Server, T0, TestClock, call, recovery_key},
    tls_fixture::{CLIENT_CA_REF, DEFAULT_BUNDLES, ServedListener},
};
use crate::harness::{
    admin_tls::{Fixture, spki as leaf_spki},
    local_client_round_trip::{operator_bin, run_checked},
};

/// The instance the tests bootstrap, a lowercase hyphenated UUIDv7.
pub(super) const INSTANCE: &str = "019a9f3c-5b2e-7c41-9d8e-0000000a3201";
/// The TLS fixture leaf whose key the bootstrap enrolls, under
/// [`CLIENT_CA_REF`].
pub(super) const BOOT_LEAF: &str = "client_ed25519";
/// The TLS fixture leaf whose key a recovery enrolls, under
/// [`CLIENT_CA_2_REF`].
pub(super) const NEW_LEAF: &str = "client_ca2_ed25519";
/// A TLS fixture leaf under [`CLIENT_CA_REF`] whose key no credential
/// names: a valid chain, no operator.
pub(super) const STRANGER: &str = "client_p256";
/// The seed of the recovery key the bootstrap enrolls.
pub(super) const SEED: [u8; 32] = [0x61; 32];
/// The seed of the recovery key the first restore rotates to.
pub(super) const NEW_SEED: [u8; 32] = [0x62; 32];
/// The seed of the recovery key a second restore rotates to.
pub(super) const THIRD_SEED: [u8; 32] = [0x63; 32];
/// The challenge TTL of the transport's default settings (the wire
/// fixture's `exchange.challenge_ttl_seconds`; identity-registry 5.2,
/// "Challenge TTL and time": 5 minutes by default).
pub(super) const TTL: Duration = Duration::from_secs(300);

/// The transport's time at [`T0`], in whole microseconds.
pub(super) fn t0_micros() -> i64 {
    i64::try_from(T0.as_micros()).unwrap()
}

/// Instance ID number `n`, a lowercase hyphenated UUIDv7.
pub(super) fn instance(n: u8) -> String {
    format!("019a9f3c-5b2e-7c41-9d8e-{n:012x}")
}

/// The seed of recovery key number `n`, none of the named seeds.
pub(super) fn recovery_seed(n: u8) -> [u8; 32] {
    let mut seed = [0xb7; 32];
    seed[31] = n;
    seed
}

/// A fresh private directory under the system's temporary directory, its
/// symbolic links resolved, mode 0700, removed when dropped (the
/// workstation's files, and the gate's socket).
pub(super) struct Dir(pub(super) PathBuf);

impl Dir {
    pub(super) fn new(what: &str) -> Self {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let path = fs::canonicalize(std::env::temp_dir())
            .unwrap()
            .join(format!(
                "skyoauth-a32b-{what}-{}-{}",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::Relaxed)
            ));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// One test's database, the transport and the admin listener serving it,
/// and the operator's workstation for the local commands.
pub(super) struct Stage {
    pub(super) db: TestDb,
    /// The owner's pool, for setup, the ledger and the registry's reads.
    pub(super) pool: PgPool,
    /// The socket transport's own pool, of the runtime login.
    pub(super) socket_pool: PgPool,
    /// The admin listener's own pool, of the runtime login.
    pub(super) served_pool: PgPool,
    pub(super) clock: Arc<TestClock>,
    pub(super) server: Server,
    pub(super) listener: ServedListener,
    pub(super) tls: Fixture,
    pub(super) local: Local,
}

pub(super) async fn stage() -> Stage {
    let mut db = TestDb::create().await;
    let pool = db.pool().await;
    let clock = TestClock::new();
    let (_, socket_pool) = db.runtime_pool(4).await;
    let server = Server::start(&socket_pool, &clock).await;
    let (_, served_pool) = db.runtime_pool(4).await;
    let listener = ServedListener::start(&served_pool, DEFAULT_BUNDLES).await;
    let local = Local::new(&server);
    Stage {
        db,
        pool,
        socket_pool,
        served_pool,
        clock,
        server,
        listener,
        tls: Fixture::load(),
        local,
    }
}

impl Stage {
    /// The DER `SubjectPublicKeyInfo` of the TLS fixture leaf `leaf`.
    pub(super) fn leaf_spki(&self, leaf: &str) -> Vec<u8> {
        leaf_spki(&self.tls, leaf).as_ref().to_vec()
    }

    /// The bootstrap of [`INSTANCE`] with [`BOOT_LEAF`]'s key under
    /// [`CLIENT_CA_REF`] and the recovery key of [`SEED`].
    pub(super) fn first_bootstrap(&self) -> BootstrapRequest {
        BootstrapRequest {
            instance_id: INSTANCE.into(),
            credential_spki: self.leaf_spki(BOOT_LEAF),
            trust_anchor_ref: CLIENT_CA_REF.into(),
            recovery_public_key: recovery_key(SEED),
        }
    }

    /// The binary's remote workstation of `leaf` at the admin listener.
    pub(super) fn remote(&self, leaf: &str) -> Remote {
        Remote::at(&self.tls, self.listener.address(), INSTANCE, leaf)
    }

    /// `remote operations list --json` of `leaf` through the binary: exit
    /// 0, a page of the instance operations, nothing on standard error.
    pub(super) fn assert_reads(&self, leaf: &str) {
        let run = self.remote(leaf).run(&["operations", "list"], &["--json"]);
        assert_eq!((run.code, run.stderr.as_str()), (0, ""), "{leaf}: {run:?}");
        let page: Value = serde_json::from_str(&run.stdout).unwrap();
        assert_eq!(page["result"], "ok", "{leaf}: {run:?}");
        assert!(page["operations"].is_array(), "{leaf}: {run:?}");
    }

    /// `remote operations list` of `leaf` through the binary is the
    /// server's 401: exit 1 `unauthenticated`, and writes nothing.
    pub(super) async fn assert_unauthenticated(&self, leaf: &str) {
        let before = ledger(&self.pool).await;
        let run = self.remote(leaf).run(&["operations", "list"], &[]);
        assert_eq!(run, refused("operations list", "unauthenticated"), "{leaf}");
        assert_unchanged(leaf, &before, &ledger(&self.pool).await);
    }

    /// The bootstrap of `request` through the binary, which must succeed
    /// (exit 0) and print what the service wrote: its IDs.
    pub(super) async fn bootstrap(&self, request: &BootstrapRequest) -> Bootstrapped {
        let run = self.local.bootstrap(self.server.path(), request);
        assert_eq!(run.code, 0, "{run:?}");
        let ids = Bootstrapped::of(&run.stdout);
        assert_eq!(
            run,
            Run {
                code: 0,
                stdout: ids.printed(&request.instance_id),
                stderr: String::new(),
            }
        );
        ids
    }

    /// A bootstrap of `request` through the binary is `conflict` (exit 1,
    /// the proposal's message and hint) and writes nothing.
    pub(super) async fn assert_bootstrap_conflict(&self, request: &BootstrapRequest, what: &str) {
        let before = ledger(&self.pool).await;
        let run = self.local.bootstrap(self.server.path(), request);
        assert_eq!(run, bootstrap_conflict(), "{what}");
        assert_unchanged(what, &before, &ledger(&self.pool).await);
    }

    /// Issues a challenge through the binary for the replacement of the
    /// DER key `spki` under `anchor`, rotating to the key of `new_seed`, and
    /// checks it offline with `verify-challenge` against the instance at
    /// `epoch`: the challenge file, its reply and its challenge.
    pub(super) fn issue(&self, spki: &[u8], anchor: &str, new_seed: [u8; 32], epoch: i64) -> Issue {
        let spki_file = self.local.file(spki);
        let out = self.local.fresh("challenge");
        let identity = public_identity_of_spki(spki).unwrap();
        let new_key = recovery_key(new_seed);
        let run = self.local.online(
            "issue-challenge",
            self.server.path(),
            vec![
                "--credential-spki".into(),
                spki_file.into(),
                "--trust-anchor".into(),
                anchor.into(),
                "--new-recovery-key".into(),
                new_key.to_hex().into(),
                "--out".into(),
                out.clone().into(),
            ],
        );
        let line = fs::read(&out).unwrap();
        let issued = match parse_reply(Op::IssueChallenge, &line) {
            Ok(Reply::Issued(issued)) => issued,
            Ok(_) => panic!("--out is not an issue_challenge reply: {run:?}"),
            Err(err) => panic!("--out is refused: {err:?}: {run:?}"),
        };
        assert_eq!(
            run,
            Run {
                code: 0,
                stdout: format!(
                    "operation_id: \"{}\"\nexpires_at: {}\nexpected_revision: {}\n\
                     replacement_identity: \"{identity}\"\nresult: ok; the challenge was \
                     issued and written to --out; check it on the workstation with \
                     verify-challenge\n",
                    issued.operation_id, issued.expires_at, issued.expected_revision
                ),
                stderr: String::new(),
            }
        );
        let challenge = parse_challenge_v2(&issued.challenge).unwrap();
        let expect = Expect {
            epoch,
            identity,
            anchor: anchor.into(),
            new_key: new_key.to_hex(),
            now: self.now_micros(),
        };
        let mut arguments: Vec<OsString> = vec![
            "verify-challenge".into(),
            "--challenge".into(),
            out.clone().into(),
        ];
        arguments.extend(expect.flags());
        let run = self.local.run(arguments);
        assert_eq!(run.code, 0, "{run:?}");
        assert!(
            run.stdout.ends_with(
                "replacement_confirmed: yes\nresult: ok; every check passed, the replacement is \
                 confirmed\n"
            ),
            "{run:?}"
        );
        Issue {
            file: out,
            issued,
            challenge,
            expect,
        }
    }

    /// `sign` of `issue` with the seed file of `seed` through the binary
    /// (exit 0): the response file.
    pub(super) fn sign(&self, issue: &Issue, seed: [u8; 32]) -> PathBuf {
        let seed_file = self.local.seed_file(seed);
        let out = self.local.fresh("response");
        let mut arguments: Vec<OsString> = vec![
            "sign".into(),
            "--challenge".into(),
            issue.file.clone().into(),
            "--seed-file".into(),
            seed_file.into(),
            "--out".into(),
            out.clone().into(),
        ];
        arguments.extend(issue.expect.flags());
        let run = self.local.run(arguments);
        assert_eq!(
            run,
            Run {
                code: 0,
                stdout: format!(
                    "clock: --now {}\noperation_id: \"{}\"\nreplacement_confirmed: yes\nresult: \
                     ok; the challenge is signed, the response artifact is written to --out\n",
                    issue.expect.now, issue.issued.operation_id
                ),
                stderr: String::new(),
            }
        );
        out
    }

    /// The response file of `issue` signed outside the workstation by the
    /// key of `seed`: pure Ed25519 over `M`, written in the artifact's form
    /// (`sign`'s own refuses some keys, and needs the seed of the key the
    /// plan names; this is the attacker's signature, never a workstation's).
    pub(super) fn raw_response(&self, issue: &Issue, seed: [u8; 32]) -> PathBuf {
        use ed25519_dalek::Signer as _;
        let response = ResponseRequest {
            operation_id: issue.issued.operation_id.clone(),
            signature: SigningKey::from_bytes(&seed)
                .sign(issue.challenge.message())
                .to_bytes()
                .to_vec(),
        };
        let path = self.local.fresh("raw-response");
        fs::write(&path, response_artifact(&response)).unwrap();
        path
    }

    /// `restore --response response` through the binary, which must
    /// succeed with the plan of `issue`, revoking exactly `revoked`
    /// (sorted) and rotating to epoch `epoch`.
    pub(super) fn restore(&self, issue: &Issue, response: &Path, revoked: &[String], epoch: i64) {
        let run = self.local.online(
            "restore",
            self.server.path(),
            vec!["--response".into(), response.into()],
        );
        let status = self.status_of(&issue.issued.operation_id);
        assert_eq!(
            status.operation_state,
            Some(OperationState::Restored),
            "{run:?}"
        );
        let plan = issue.challenge.plan();
        let mut printed = format!(
            "admin_id: \"{}\"\ncredential_id: \"{}\"\nbinding_id: \"{}\"\n\
             revoked_credential_count: {}\nrevoked_credential_ids: {}\n",
            plan.admin_id,
            plan.credential_id,
            plan.binding_id,
            revoked.len(),
            revoked.len()
        );
        for id in revoked {
            printed.push_str(&format!("revoked_credential_id: \"{id}\"\n"));
        }
        printed.push_str(&format!(
            "revoked_credential_ids_complete: yes\nrecovery_key_epoch: {epoch}\n\
             recovery_state_revision: {}\nresult: ok; the restore committed; do not repeat it\n",
            status.recovery_state_revision.unwrap()
        ));
        assert_eq!(
            run,
            Run {
                code: 0,
                stdout: printed,
                stderr: String::new(),
            }
        );
    }

    /// `preview` and `restore` of `response` through the binary are each
    /// exit 1 `not_restorable` (the restore with the proposal's hint), and
    /// neither writes anything.
    pub(super) async fn assert_not_restorable(&self, response: &Path, what: &str) {
        let before = ledger(&self.pool).await;
        let flags = || -> Vec<OsString> { vec!["--response".into(), response.into()] };
        let run = self.local.online("preview", self.server.path(), flags());
        assert_eq!(run, preview_not_restorable(), "{what}: preview");
        let run = self.local.online("restore", self.server.path(), flags());
        assert_eq!(run, restore_not_restorable(), "{what}: restore");
        assert_unchanged(what, &before, &ledger(&self.pool).await);
    }

    /// The transport's `status` of the operation `id`, with the library's
    /// client.
    pub(super) fn status_of(&self, id: &str) -> skyoauth_operator::local::Status {
        let client = self.server.client();
        call(|| {
            client.status(&StatusRequest {
                operation_id: Some(id.to_owned()),
                ..StatusRequest::default()
            })
        })
        .unwrap()
    }

    /// The transport's `status` of the recovery state alone.
    pub(super) fn state(&self) -> skyoauth_operator::local::Status {
        let client = self.server.client();
        call(|| client.status(&StatusRequest::default())).unwrap()
    }

    /// The transport's clock, in whole microseconds.
    pub(super) fn now_micros(&self) -> i64 {
        use skyoauth_service::operation::Clock as _;
        i64::try_from(
            self.clock
                .now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_micros(),
        )
        .unwrap()
    }

    pub(super) async fn finish(self) {
        self.listener.stop().await;
        self.server.stop().await;
        self.db
            .drop([self.pool, self.socket_pool, self.served_pool])
            .await;
    }
}

/// The IDs a bootstrap printed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Bootstrapped {
    pub(super) admin_id: String,
    pub(super) credential_id: String,
    pub(super) binding_id: String,
}

impl Bootstrapped {
    pub(super) fn of(stdout: &str) -> Self {
        Self {
            admin_id: value(stdout, "admin_id").to_owned(),
            credential_id: value(stdout, "credential_id").to_owned(),
            binding_id: value(stdout, "binding_id").to_owned(),
        }
    }

    /// The bootstrap's output for `instance_id` with these IDs (the
    /// proposal's "`bootstrap`": the IDs and the epoch, then the result).
    pub(super) fn printed(&self, instance_id: &str) -> String {
        format!(
            "instance_id: \"{instance_id}\"\nadmin_id: \"{}\"\ncredential_id: \"{}\"\n\
             binding_id: \"{}\"\nrecovery_key_epoch: 1\nresult: ok; the bootstrap committed; \
             keep this output: verify-challenge needs the instance ID and the epoch\n",
            self.admin_id, self.credential_id, self.binding_id
        )
    }
}

/// The value of the line `name: value` of `output`, its quotes removed.
pub(super) fn value<'a>(output: &'a str, name: &str) -> &'a str {
    let prefix = format!("{name}: ");
    output
        .lines()
        .find_map(|line| line.strip_prefix(prefix.as_str()))
        .unwrap_or_else(|| panic!("no {name}: in {output}"))
        .trim_matches('"')
}

/// An issued challenge: its `--out` file, the reply, the challenge, and
/// what `verify-challenge` and `sign` are given.
pub(super) struct Issue {
    pub(super) file: PathBuf,
    pub(super) issued: Issued,
    pub(super) challenge: ChallengeV2,
    pub(super) expect: Expect,
}

/// The expectations `verify-challenge` and `sign` check a challenge
/// against, from the operator's own records.
pub(super) struct Expect {
    pub(super) epoch: i64,
    pub(super) identity: String,
    pub(super) anchor: String,
    pub(super) new_key: String,
    pub(super) now: i64,
}

impl Expect {
    pub(super) fn flags(&self) -> Vec<OsString> {
        vec![
            "--instance-id".into(),
            INSTANCE.into(),
            "--epoch".into(),
            self.epoch.to_string().into(),
            "--replacement-identity".into(),
            self.identity.clone().into(),
            "--trust-anchor".into(),
            self.anchor.clone().into(),
            "--new-recovery-key".into(),
            self.new_key.clone().into(),
            "--now".into(),
            self.now.to_string().into(),
        ]
    }
}

/// The response artifact of `response`, as `sign` writes it.
fn response_artifact(response: &ResponseRequest) -> Vec<u8> {
    format!(
        "{{\"operation_id\":{},\"signature\":\"{}\"}}\n",
        serde_json::to_string(&response.operation_id).unwrap(),
        hex(&response.signature)
    )
    .into_bytes()
}

pub(super) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// A refusal of the service with `code` (exit 1, nothing on standard
/// output): `refused (<code>): <the library's text>`, then `hint`, if any.
pub(super) fn refusal(code: ErrorCode, hint: &str) -> Run {
    Run {
        code: 1,
        stdout: String::new(),
        stderr: format!(
            "skyoauth-operator: refused ({}): {}{hint}\n",
            code.as_str(),
            CallError::Refused(code)
        ),
    }
}

/// A bootstrap's `conflict`, with the proposal's hint.
pub(super) fn bootstrap_conflict() -> Run {
    refusal(
        ErrorCode::Conflict,
        "; if an earlier bootstrap may have committed, run status --reconcile bootstrap with the \
         same flags; or the instance ID may not be the one status prints",
    )
}

/// A restore's `not_restorable`, with the proposal's hint.
fn restore_not_restorable() -> Run {
    refusal(
        ErrorCode::NotRestorable,
        "; if an earlier restore of this challenge may have committed, run status --reconcile \
         restore on the original response",
    )
}

/// A preview's `not_restorable`: no hint (the proposal adds one to a
/// restore's only).
fn preview_not_restorable() -> Run {
    refusal(ErrorCode::NotRestorable, "")
}

/// The operator's workstation for the local commands: the built binary,
/// a private directory for its files, and the service's UID.
pub(super) struct Local {
    pub(super) bin: PathBuf,
    pub(super) dir: Dir,
    pub(super) service_uid: u32,
    pub(super) files: AtomicU32,
}

impl Local {
    pub(super) fn new(server: &Server) -> Self {
        Self {
            bin: operator_bin(),
            dir: Dir::new("ws"),
            service_uid: server.service_uid(),
            files: AtomicU32::new(0),
        }
    }

    /// A path in the directory no file has yet, named after `what`.
    pub(super) fn fresh(&self, what: &str) -> PathBuf {
        self.dir.0.join(format!(
            "{what}-{}",
            self.files.fetch_add(1, Ordering::Relaxed)
        ))
    }

    /// A new file holding `bytes`.
    pub(super) fn file(&self, bytes: &[u8]) -> PathBuf {
        let path = self.fresh("file");
        fs::write(&path, bytes).unwrap();
        path
    }

    /// The seed file of `seed`, as `sign` reads it: 64 lowercase
    /// hexadecimal digits and a newline, a new file of mode 0600.
    pub(super) fn seed_file(&self, seed: [u8; 32]) -> PathBuf {
        let path = self.fresh("seed");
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

    /// The arguments of a run, the command first.
    pub(super) fn arguments(
        &self,
        command: &str,
        socket: &Path,
        rest: Vec<OsString>,
    ) -> Vec<OsString> {
        let mut arguments: Vec<OsString> = vec![
            command.into(),
            "--socket".into(),
            socket.into(),
            "--service-uid".into(),
            self.service_uid.to_string().into(),
        ];
        arguments.extend(rest);
        arguments
    }

    /// Runs the binary with `arguments`: [`run_checked`], and no output
    /// shows the directory of the workstation's files (its paths start
    /// with it) or `socket`.
    pub(super) fn run_at(&self, arguments: Vec<OsString>, socket: Option<&Path>) -> Run {
        let command = arguments[0].to_string_lossy().into_owned();
        let (code, stdout, stderr) = run_checked(&self.bin, &arguments, &command);
        let mut hidden = vec![self.dir.0.display().to_string()];
        hidden.extend(socket.map(|socket| socket.display().to_string()));
        for needle in &hidden {
            assert!(
                !stdout.contains(needle) && !stderr.contains(needle),
                "{command} prints {needle:?}: {stdout:?} {stderr:?}"
            );
        }
        Run {
            code,
            stdout,
            stderr,
        }
    }

    pub(super) fn run(&self, arguments: Vec<OsString>) -> Run {
        self.run_at(arguments, None)
    }

    /// The online `command` at `socket` with `rest`.
    pub(super) fn online(&self, command: &str, socket: &Path, rest: Vec<OsString>) -> Run {
        self.run_at(self.arguments(command, socket, rest), Some(socket))
    }

    /// The flags of the bootstrap `request` (its key in a new file).
    pub(super) fn bootstrap_flags(&self, request: &BootstrapRequest) -> Vec<OsString> {
        vec![
            "--instance-id".into(),
            request.instance_id.clone().into(),
            "--credential-spki".into(),
            self.file(&request.credential_spki).into(),
            "--trust-anchor".into(),
            request.trust_anchor_ref.clone().into(),
            "--recovery-key".into(),
            request.recovery_public_key.to_hex().into(),
        ]
    }

    /// `bootstrap` of `request` at `socket`.
    pub(super) fn bootstrap(&self, socket: &Path, request: &BootstrapRequest) -> Run {
        self.online("bootstrap", socket, self.bootstrap_flags(request))
    }
}

/// The row count of `table` in `ledger`.
pub(super) fn rows(ledger: &Ledger, table: &str) -> i64 {
    ledger
        .tables
        .iter()
        .find(|(name, _, _)| name == table)
        .unwrap_or_else(|| panic!("no table {table}"))
        .1
}

pub(super) async fn authorize(
    pool: &PgPool,
    spki: &[u8],
    role: AdminRole,
) -> Option<AuthorizedOperator> {
    registry::authorize_operator(
        pool,
        &OperatorRequest {
            public_identity: &public_identity_of_spki(spki).unwrap(),
            scope: OperatorScope::Instance,
            role,
        },
    )
    .await
    .unwrap()
}

pub(super) async fn chain(pool: &PgPool) -> ChainVerdict {
    registry::verify_audit_chain(&mut pool.acquire().await.unwrap())
        .await
        .unwrap()
}

/// The database holds the bootstrap `ids` of `request` and nothing else
/// that a write leaves: against `empty`, the ledger of the database before
/// any bootstrap, exactly the six tables bootstrap writes and the audit
/// chain's head changed, one row each; the operator is the enabled instance
/// `security_admin` of `request`'s key under its anchor; the recovery state
/// is closed at epoch 1 with `request`'s instance and recovery key; and the
/// chain is intact at 1.
pub(super) async fn assert_only_bootstrap(
    pool: &PgPool,
    empty: &Ledger,
    ids: &Bootstrapped,
    request: &BootstrapRequest,
) {
    let credential = registry::get_admin_credential(pool, &ids.credential_id)
        .await
        .unwrap();
    assert_eq!(
        (
            &credential.admin_id,
            &credential.public_identity,
            &credential.trust_anchor_ref,
            credential.status,
            credential.revoked_at
        ),
        (
            &ids.admin_id,
            &public_identity_of_spki(&request.credential_spki).unwrap(),
            &request.trust_anchor_ref,
            registry::Status::Enabled,
            None
        )
    );
    assert_eq!(
        authorize(pool, &request.credential_spki, AdminRole::SecurityAdmin).await,
        Some(AuthorizedOperator {
            admin_id: ids.admin_id.clone(),
            credential_id: ids.credential_id.clone(),
            binding_id: ids.binding_id.clone(),
            role: AdminRole::SecurityAdmin,
        })
    );
    let state = registry::get_recovery_state(pool).await.unwrap().unwrap();
    assert_eq!(
        (
            &state.instance_id[..],
            &state.recovery_public_key[..],
            state.bootstrap_closed,
            state.recovery_key_epoch
        ),
        (
            &request.instance_id[..],
            request.recovery_public_key.as_bytes(),
            true,
            1
        )
    );
    let written = ledger(pool).await;
    for table in [
        "instance_security_policy",
        "recovery_state",
        "recovery_key_history",
        "admin_identity",
        "admin_credential",
        "admin_role_binding",
        "audit_event",
    ] {
        assert_eq!(rows(&written, table), 1, "{table}");
    }
    assert_eq!(rows(&written, "administrative_operation"), 0);
    let mut changed = changed_tables(empty, &written);
    changed.sort();
    assert_eq!(
        changed,
        [
            "admin_credential",
            "admin_identity",
            "admin_role_binding",
            "audit_chain_head",
            "audit_event",
            "instance_security_policy",
            "recovery_key_history",
            "recovery_state",
        ]
    );
    assert_eq!(chain(pool).await, ChainVerdict::Intact { last_sequence: 1 });
}
