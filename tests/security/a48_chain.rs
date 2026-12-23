//! A48 through the served surfaces only: from an empty installation to the
//! `widening_second_approver` toggle with the built `skyoauth-operator`
//! binary, over the service's deployment-local socket and its admin
//! listener, with no SQL write anywhere (tasks §8 A48: "portable
//! operator/local verifier, no SQL or M4 dependency; missing roles deny";
//! T13.3, T13.8, T13.10).
//!
//! **The served installation** ([`start`]), one fresh database per test,
//! holding only the migrations: what the server's `serve()` does at start
//! (`service/src/main.rs`), mirroring before it serves (the server binds
//! its listeners before the mirror, so that a bind failure writes nothing;
//! bind failures are outside these tests), on pools of the database's
//! runtime login (`TestDb::runtime_pool`, the server's role). First the
//! startup mirror of deployment configuration (`registry::mirror::sync`,
//! S8; IR-053), which inserts the instance security policy row with a
//! generated `instance_id`, the configured `single_actor_mode` and audit
//! sink digest, and its `instance_security_policy.create` event; then the
//! deployment-local transport on a Unix socket (`security::local_fixture`,
//! T13.3's service-local transport, the local verifier) and the admin
//! listener over mutual TLS (`security::tls_fixture`, S7b). `sync` mirrors
//! the default signature algorithm policy where the server mirrors the
//! configured one (`sync_with_algorithms`); nothing here depends on it.
//! The mirror is the server's own write, not the test's: this module
//! writes no row itself and reads with read-only SQL only ([`events_after`],
//! as `security::a48`'s `events`; and the shared ledger).
//!
//! **The chain** ([`Chain::bootstrap`] and the tests): the binary's
//! `status` over the socket prints the mirrored `instance_id`, which the
//! binary's `bootstrap` then names (docs/proposals/operator-cli-online.md,
//! "`bootstrap`": "the `--instance-id` to give is the one `status` prints
//! before the bootstrap: bootstrap adopts that row"), enrolling
//! `client_ed25519`'s key as the first instance `security_admin`
//! ([`FIRST`]). Every later step is a `remote` command of the binary
//! against the admin listener (docs/proposals/operator-cli-remote.md), as
//! the operator presenting a fixture leaf: an enrollment, a role binding,
//! the toggle and the approve of a pending operation. The binary runs as in
//! `security::a22_binary` (`SKYOAUTH_OPERATOR_BIN`, which must be set: the
//! tests fail otherwise).
//!
//! **What is asserted.** Each binary output is the one the proposals
//! document, compared byte for byte with the object the listener then
//! serves; and the stored state after each step: the registry's own reads
//! (`get_instance_security_policy`, `authorize_operator`,
//! `get_admin_credential`, `get_administrative_operation`), the tables a
//! step changed (`security::ledger`) and, for the toggle, its audit events
//! (`administrative_operation.create`, `.approve`,
//! `instance_security_policy.update`, docs/contracts/identity-registry.md).
//! A refusal leaves every table and the audit chain's head as they were.
//! The installation, its restart ([`Chain::restart`], the mirror again
//! while the listener serves) and the bootstrap are shared with
//! [`super::a48_chain_policy`].
//!
//! **Not covered here.** The service binary itself does not run: the
//! start is the library calls `serve()` makes, in its order, so the
//! deployment's variables (`SKYOAUTH_SINGLE_ACTOR_MODE`, the sink's) are not
//! read here, the audit sink task that `serve()` spawns is not run, and the
//! mirror's IDs are `SequentialIds`, not the server's `RandomIds` (the variables' reading is the service's own tests'). The
//! socket's clock is fixed at the wire tests' bootstrap time and the
//! listener's an hour later (`wire_fixture::FixedClock`); the operator
//! binary reads the system clock for the certificates only. The human
//! chain (M1b) and the tenant, audience, origin, client, principal, source
//! and grant writes of the row's chain are not driven here.
//!
//! **A48 partial: no claim.** Registered on A48's planned M1a stage, these
//! count for nothing until it says otherwise; layout §2 "Second-approver
//! flow coverage" says what of the row stays open.

use std::{ffi::OsString, fs, time::Duration};

use ed25519_dalek::SigningKey;
use serde_json::{Value, json};
use skyoauth_scenarios::pg::TestDb;
use skyoauth_service::{
    admin_http::{INSTANCE_OPERATION, INSTANCE_SECURITY_POLICY},
    ids::test_support::SequentialIds,
    persistence::{
        PgPool,
        registry::{
            AdminRole, AuthorizedOperator, InstanceSecurityPolicy, OperatorRequest, OperatorScope,
            RegistryError, Status, authorize_operator, get_admin_credential, get_admin_identity,
            get_administrative_operation, get_instance_security_policy,
            mirror::{self, Deployment, MirrorOutcome, MirroredSink},
        },
    },
};

use super::{
    a22_binary::{Run, Workstation, refused},
    a22_binary_operators::{
        WIDENING_HINT, binding_uri, credential_uri, operator_uri, plan, refused_with, with_result,
    },
    a22_binary_writes::{approve, digest, refusal, review},
    a22_tls_writes::assert_ok,
    ledger::{Ledger, assert_unchanged, changed_tables, ledger},
    local_fixture::{Server, TestClock},
    tls_fixture::{
        CLIENT_CA_2_REF, CLIENT_CA_REF, DEFAULT_BUNDLES, MIN_SERVED_CONNECTIONS, PrivateDir,
        ServedListener, exchanges,
    },
    wire_fixture::{Answer, at},
};
use crate::harness::{
    admin_tls::{Fixture, Presentation, Request, client_config, credential_identity, spki},
    local_client_round_trip::{operator_bin, run_checked},
};

// ---------------------------------------------------------------------------
// The served installation

/// The first operator, bootstrapped over the socket: an instance
/// `security_admin` under `client_ca`.
pub(super) const FIRST: &str = "client_ed25519";
/// The second instance `security_admin`, enrolled and bound by [`FIRST`]
/// over the listener, under `client_ca_2`.
pub(super) const SECOND: &str = "client_ca2_ed25519";
/// An operator enrolled and bound as an instance `auditor`, under
/// `client_ca`.
const AUDITOR: &str = "client_p256";
/// A key no step enrolls: the one the auditor tries to enroll.
const THIRD: &str = "client_rsa_ca_p256";

/// The connections of the listener's pool, at least the listener's floor.
const SERVED_CONNECTIONS: u32 = 4;
const _: () = assert!(SERVED_CONNECTIONS >= MIN_SERVED_CONNECTIONS);

/// The bound of the mirror's transaction; nothing here waits for it.
const BOUND: Duration = Duration::from_secs(30);

/// The seed of the first start's IDs (its audit event); each restart takes
/// the next. The socket's transport takes seed 1, so no two collide.
const START_SEED: u64 = 48;

/// The configured audit sink's digest of the starts that configure one.
pub(super) const SINK: [u8; 32] = [0xa4; 32];

/// The tables a pending request writes: its operation and its audit event.
const REQUESTED: [&str; 3] = [
    "administrative_operation",
    "audit_chain_head",
    "audit_event",
];

/// One test's database, served as the server serves it.
pub(super) struct Chain {
    db: TestDb,
    /// The owner's pool, for the ledger and the registry's reads.
    pub(super) pool: PgPool,
    socket_pool: PgPool,
    served_pool: PgPool,
    socket: Server,
    pub(super) listener: ServedListener,
    pub(super) tls: Fixture,
    /// The `instance_id` the first start generated.
    pub(super) instance_id: String,
    files: PrivateDir,
    /// The seed of the next restart's IDs.
    seed: u64,
}

/// The first operator as the bootstrap printed it.
pub(super) struct Bootstrapped {
    pub(super) admin_id: String,
}

/// The deployment configuration a start mirrors.
fn deployment(single_actor_mode: bool, sink: Option<[u8; 32]>) -> Deployment {
    Deployment {
        single_actor_mode,
        sink: match sink {
            None => MirroredSink::Absent,
            Some(digest) => MirroredSink::Configured { digest },
        },
    }
}

/// The startup mirror of `single_actor_mode` and `sink` on a fresh pool of
/// the runtime login, closed after it as a stop closes it, a minute before
/// the socket's clock, with the IDs of `seed`.
async fn mirror_start(
    db: &mut TestDb,
    single_actor_mode: bool,
    sink: Option<[u8; 32]>,
    seed: u64,
) -> MirrorOutcome {
    let (_, runtime) = db.runtime_pool(1).await;
    let outcome = mirror::sync(
        &runtime,
        &deployment(single_actor_mode, sink),
        &SequentialIds::with_seed(seed),
        at(0) - Duration::from_secs(60),
        BOUND,
    )
    .await
    .expect("the startup mirror");
    runtime.close().await;
    outcome
}

/// An empty installation started as the server starts (module docs): the
/// mirror inserts the policy row (revision 1, the gate off, the mode and
/// sink as configured, no validation time) with one
/// `instance_security_policy.create` event by the system actor, and
/// nothing else; then the socket and the listener serve.
pub(super) async fn start(single_actor_mode: bool, sink: Option<[u8; 32]>) -> Chain {
    let mut db = TestDb::create().await;
    let pool = db.pool().await;
    assert!(matches!(
        get_instance_security_policy(&pool).await,
        Err(RegistryError::NotFound)
    ));
    let empty = ledger(&pool).await;
    assert_eq!(empty.head, 0, "an empty installation has no audit event");
    let outcome = mirror_start(&mut db, single_actor_mode, sink, START_SEED).await;
    assert!(outcome.created, "{outcome:?}");
    let mirrored = ledger(&pool).await;
    assert_eq!(
        changed_tables(&empty, &mirrored),
        [
            "audit_chain_head",
            "audit_event",
            "instance_security_policy"
        ]
    );
    let created = events_after(&pool, 0).await;
    assert_eq!(
        actions(&created),
        [("instance_security_policy.create", SYSTEM)]
    );
    let (_, socket_pool) = db.runtime_pool(2).await;
    let socket = Server::start(&socket_pool, &TestClock::new()).await;
    let (_, served_pool) = db.runtime_pool(SERVED_CONNECTIONS).await;
    let listener = ServedListener::start(&served_pool, DEFAULT_BUNDLES).await;
    let chain = Chain {
        db,
        pool,
        socket_pool,
        served_pool,
        socket,
        listener,
        tls: Fixture::load(),
        instance_id: outcome.instance_id,
        files: PrivateDir::new(),
        seed: START_SEED + 1,
    };
    assert_eq!(
        chain.stored_policy().await,
        policy_of(&chain.instance_id, false, single_actor_mode, sink, 1)
    );
    chain
}

/// The policy row of `instance_id` with the gate `on`, the mode, the
/// `sink`'s digest, no validation time, at `revision`.
pub(super) fn policy_of(
    instance_id: &str,
    on: bool,
    single_actor_mode: bool,
    sink: Option<[u8; 32]>,
    revision: i64,
) -> InstanceSecurityPolicy {
    InstanceSecurityPolicy {
        instance_id: instance_id.to_owned(),
        widening_second_approver: on,
        single_actor_mode,
        audit_sink_config_digest: sink.map(|digest| digest.to_vec()),
        audit_sink_validated_at: None,
        revision,
    }
}

/// `(action, actor, outcome)` of every audit event after the sequence
/// `head`, in chain order. Read-only SQL: the registry lists no events.
pub(super) async fn events_after(pool: &PgPool, head: i64) -> Vec<(String, String, String)> {
    sqlx::query_as(
        "SELECT action, actor, outcome FROM audit_event WHERE sequence > $1 ORDER BY sequence",
    )
    .bind(head)
    .fetch_all(pool)
    .await
    .unwrap()
}

/// The stored `actor` of the reserved system actor (IR-058:
/// `{"type": "system", "id": "system"}`, as its canonical JSON text).
const SYSTEM: &str = r#"{"id":"system","type":"system"}"#;

/// The stored `actor` of the operator `id` (`{"type": "operator", "id":
/// ...}`, the registry's inferred type name, as canonical JSON text).
pub(super) fn operator(id: &str) -> String {
    format!(r#"{{"id":"{id}","type":"operator"}}"#)
}

/// The `(action, actor)` of `events`.
fn actions(events: &[(String, String, String)]) -> Vec<(&str, &str)> {
    events
        .iter()
        .map(|(action, actor, _)| (action.as_str(), actor.as_str()))
        .collect()
}

/// Lowercase hexadecimal.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The quoted string value of the line `name: "..."` of `stdout`.
fn line_value(stdout: &str, name: &str) -> String {
    let prefix = format!("{name}: ");
    stdout
        .lines()
        .find_map(|line| line.strip_prefix(&prefix))
        .and_then(|value| serde_json::from_str(value).ok())
        .unwrap_or_else(|| panic!("no {name}: {stdout}"))
}

impl Chain {
    /// The built binary's online `command` over the socket (its
    /// `--socket` and `--service-uid`), then `rest`.
    pub(super) fn local(&self, command: &str, rest: &[&str]) -> Run {
        let mut arguments: Vec<OsString> = vec![
            command.into(),
            "--socket".into(),
            self.socket.path().as_os_str().to_owned(),
            "--service-uid".into(),
            self.socket.owner_uid().to_string().into(),
        ];
        arguments.extend(rest.iter().map(OsString::from));
        let (code, stdout, stderr) = run_checked(&operator_bin(), &arguments, command);
        Run {
            code,
            stdout,
            stderr,
        }
    }

    /// The operator's workstation of `leaf` for the listener, with the
    /// mirrored `instance_id`.
    pub(super) fn workstation(&self, leaf: &str) -> Workstation {
        Workstation::at(&self.tls, self.listener.address(), &self.instance_id, leaf)
    }

    /// A file holding `leaf`'s key as DER `SubjectPublicKeyInfo`: its path.
    pub(super) fn key_file(&self, leaf: &str) -> String {
        let path = self.files.file(&format!("{leaf}.der"), "");
        fs::write(&path, spki(&self.tls, leaf).as_ref()).unwrap();
        path.to_str().unwrap().to_owned()
    }

    /// The stored policy row.
    pub(super) async fn stored_policy(&self) -> InstanceSecurityPolicy {
        get_instance_security_policy(&self.pool).await.unwrap()
    }

    pub(super) async fn ledger(&self) -> Ledger {
        ledger(&self.pool).await
    }

    /// `request` over its own connection presenting `leaf`.
    pub(super) async fn send(&self, leaf: &'static str, request: Request) -> Answer {
        let config = client_config(&self.tls, Some(&Presentation::leaf(leaf)));
        let mut results = exchanges(self.listener.address(), config, vec![request]).await;
        assert_eq!(results.len(), 1, "{leaf}: {results:?}");
        results
            .remove(0)
            .unwrap_or_else(|error| panic!("{leaf}: {error:?}"))
    }

    /// The raw body of `GET uri` as `leaf` reads it (200).
    pub(super) async fn raw(&self, leaf: &'static str, uri: &str) -> String {
        let answer = self.send(leaf, Request::get(uri)).await;
        assert_ok(&answer, uri);
        String::from_utf8(answer.body.to_vec()).unwrap()
    }

    /// Whether the credential of `leaf`'s key holds an enabled `role` on
    /// the instance: the registry's authorization, its rows.
    async fn authorized(&self, leaf: &str, role: AdminRole) -> Option<AuthorizedOperator> {
        let identity = credential_identity(&self.tls, leaf);
        let request = OperatorRequest {
            public_identity: &identity,
            scope: OperatorScope::Instance,
            role,
        };
        authorize_operator(&self.pool, &request).await.unwrap()
    }

    /// `status` over the socket prints the mirrored `instance_id`; the
    /// binary's `bootstrap` of it with [`FIRST`]'s key under
    /// `CLIENT_CA_REF` prints what the service wrote
    /// (docs/proposals/operator-cli-online.md, "`bootstrap`": `instance_id`,
    /// `admin_id`, `credential_id`, `binding_id`, `recovery_key_epoch`),
    /// which the registry then authorizes as an instance `security_admin`;
    /// the policy row is adopted unchanged. A second bootstrap is
    /// `conflict` and writes nothing.
    pub(super) async fn bootstrap(&self) -> Bootstrapped {
        let run = self.local("status", &[]);
        assert_eq!((run.code, run.stderr.as_str()), (0, ""), "{run:?}");
        let line = format!("\ninstance_id: \"{}\"\n", self.instance_id);
        assert!(run.stdout.contains(&line), "{run:?}");
        let key = self.key_file(FIRST);
        let recovery = hex(&SigningKey::from_bytes(&[0x48; 32])
            .verifying_key()
            .to_bytes());
        let flags = [
            "--instance-id",
            &self.instance_id,
            "--credential-spki",
            &key,
            "--trust-anchor",
            CLIENT_CA_REF,
            "--recovery-key",
            &recovery,
        ];
        let policy = self.stored_policy().await;
        let before = self.ledger().await;
        let run = self.local("bootstrap", &flags);
        let (admin_id, credential_id, binding_id) = (
            line_value(&run.stdout, "admin_id"),
            line_value(&run.stdout, "credential_id"),
            line_value(&run.stdout, "binding_id"),
        );
        let printed = format!(
            "instance_id: \"{}\"\nadmin_id: \"{admin_id}\"\ncredential_id: \
             \"{credential_id}\"\nbinding_id: \"{binding_id}\"\nrecovery_key_epoch: 1\nresult: \
             ok; the bootstrap committed; keep this output: verify-challenge needs the instance \
             ID and the epoch\n",
            self.instance_id
        );
        assert_eq!(
            run,
            Run {
                code: 0,
                stdout: printed,
                stderr: String::new()
            }
        );
        assert_eq!(
            self.authorized(FIRST, AdminRole::SecurityAdmin).await,
            Some(AuthorizedOperator {
                admin_id: admin_id.clone(),
                credential_id: credential_id.clone(),
                binding_id,
                role: AdminRole::SecurityAdmin,
            })
        );
        let credential = get_admin_credential(&self.pool, &credential_id)
            .await
            .unwrap();
        assert_eq!(
            (credential.trust_anchor_ref.as_str(), credential.status),
            (CLIENT_CA_REF, Status::Enabled)
        );
        assert_eq!(self.stored_policy().await, policy, "the adopted row");
        let bootstrapped = self.ledger().await;
        let changed = changed_tables(&before, &bootstrapped);
        for table in [
            "admin_credential",
            "admin_identity",
            "admin_role_binding",
            "audit_event",
        ] {
            assert!(changed.iter().any(|name| name == table), "{changed:?}");
        }
        assert!(
            !changed
                .iter()
                .any(|name| name == "instance_security_policy"),
            "{changed:?}"
        );
        let run = self.local("bootstrap", &flags);
        assert_eq!((run.code, run.stdout.as_str()), (1, ""), "{run:?}");
        assert!(
            run.stderr
                .starts_with("skyoauth-operator: refused (conflict): "),
            "{run:?}"
        );
        assert_unchanged("a second bootstrap", &bootstrapped, &self.ledger().await);
        Bootstrapped { admin_id }
    }

    /// A restart with `single_actor_mode` and `sink` while the listener
    /// serves (every toggle reads the row it locks, so the next request
    /// sees the mode): the mirror finds the row, keeps its `instance_id`
    /// and revision.
    pub(super) async fn restart(&mut self, single_actor_mode: bool, sink: Option<[u8; 32]>) {
        let before = self.stored_policy().await;
        let outcome = mirror_start(&mut self.db, single_actor_mode, sink, self.seed).await;
        self.seed += 1;
        assert!(!outcome.created, "{outcome:?}");
        assert_eq!(
            (outcome.instance_id.as_str(), outcome.revision),
            (self.instance_id.as_str(), before.revision),
            "{outcome:?}"
        );
        assert_eq!(
            self.stored_policy().await,
            InstanceSecurityPolicy {
                single_actor_mode,
                audit_sink_config_digest: sink.map(|digest| digest.to_vec()),
                audit_sink_validated_at: if sink.map(|digest| digest.to_vec())
                    == before.audit_sink_config_digest
                {
                    before.audit_sink_validated_at
                } else {
                    None
                },
                ..before
            }
        );
    }

    /// `run` is a pending instance write of `kind` by `actor` at
    /// `expected_revision`: exit 0, nothing on standard error, standard
    /// output the pending lines (the remote proposal's "D3 gated writes":
    /// the result line, then `operation_id`, `request_digest`,
    /// `expected_revision`, `expires_at`), each the operation's as
    /// [`FIRST`] then reads it, pending at its own revision 1, its digest
    /// the contract's recomputation. The operation.
    async fn pending(&self, run: &Run, kind: &str, actor: &str, expected_revision: i64) -> Value {
        assert_eq!((run.code, run.stderr.as_str()), (0, ""), "{run:?}");
        let id = line_value(&run.stdout, "operation_id");
        let uri = INSTANCE_OPERATION.replace("{operation}", &id);
        let operation: Value = serde_json::from_str(&self.raw(FIRST, &uri).await).unwrap();
        assert_eq!(
            run.stdout,
            format!(
                "result: pending, not applied: needs a distinct security_admin's approval\n\
                 operation_id: {}\nrequest_digest: {}\nexpected_revision: {}\nexpires_at: {}\n",
                operation["id"],
                operation["request_digest"],
                operation["expected_revision"],
                operation["expires_at"]
            )
        );
        let expected = json!({
            "tenant_id": null, "actor_id": actor, "kind": kind,
            "expected_revision": expected_revision, "outcome": "pending", "revision": 1,
        });
        for (member, value) in expected.as_object().unwrap() {
            assert_eq!(&operation[member], value, "{member}: {operation}");
        }
        assert_eq!(digest(&operation), operation["request_digest"]);
        operation
    }

    /// The stored outcome of the instance operation `operation`.
    async fn outcome(&self, operation: &Value) -> String {
        let kind = operation["kind"].as_str().unwrap();
        get_administrative_operation(
            &self.pool,
            None,
            operation["id"].as_str().unwrap(),
            &[kind],
            None,
        )
        .await
        .unwrap()
        .outcome
    }

    /// `run` is an approve of `operation` applied: exit 0, the review on
    /// standard error, and on standard output the operation's ID, `body`
    /// (the object as the listener serves it) and `result: applied` (the
    /// remote proposal's PR 1b-a "The flow"); the operation is stored
    /// `applied`.
    async fn assert_approved(&self, run: &Run, operation: &Value, body: &str) {
        assert_eq!(
            *run,
            Run {
                code: 0,
                stdout: format!(
                    "operation_id: {}\nobject: {body}\nresult: applied\n",
                    operation["id"]
                ),
                stderr: review(operation),
            }
        );
        assert_eq!(self.outcome(operation).await, "applied");
    }

    /// The enrollment object of `operator` and `credential` as the
    /// listener serves its two rows: `{"operator":...,"credential":...}`.
    async fn enrolled(&self, operator: &str, credential: &str) -> String {
        let operator_body = self.raw(FIRST, &operator_uri(operator)).await;
        let credential_body = self.raw(FIRST, &credential_uri(operator, credential)).await;
        format!(r#"{{"operator":{operator_body},"credential":{credential_body}}}"#)
    }

    /// `leaf`'s key is the enabled, unrevoked credential `credential` of
    /// the enabled operator `operator` under `reference` (the registry's
    /// rows).
    async fn assert_enrolled(&self, leaf: &str, operator: &str, credential: &str, reference: &str) {
        let identity = get_admin_identity(&self.pool, operator).await.unwrap();
        assert_eq!(identity.status, Status::Enabled);
        let stored = get_admin_credential(&self.pool, credential).await.unwrap();
        assert_eq!(
            (
                stored.admin_id.as_str(),
                stored.public_identity,
                stored.trust_anchor_ref.as_str(),
                stored.status,
                stored.revoked_at
            ),
            (
                operator,
                credential_identity(&self.tls, leaf),
                reference,
                Status::Enabled,
                None
            )
        );
    }

    pub(super) async fn finish(self) {
        self.listener.stop().await;
        self.socket.stop().await;
        self.db
            .drop([self.pool, self.socket_pool, self.served_pool])
            .await;
    }
}

/// The flags of `remote operators enroll` of the key in `file` under
/// `reference`, acknowledged, then `more`.
fn enrollment<'a>(file: &'a str, reference: &'a str, more: &[&'a str]) -> Vec<&'a str> {
    let mut flags = vec![
        "--public-key",
        file,
        "--trust-anchor-ref",
        reference,
        "--acknowledge-widening",
    ];
    flags.extend(more);
    flags
}

/// The flags of `remote operator-roles create` of `role` on the instance
/// for `operator`, acknowledged, then `more`.
fn binding<'a>(operator: &'a str, role: &'a str, more: &[&'a str]) -> Vec<&'a str> {
    let mut flags = vec![
        "--operator",
        operator,
        "--role",
        role,
        "--acknowledge-widening",
    ];
    flags.extend(more);
    flags
}

/// The flags of a toggle to `on` at `revision`, then `more`.
pub(super) fn toggle<'a>(on: &'a str, revision: &'a str, more: &[&'a str]) -> Vec<&'a str> {
    let mut flags = vec![
        "--widening-second-approver",
        on,
        "--expected-revision",
        revision,
    ];
    flags.extend(more);
    flags
}

pub(super) const UPDATE: [&str; 2] = ["instance-security-policy", "update"];
const GET: [&str; 2] = ["instance-security-policy", "get"];
const ENROLL: [&str; 2] = ["operators", "enroll"];
const BIND: [&str; 2] = ["operator-roles", "create"];

// ---------------------------------------------------------------------------
// The tests

/// `run`, made with `--verbose`: the step names from the instance read on
/// (the proposal's "Output and redaction").
fn steps(run: &Run) -> Vec<&str> {
    run.stderr
        .lines()
        .filter_map(|line| line.strip_prefix("skyoauth-operator: step: "))
        .skip_while(|step| *step != "instance read")
        .collect()
}

/// `run`, made with `--verbose`, is `command`'s exit 1 `forbidden` after
/// exactly the steps `expected`.
fn assert_forbidden_at(run: &Run, command: &str, expected: &[&str]) {
    assert_eq!((run.code, run.stdout.as_str()), (1, ""), "{run:?}");
    assert_eq!(steps(run), expected, "{command}: {run:?}");
    assert!(
        run.stderr.ends_with(&refused(command, "forbidden").stderr),
        "{command}: {run:?}"
    );
}

/// The steps of a refusal at the instance identity read.
const AT_THE_IDENTITY_READ: [&str; 2] = ["instance read", "response 403"];
/// The steps of a request sent past the identity read and refused.
const AT_THE_REQUEST: [&str; 4] = ["instance read", "response 200", "request", "response 403"];
/// The steps of an approve refused at its operation read, before the
/// approve itself is sent.
const AT_THE_OPERATION_READ: [&str; 4] =
    ["instance read", "response 200", "request", "response 403"];

/// The workload chain with no SQL, `single_actor_mode` off as configured:
/// an empty installation started (the mirror's row, revision 1); before
/// any operator exists, [`FIRST`]'s policy read is `unauthenticated`; the
/// socket's `status` and `bootstrap` make `FIRST` the instance
/// `security_admin` ([`Chain::bootstrap`]), whose policy read then prints
/// the row as served. With the gate off, `FIRST` enrolls [`SECOND`]'s key
/// (`remote operators enroll`, applied at once: public-api, "201 ... when
/// `widening_second_approver` is off"), its operator and credential
/// stored; `SECOND`, authenticated without a role, is `forbidden` to read
/// the policy, to bind itself and to enroll (refused at the identity read,
/// so those requests are never sent; writing nothing); `FIRST` binds it `security_admin` (applied at once),
/// which the registry then authorizes. `FIRST`'s toggle on is pending
/// (API-156: a distinct second `security_admin` approver), its own
/// approve `forbidden` and writing nothing, and `SECOND`'s approve applies
/// it: the policy at revision 2 with the gate on, the mode and sink as
/// mirrored, the operation `applied`, the events the request's
/// `administrative_operation.create` by `FIRST`, then the approver's
/// `administrative_operation.approve` and the requester's
/// `instance_security_policy.update`. With the gate on, `FIRST`'s
/// enrollment of [`AUDITOR`]'s key and its `auditor` binding are pending
/// operations (`operator_enroll`, `operator_role_binding_create`) that
/// `SECOND` approves; the bound `auditor` is `forbidden` to read the
/// policy, to bind and to enroll (each request sent and refused), to toggle
/// and to approve (refused at the operation read, before its approve is
/// sent); `FIRST`'s toggle off needs `--acknowledge-widening` (exit 1
/// `widening_not_acknowledged` without it, nothing written), is pending
/// with it, and `SECOND` applies it at revision 3.
#[tokio::test(flavor = "multi_thread")]
async fn a48_pos_the_workload_chain_runs_from_an_empty_installation_through_the_served_surfaces() {
    let chain = start(false, None).await;
    let first = chain.workstation(FIRST);
    let second = chain.workstation(SECOND);
    let before = chain.ledger().await;
    let run = first.run(&GET, &[]);
    assert_eq!(
        run,
        refused("instance-security-policy get", "unauthenticated")
    );
    assert_unchanged("a read before bootstrap", &before, &chain.ledger().await);

    let bootstrap = chain.bootstrap().await;
    let first_admin = bootstrap.admin_id.as_str();
    let body = chain.raw(FIRST, INSTANCE_SECURITY_POLICY).await;
    assert_eq!(
        first.run(&GET, &["--json"]).stdout,
        with_result(&body, "ok")
    );
    let policy: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        (&policy["instance_id"], &policy["revision"]),
        (&json!(chain.instance_id), &json!(1))
    );

    // Enroll SECOND with the gate off: applied at once.
    let key = chain.key_file(SECOND);
    let before = chain.ledger().await;
    let run = first.run(&ENROLL, &enrollment(&key, CLIENT_CA_2_REF, &["--json"]));
    assert_eq!((run.code, run.stderr.as_str()), (0, ""), "{run:?}");
    let shown: Value = serde_json::from_str(&run.stdout).unwrap();
    let second_admin = shown["operator"]["id"].as_str().unwrap().to_owned();
    let second_credential = shown["credential"]["id"].as_str().unwrap().to_owned();
    let object = chain.enrolled(&second_admin, &second_credential).await;
    assert_eq!(run.stdout, with_result(&object, "applied"));
    chain
        .assert_enrolled(SECOND, &second_admin, &second_credential, CLIENT_CA_2_REF)
        .await;
    assert_eq!(
        chain.authorized(SECOND, AdminRole::SecurityAdmin).await,
        None
    );
    let enrolled = chain.ledger().await;
    assert_eq!(
        changed_tables(&before, &enrolled),
        [
            "admin_credential",
            "admin_identity",
            "audit_chain_head",
            "audit_event"
        ]
    );

    // SECOND without a role: each step refused, nothing written.
    let run = second.run(&GET, &["--verbose"]);
    let command = "instance-security-policy get";
    assert_forbidden_at(&run, command, &AT_THE_IDENTITY_READ);
    let run = second.run(
        &BIND,
        &binding(&second_admin, "security_admin", &["--verbose"]),
    );
    assert_forbidden_at(&run, "operator-roles create", &AT_THE_IDENTITY_READ);
    let auditor_key = chain.key_file(AUDITOR);
    let run = second.run(
        &ENROLL,
        &enrollment(&auditor_key, CLIENT_CA_REF, &["--verbose"]),
    );
    assert_forbidden_at(&run, "operators enroll", &AT_THE_IDENTITY_READ);
    assert_unchanged("SECOND without a role", &enrolled, &chain.ledger().await);

    // FIRST binds SECOND security_admin, at once.
    let run = first.run(
        &BIND,
        &binding(&second_admin, "security_admin", &["--json"]),
    );
    assert_eq!((run.code, run.stderr.as_str()), (0, ""), "{run:?}");
    let bound: Value = serde_json::from_str(&run.stdout).unwrap();
    let binding_id = bound["id"].as_str().unwrap();
    let body = chain.raw(FIRST, &binding_uri(binding_id)).await;
    assert_eq!(run.stdout, with_result(&body, "applied"));
    assert_eq!(
        chain.authorized(SECOND, AdminRole::SecurityAdmin).await,
        Some(AuthorizedOperator {
            admin_id: second_admin.clone(),
            credential_id: second_credential.clone(),
            binding_id: binding_id.to_owned(),
            role: AdminRole::SecurityAdmin,
        })
    );

    // The toggle on: pending, refused to its requester, applied by SECOND.
    let before = chain.ledger().await;
    let run = first.run(&UPDATE, &toggle("true", "1", &[]));
    let kind = "instance_security_policy_update";
    let operation = chain.pending(&run, kind, first_admin, 1).await;
    let requested = chain.ledger().await;
    assert_eq!(changed_tables(&before, &requested), REQUESTED);
    assert_eq!(
        actions(&events_after(&chain.pool, before.head).await),
        [(
            "administrative_operation.create",
            operator(first_admin).as_str()
        )]
    );
    assert_eq!(
        chain.stored_policy().await,
        policy_of(&chain.instance_id, false, false, None, 1)
    );
    let run = approve(&first, &operation, &[]);
    let refused_own = Run {
        code: 1,
        stdout: String::new(),
        stderr: format!(
            "{}{}",
            review(&operation),
            refusal("operations approve", "forbidden")
        ),
    };
    assert_eq!(run, refused_own);
    assert_unchanged("the requester's approve", &requested, &chain.ledger().await);
    let run = approve(&second, &operation, &[]);
    let body = chain.raw(FIRST, INSTANCE_SECURITY_POLICY).await;
    chain.assert_approved(&run, &operation, &body).await;
    assert_eq!(
        chain.stored_policy().await,
        policy_of(&chain.instance_id, true, false, None, 2)
    );
    assert_eq!(
        actions(&events_after(&chain.pool, requested.head).await),
        [
            (
                "administrative_operation.approve",
                operator(&second_admin).as_str()
            ),
            (
                "instance_security_policy.update",
                operator(first_admin).as_str()
            ),
        ]
    );

    // With the gate on: the auditor's enrollment and binding, approved.
    let run = first.run(&ENROLL, &enrollment(&auditor_key, CLIENT_CA_REF, &[]));
    let operation = chain.pending(&run, "operator_enroll", first_admin, 0).await;
    let planned = plan(&operation);
    let auditor_admin = planned["admin_id"].as_str().unwrap().to_owned();
    let auditor_credential = planned["credential_id"].as_str().unwrap().to_owned();
    assert!(matches!(
        get_admin_identity(&chain.pool, &auditor_admin).await,
        Err(RegistryError::NotFound)
    ));
    let run = approve(&second, &operation, &[]);
    let object = chain.enrolled(&auditor_admin, &auditor_credential).await;
    chain.assert_approved(&run, &operation, &object).await;
    chain
        .assert_enrolled(AUDITOR, &auditor_admin, &auditor_credential, CLIENT_CA_REF)
        .await;
    let run = first.run(&BIND, &binding(&auditor_admin, "auditor", &[]));
    let kind = "operator_role_binding_create";
    let operation = chain.pending(&run, kind, first_admin, 0).await;
    assert_eq!(chain.authorized(AUDITOR, AdminRole::Auditor).await, None);
    let run = approve(&second, &operation, &[]);
    let binding_id = plan(&operation)["binding_id"].as_str().unwrap().to_owned();
    let body = chain.raw(FIRST, &binding_uri(&binding_id)).await;
    chain.assert_approved(&run, &operation, &body).await;
    let authorized = chain.authorized(AUDITOR, AdminRole::Auditor).await;
    assert_eq!(authorized.map(|rows| rows.binding_id), Some(binding_id));
    assert_eq!(
        chain.authorized(AUDITOR, AdminRole::SecurityAdmin).await,
        None
    );

    // The bound auditor passes the identity read, so each step's own request
    // is sent and refused, nothing written.
    let auditor = chain.workstation(AUDITOR);
    let before = chain.ledger().await;
    let third_key = chain.key_file(THIRD);
    let binding_of_second = binding(&second_admin, "auditor", &["--verbose"]);
    let enrollment_of_third = enrollment(&third_key, CLIENT_CA_REF, &["--verbose"]);
    for (words, more) in [
        (GET, vec!["--verbose"]),
        (BIND, binding_of_second),
        (ENROLL, enrollment_of_third),
    ] {
        let command = words.join(" ");
        let run = auditor.run(&words, &more);
        assert_forbidden_at(&run, &command, &AT_THE_REQUEST);
    }
    assert_unchanged("the auditor's requests", &before, &chain.ledger().await);

    // The toggle off: the auditor refused, then acknowledged and approved.
    let before = chain.ledger().await;
    let run = auditor.run(
        &UPDATE,
        &toggle("false", "2", &["--acknowledge-widening", "--verbose"]),
    );
    assert_forbidden_at(&run, "instance-security-policy update", &AT_THE_REQUEST);
    let run = first.run(&UPDATE, &toggle("false", "2", &[]));
    assert_eq!(
        run,
        refused_with(
            "instance-security-policy update",
            "widening_not_acknowledged",
            WIDENING_HINT
        )
    );
    assert_unchanged("the refused toggles off", &before, &chain.ledger().await);
    let run = first.run(&UPDATE, &toggle("false", "2", &["--acknowledge-widening"]));
    let kind = "instance_security_policy_update";
    let operation = chain.pending(&run, kind, first_admin, 2).await;
    let requested = chain.ledger().await;
    // Pending, not applied: the gate stays on until the second approves.
    assert_eq!(changed_tables(&before, &requested), REQUESTED);
    assert_eq!(
        chain.stored_policy().await,
        policy_of(&chain.instance_id, true, false, None, 2)
    );
    let run = approve(&auditor, &operation, &["--verbose"]);
    assert_forbidden_at(&run, "operations approve", &AT_THE_OPERATION_READ);
    assert_unchanged("the auditor's approve", &requested, &chain.ledger().await);
    let run = approve(&second, &operation, &[]);
    let body = chain.raw(FIRST, INSTANCE_SECURITY_POLICY).await;
    chain.assert_approved(&run, &operation, &body).await;
    assert_eq!(
        chain.stored_policy().await,
        policy_of(&chain.instance_id, false, false, None, 3)
    );
    chain.finish().await;
}
