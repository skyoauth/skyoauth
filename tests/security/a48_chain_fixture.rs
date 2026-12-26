//! The served installation of the A48 chain with the built
//! `skyoauth-operator` ([`super::a48_chain`], whose module docs say what it
//! serves and what it does not; [`super::a48_chain_policy`] shares it): the
//! startup mirror, the socket and the admin listener on a fresh database,
//! the bootstrap, a restart, and the checks of a pending and an approved
//! operation. A helper module with no tests of its own, not a scenario.

use std::{ffi::OsString, fs, time::Duration};

use ed25519_dalek::SigningKey;
use serde_json::{Value, json};
use skyoauth_scenarios::pg::TestDb;
use skyoauth_service::{
    admin_http::INSTANCE_OPERATION,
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
    a22_binary::{Run, Workstation},
    a22_binary_operators::{credential_uri, operator_uri},
    a22_binary_writes::{digest, review},
    a22_tls_writes::assert_ok,
    binary_local_fixture::bootstrap_conflict,
    ledger::{Ledger, assert_unchanged, changed_tables, ledger},
    local_fixture::{Server, TestClock},
    tls_fixture::{
        CLIENT_CA_REF, DEFAULT_BUNDLES, MIN_SERVED_CONNECTIONS, PrivateDir, ServedListener,
        exchanges,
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
pub(super) const AUDITOR: &str = "client_p256";
/// A key no step enrolls: the one the auditor tries to enroll.
pub(super) const THIRD: &str = "client_rsa_ca_p256";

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
pub(super) const REQUESTED: [&str; 3] = [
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
pub(super) const SYSTEM: &str = r#"{"id":"system","type":"system"}"#;

/// The stored `actor` of the operator `id` (`{"type": "operator", "id":
/// ...}`, the registry's inferred type name, as canonical JSON text).
pub(super) fn operator(id: &str) -> String {
    format!(r#"{{"id":"{id}","type":"operator"}}"#)
}

/// The `(action, actor)` of `events`.
pub(super) fn actions(events: &[(String, String, String)]) -> Vec<(&str, &str)> {
    events
        .iter()
        .map(|(action, actor, _)| (action.as_str(), actor.as_str()))
        .collect()
}

/// Lowercase hexadecimal.
pub(super) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The quoted string value of the line `name: "..."` of `stdout`.
pub(super) fn line_value(stdout: &str, name: &str) -> String {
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
            self.socket.service_uid().to_string().into(),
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

    /// A file `name` holding `bytes`: its path.
    pub(super) fn bytes_file(&self, name: &str, bytes: &[u8]) -> String {
        let path = self.files.file(name, "");
        fs::write(&path, bytes).unwrap();
        path.to_str().unwrap().to_owned()
    }

    /// The path of the `--body` file `name` holding `body`.
    pub(super) fn body_file(&self, name: &str, body: &Value) -> String {
        let path = self.files.file(name, &body.to_string());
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
    pub(super) async fn authorized(
        &self,
        leaf: &str,
        role: AdminRole,
    ) -> Option<AuthorizedOperator> {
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
    /// `conflict` with its reconciliation hint
    /// ([`bootstrap_conflict`]) and writes nothing.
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
        assert_eq!(run, bootstrap_conflict(), "a second bootstrap");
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
    pub(super) async fn pending(
        &self,
        run: &Run,
        kind: &str,
        actor: &str,
        expected_revision: i64,
    ) -> Value {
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
    pub(super) async fn outcome(&self, operation: &Value) -> String {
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
    pub(super) async fn assert_approved(&self, run: &Run, operation: &Value, body: &str) {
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
    pub(super) async fn enrolled(&self, operator: &str, credential: &str) -> String {
        let operator_body = self.raw(FIRST, &operator_uri(operator)).await;
        let credential_body = self.raw(FIRST, &credential_uri(operator, credential)).await;
        format!(r#"{{"operator":{operator_body},"credential":{credential_body}}}"#)
    }

    /// `leaf`'s key is the enabled, unrevoked credential `credential` of
    /// the enabled operator `operator` under `reference` (the registry's
    /// rows).
    pub(super) async fn assert_enrolled(
        &self,
        leaf: &str,
        operator: &str,
        credential: &str,
        reference: &str,
    ) {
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
