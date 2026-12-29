//! The served installation of the demo journeys that run over the wire
//! ([`super::m1a_1`], [`super::m1a_2`], [`super::m1a_4`],
//! [`super::m1a_5`] and [`super::m1a_6`]): a fresh test database, the startup
//! mirror, the
//! deployment-local socket and the admin listener, and the built
//! `skyoauth-operator` run against both, with what a journey reads from
//! their answers. A helper module with no tests of its own.
//!
//! The binary is the file `SKYOAUTH_OPERATOR_BIN` names
//! (`harness::local_client_round_trip::operator_bin`, which fails when the
//! variable is unset or names no file), each run through `run_checked`
//! (under `timeout`, an empty environment, an exit code of 0 to 6,
//! printable ASCII only). Its key and body files are in a private
//! directory, and no run may print their paths or the listener's address.

use std::{
    ffi::OsString, fs, net::SocketAddr, os::unix::fs::PermissionsExt, sync::Arc, time::Duration,
};

use serde_json::Value;
use skyoauth_scenarios::pg::TestDb;
use skyoauth_service::{
    ids::test_support::SequentialIds,
    persistence::{
        PgPool,
        registry::{
            self, InstanceSecurityPolicy, RecoveryState, RegistryError,
            mirror::{self, Deployment, MirroredSink},
        },
    },
};

use super::m1a_9::test_recovery_public_key;
use super::redaction::Secrets;
use super::runner::count;
use crate::harness::{
    admin_tls::{Fixture, credential_identity, spki},
    local_client_round_trip::{operator_bin, run_checked},
};
use crate::security::{
    ledger::audit_head,
    local_fixture::{Server, TestClock},
    tls_fixture::{
        CLIENT_CA_REF, DEFAULT_BUNDLES, MIN_SERVED_CONNECTIONS, PrivateDir, ServedListener,
    },
    wire_fixture::at,
};

/// The TLS fixture leaf of the bootstrapped `security_admin`, under
/// `client_ca`.
pub(super) const SECURITY_ADMIN: &str = "client_ed25519";
/// The TLS fixture leaf of the tenant's `trust_admin`, under `client_ca_2`.
pub(super) const TRUST_ADMIN: &str = "client_ca2_ed25519";

/// The connections of the listener's pool, at least the listener's floor.
const SERVED_CONNECTIONS: u32 = 4;
const _: () = assert!(SERVED_CONNECTIONS >= MIN_SERVED_CONNECTIONS);
/// The server name the binary checks the listener's certificate for.
const SERVER_NAME: &str = "localhost";
/// The seeds of the ID generators of the mirror, the socket and the
/// listener, so no two generate one ID.
const MIRROR_SEED: u64 = 0;
const SOCKET_SEED: u64 = 1;
const LISTENER_SEED: u64 = 2;

/// Lowercase hexadecimal.
pub(super) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The stored `actor` of the operator `id` (the canonical JSON text).
pub(super) fn security_admin_actor(id: &str) -> String {
    format!(r#"{{"id":"{id}","type":"operator"}}"#)
}

/// The stored `actor` of the bootstrap's event, the deployment operator
/// (IR-057, IR-058), as its canonical JSON text.
const DEPLOYMENT_ACTOR: &str = r#"{"id":"deployment_operator","type":"operator"}"#;

/// What [`Installation::bootstrap`] printed, and the IDs in it.
pub(super) struct Bootstrapped {
    pub(super) printed: String,
    pub(super) admin: String,
    pub(super) credential: String,
    pub(super) binding: String,
}

/// One audit event's columns.
#[derive(Debug, sqlx::FromRow)]
pub(super) struct Event {
    pub(super) action: String,
    pub(super) actor: String,
    pub(super) outcome: String,
    pub(super) object_id: String,
    pub(super) new_revision: Option<i64>,
}

/// The member `name` of `object`, a string.
#[track_caller]
pub(super) fn text<'a>(object: &'a Value, name: &str) -> &'a str {
    object[name]
        .as_str()
        .unwrap_or_else(|| panic!("no string {name}: {object}"))
}

/// The member `revision` of `object`.
#[track_caller]
pub(super) fn revision(object: &Value) -> i64 {
    object["revision"]
        .as_i64()
        .unwrap_or_else(|| panic!("no revision: {object}"))
}

/// Asserts that `object` holds every member of `requested`, but the
/// command's `acknowledge_widening`, and that it is at revision 1.
#[track_caller]
pub(super) fn assert_written(what: &str, object: &Value, requested: &Value) {
    for (name, value) in requested.as_object().unwrap() {
        if name != "acknowledge_widening" {
            assert_eq!(&object[name], value, "{what}: {name}: {object}");
        }
    }
    assert_eq!(revision(object), 1, "{what}: {object}");
}

/// One output line: `what`, the object's ID, `members` and its revision.
#[track_caller]
pub(super) fn line(what: &str, object: &Value, members: &[&str]) -> String {
    let mut shown = format!("{what}: {}", text(object, "id"));
    for name in members {
        shown.push_str(&format!(", {name}: {}", text(object, name)));
    }
    format!("{shown}, revision {}", count(revision(object)))
}

/// `lines` of the binary's output, the random `instance_id` shown as `ID`.
pub(super) fn shown<'a>(lines: impl Iterator<Item = &'a str>, instance_id: &str) -> Vec<String> {
    lines
        .map(|line| line.replace(&format!("\"{instance_id}\""), "ID"))
        .collect()
}

/// One object the journey wrote, to read back.
pub(super) struct Written {
    pub(super) what: &'static str,
    pub(super) leaf: &'static str,
    pub(super) words: [&'static str; 2],
    pub(super) flags: Vec<String>,
    pub(super) object: Value,
}

/// The servers of a started installation.
struct Served {
    socket: Server,
    listener: ServedListener,
    socket_pool: PgPool,
    served_pool: PgPool,
    instance_id: String,
    /// The socket's transport's clock.
    clock: Arc<TestClock>,
}

pub(super) struct Installation {
    db: TestDb,
    pool: PgPool,
    served: Option<Served>,
    tls: Fixture,
    /// The listener's trust bundles.
    bundles: &'static [(&'static str, &'static [&'static str])],
    files: PrivateDir,
    /// The sequence of the last event a step asserted.
    asserted: i64,
}

impl Installation {
    /// A fresh test database, nothing started.
    pub(super) async fn new() -> Self {
        let db = TestDb::create().await;
        let pool = db.pool().await;
        Self {
            db,
            pool,
            served: None,
            tls: Fixture::load(),
            bundles: DEFAULT_BUNDLES,
            files: PrivateDir::new(),
            asserted: 0,
        }
    }

    /// With the listener trusting `bundles` in place of [`DEFAULT_BUNDLES`].
    pub(super) fn trusting(
        mut self,
        bundles: &'static [(&'static str, &'static [&'static str])],
    ) -> Self {
        self.bundles = bundles;
        self
    }

    /// The owner's pool, for the ledger and the registry's reads.
    pub(super) fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Starts the installation as the server starts (the startup mirror,
    /// gate off, not single actor, no sink; then the socket and the
    /// listener): the mirrored `instance_id`.
    pub(super) async fn start(&mut self) -> String {
        let (_, runtime) = self.db.runtime_pool(1).await;
        let outcome = mirror::sync(
            &runtime,
            &Deployment {
                single_actor_mode: false,
                sink: MirroredSink::Absent,
            },
            &SequentialIds::with_seed(MIRROR_SEED),
            at(0),
            Duration::from_secs(30),
        )
        .await
        .expect("the startup mirror");
        runtime.close().await;
        assert!(outcome.created, "{outcome:?}");
        self.asserted = 1;
        let (_, socket_pool) = self.db.runtime_pool(2).await;
        let clock = TestClock::new();
        let socket = Server::start_with_seed(&socket_pool, &clock, SOCKET_SEED).await;
        let (_, served_pool) = self.db.runtime_pool(SERVED_CONNECTIONS).await;
        let listener = ServedListener::start_with_ids(
            &served_pool,
            self.bundles,
            Some(Arc::new(SequentialIds::with_seed(LISTENER_SEED))),
        )
        .await;
        self.served = Some(Served {
            socket,
            listener,
            socket_pool,
            served_pool,
            instance_id: outcome.instance_id.clone(),
            clock,
        });
        outcome.instance_id
    }

    fn served(&self) -> &Served {
        self.served.as_ref().expect("a started installation")
    }

    /// Moves the socket's transport's clock forward by `by`.
    pub(super) fn advance(&self, by: Duration) {
        self.served().clock.advance(by);
    }

    /// The recovery state, if one is stored.
    pub(super) async fn recovery_state(&self) -> Option<RecoveryState> {
        registry::get_recovery_state(&self.pool).await.unwrap()
    }

    pub(super) async fn policy(&self) -> InstanceSecurityPolicy {
        match registry::get_instance_security_policy(&self.pool).await {
            Ok(policy) => policy,
            Err(RegistryError::NotFound) => panic!("no instance security policy"),
            Err(error) => panic!("the instance security policy: {error:?}"),
        }
    }

    /// Every audit event after the sequence `head`, in chain order.
    /// Read-only SQL of the test's assertions: the registry lists no events.
    pub(super) async fn events_after(&self, head: i64) -> Vec<Event> {
        sqlx::query_as(
            "SELECT action, actor, outcome, object_id, new_revision FROM audit_event WHERE sequence > $1 \
             ORDER BY sequence",
        )
        .bind(head)
        .fetch_all(&self.pool)
        .await
        .unwrap()
    }

    /// The last sequence the start, the bootstrap and the writes account
    /// for.
    pub(super) fn asserted_events(&self) -> i64 {
        self.asserted
    }

    /// The path of `leaf`'s public key, DER `SubjectPublicKeyInfo`.
    pub(super) fn key_file(&self, leaf: &str) -> String {
        let path = self.files.file(&format!("{leaf}.der"), "");
        fs::write(&path, spki(&self.tls, leaf).as_ref()).unwrap();
        path.to_str().unwrap().to_owned()
    }

    /// The stored public identity of `leaf`'s key.
    pub(super) fn identity(&self, leaf: &str) -> String {
        credential_identity(&self.tls, leaf)
    }

    /// The path `name` in the workstation's private directory, for a file
    /// the binary writes (`--out`) and reads back.
    pub(super) fn file_path(&self, name: &str) -> String {
        self.files.path(name).to_str().unwrap().to_owned()
    }

    /// The path of the `--seed-file` `name` holding the hexadecimal
    /// `seed`, mode 0600, as `sign` requires it.
    pub(super) fn seed_file(&self, name: &str, seed: &str) -> String {
        let path = self.files.file(name, &format!("{seed}\n"));
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        path.to_str().unwrap().to_owned()
    }

    /// The path of the `--body` file `name` holding `body`.
    pub(super) fn body_file(&self, name: &str, body: &Value) -> String {
        let path = self.files.file(name, &body.to_string());
        path.to_str().unwrap().to_owned()
    }

    /// Runs the binary with `arguments`, asserting that no output holds the
    /// listener's address or the path of a file of the workstation.
    fn binary(&self, arguments: &[OsString], command: &str) -> (i32, String, String) {
        let (code, stdout, stderr) = run_checked(&operator_bin(), arguments, command);
        let address = self.served().listener.address().to_string();
        for argument in arguments {
            let needle = argument.to_string_lossy();
            if needle.starts_with('/') || needle == address {
                assert!(
                    !stdout.contains(&*needle) && !stderr.contains(&*needle),
                    "{needle} is printed: {stdout}{stderr}"
                );
            }
        }
        (code, stdout, stderr)
    }

    /// The offline command `arguments` (no socket, no listener): its exit
    /// code and both outputs.
    pub(super) fn offline(&self, arguments: &[&str]) -> (i32, String, String) {
        let arguments: Vec<OsString> = arguments.iter().map(OsString::from).collect();
        let command = arguments[0].to_string_lossy().into_owned();
        self.binary(&arguments, &command)
    }

    /// The socket's `command` with `rest`: its exit code and both outputs.
    pub(super) fn local_run(&self, command: &str, rest: &[&str]) -> (i32, String, String) {
        let socket = &self.served().socket;
        let mut arguments: Vec<OsString> = vec![
            command.into(),
            "--socket".into(),
            socket.path().as_os_str().to_owned(),
            "--service-uid".into(),
            socket.service_uid().to_string().into(),
        ];
        arguments.extend(rest.iter().map(OsString::from));
        self.binary(&arguments, command)
    }

    /// The socket's `command` with `rest`, which must succeed: its standard
    /// output. The bootstrap's event is accounted for.
    pub(super) fn local(&mut self, command: &str, rest: &[&str]) -> String {
        let (code, stdout, stderr) = self.local_run(command, rest);
        assert_eq!((code, stderr.as_str()), (0, ""), "{command}: {stdout}");
        if command == "bootstrap" {
            self.asserted += 1;
        }
        stdout
    }

    /// The listener's address, for a test client of it; never shown.
    pub(super) fn address(&self) -> SocketAddr {
        self.served().listener.address()
    }

    /// The TLS fixture the listener and the operators' files come from.
    pub(super) fn tls(&self) -> &Fixture {
        &self.tls
    }

    /// The mirrored `instance_id`, never shown.
    pub(super) fn instance_id(&self) -> &str {
        &self.served().instance_id
    }

    /// `bootstrap` on the socket of the first `security_admin`, whose key is
    /// [`SECURITY_ADMIN`]'s, with the committed TEST-ONLY recovery key:
    /// asserts the recovery state it stored and its one audit event, and
    /// returns the printed IDs.
    pub(super) async fn bootstrap(&mut self) -> Bootstrapped {
        let instance_id = self.served().instance_id.clone();
        let recovery_public_key = test_recovery_public_key();
        let key_file = self.key_file(SECURITY_ADMIN);
        let mark = audit_head(&self.pool).await;
        let printed = self.local(
            "bootstrap",
            &[
                "--instance-id",
                &instance_id,
                "--credential-spki",
                &key_file,
                "--trust-anchor",
                CLIENT_CA_REF,
                "--recovery-key",
                &hex(&recovery_public_key),
            ],
        );
        let quoted = |name: &str| {
            printed
                .lines()
                .find_map(|line| line.strip_prefix(&format!("{name}: \"")))
                .and_then(|value| value.strip_suffix('"'))
                .unwrap_or_else(|| panic!("no {name}: {printed}"))
                .to_owned()
        };
        let (admin, credential, binding) = (
            quoted("admin_id"),
            quoted("credential_id"),
            quoted("binding_id"),
        );
        let state = self
            .recovery_state()
            .await
            .expect("a recovery state after the bootstrap");
        assert!(
            state.instance_id == instance_id
                && state.bootstrap_closed
                && state.recovery_public_key == recovery_public_key
                && state.recovery_key_epoch == 1,
            "the recovery state was not written as requested"
        );
        let events = self.events_after(mark).await;
        assert_eq!(events.len(), 1, "the bootstrap's events: {events:?}");
        assert_eq!(
            (
                events[0].action.as_str(),
                events[0].actor.as_str(),
                events[0].outcome.as_str()
            ),
            ("recovery_state.create", DEPLOYMENT_ACTOR, "success")
        );
        Bootstrapped {
            printed,
            admin,
            credential,
            binding,
        }
    }

    /// Accounts for `events` audit events that a step asserted itself (a
    /// pending request or a decision, which [`Installation::created`] does
    /// not make).
    pub(super) fn account(&mut self, events: usize) {
        self.asserted += i64::try_from(events).unwrap();
    }

    /// `remote WORDS` as `leaf`, with every connection flag, then `flags`.
    pub(super) fn remote<const N: usize>(
        &self,
        leaf: &str,
        words: [&str; N],
        flags: &[&str],
    ) -> (i32, String, String) {
        let served = self.served();
        let ca = self
            .files
            .file("ca.pem", self.tls.certificate_pem("server_ca"));
        let cert = self
            .files
            .file(&format!("{leaf}.pem"), self.tls.certificate_pem(leaf));
        let key = self
            .files
            .file(&format!("{leaf}.key"), self.tls.private_key_pem(leaf));
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
        let address = served.listener.address().to_string();
        let mut arguments: Vec<OsString> = vec!["remote".into()];
        arguments.extend(words.iter().map(OsString::from));
        for (flag, value) in [
            ("--endpoint", address.as_str()),
            ("--server-name", SERVER_NAME),
            ("--instance-id", served.instance_id.as_str()),
        ] {
            arguments.extend([flag.into(), value.into()]);
        }
        for (flag, path) in [("--ca", &ca), ("--cert", &cert), ("--key", &key)] {
            arguments.extend([flag.into(), path.as_os_str().to_owned()]);
        }
        arguments.extend(flags.iter().map(OsString::from));
        arguments.push("--json".into());
        self.binary(&arguments, "remote")
    }

    /// The object of a successful `remote WORDS --json` whose `result` is
    /// `expected`.
    fn object<const N: usize>(
        &self,
        leaf: &str,
        words: [&str; N],
        flags: &[&str],
        expected: &str,
    ) -> Value {
        let (code, stdout, stderr) = self.remote(leaf, words, flags);
        assert_eq!(
            (code, stderr.as_str()),
            (0, ""),
            "{words:?}: {stdout}{stderr}"
        );
        let mut object: Value = serde_json::from_str(&stdout).unwrap();
        let result = object.as_object_mut().unwrap().remove("result");
        assert_eq!(
            result.as_ref().and_then(Value::as_str),
            Some(expected),
            "{words:?}: {stdout}"
        );
        object
    }

    /// The object of the `remote` read `words` as `leaf`.
    pub(super) fn read<const N: usize>(
        &self,
        leaf: &str,
        words: [&str; N],
        flags: &[&str],
    ) -> Value {
        self.object(leaf, words, flags, "ok")
    }

    /// The object of the `remote` write `words` as `leaf`, applied, which
    /// appended exactly `events` (action and outcome, in order), each by
    /// `actor`, and each naming an object the answer holds.
    pub(super) async fn created<const N: usize>(
        &mut self,
        leaf: &str,
        words: [&str; N],
        flags: &[&str],
        actor: &str,
        events: &[(&str, &str)],
    ) -> Value {
        let head = self.asserted;
        let object = self.object(leaf, words, flags, "applied");
        let appended = self.events_after(head).await;
        let shown: Vec<(&str, &str)> = appended
            .iter()
            .map(|event| (event.action.as_str(), event.outcome.as_str()))
            .collect();
        assert_eq!(shown, events, "{words:?}: {appended:?}");
        for event in &appended {
            assert_eq!(event.actor, actor, "{words:?}: {event:?}");
            let named = [&object, &object["operator"], &object["credential"]]
                .into_iter()
                .find(|part| part["id"] == event.object_id.as_str())
                .unwrap_or_else(|| panic!("{words:?}: {event:?} names no object of {object}"));
            // An operator and a credential have no revision (OQ-IR-16).
            if let Some(revision) = named["revision"].as_i64() {
                assert_eq!(event.new_revision, Some(revision), "{words:?}: {event:?}");
            }
        }
        self.asserted += i64::try_from(appended.len()).unwrap();
        object
    }

    /// The standard error of the `remote` command `words` as `leaf`, which
    /// must be refused (exit 1, nothing on standard output) with `code`.
    pub(super) fn refused<const N: usize>(
        &self,
        leaf: &str,
        words: [&str; N],
        flags: &[&str],
        code: &str,
    ) -> String {
        let (exit, stdout, stderr) = self.remote(leaf, words, flags);
        assert_eq!((exit, stdout.as_str()), (1, ""), "{words:?}: {stderr}");
        assert!(stderr.contains(code), "{words:?}: {stderr}");
        stderr
    }

    /// Stops the servers and drops the database: the run's secrets.
    pub(super) async fn finish(self) -> Secrets {
        let secrets = Secrets::for_database(&self.db);
        let served = self.served.expect("a started installation");
        served.listener.stop().await;
        served.socket.stop().await;
        self.db
            .drop([self.pool, served.socket_pool, served.served_pool])
            .await;
        secrets
    }
}
