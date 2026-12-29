//! A65 from the server binary's own start: the built `skyoauth-service`,
//! run as a process on a test database with
//! `SKYOAUTH_SIGNATURE_ALGORITHMS` and
//! `SKYOAUTH_SIGNATURE_ALGORITHMS_ACKNOWLEDGE_WIDENING` in its environment
//! as a deployment sets them (`docs/proposals/signature-algorithm-policy.md`,
//! sections 2 and 3: "Nothing usable: validated at start", "Deployment
//! configuration, mirrored", "Widening needs an acknowledgement"; tasks §8
//! row A65). [`super::a65`] drives the same rules on the library calls the
//! start makes (`persistence::signature_algorithms_from_lookup` and
//! `mirror::sync_with_algorithms`); here the variable's reading, the
//! refusal's exit, the listeners and the mirror are the binary's own.
//!
//! **Tests of A65's `implemented` M1a stage.**
//!
//! **The binary.** `SKYOAUTH_SERVICE_BIN` names the built
//! `skyoauth-service` ([`service_bin`]); it must be set, so these tests
//! fail, never skip, without it. The server gets no variable of the
//! test's environment ([`Installation::variables`]): its database URL (a
//! login of the runtime role), `127.0.0.1:0` for both TCP listeners, a
//! socket in a private directory, the TLS fixture's server certificate,
//! key and trust anchors (`tls_fixture::listener_variables`), and the two
//! variables under test. A start that serves is read up to its `admin
//! listener listening` line ([`serve`]) and stopped with `SIGTERM`, exit 0
//! ([`stop`]), so the socket's path is removed before the next start. A
//! refused start is run to its exit ([`Installation::refused`]): exit 1,
//! no `listening` line in its output, no socket left at its path.
//!
//! **What is read.** The row's `signature_algorithm_policy` and revision
//! and the audit events are read with read-only SQL
//! ([`Installation::policy`], [`events_after`]); "nothing written" is
//! `security::ledger` (every table and the audit chain head). Event IDs
//! are the server's random ones, read back from the events.
//!
//! Not here: the log lines' wording beyond the variable's name and the
//! acknowledgement the refusal prints (`service/tests/serve_policy_mirror.rs`
//! asserts them, at service level), and the served routes under a refused
//! key (`security::a65_served`, on the stage of this module).

use std::{
    collections::HashMap,
    ffi::OsString,
    fs,
    path::PathBuf,
    process::{Command, Stdio},
    sync::mpsc,
    time::Duration,
};

use skyoauth_scenarios::pg::TestDb;
use skyoauth_service::persistence::PgPool;

use super::{
    a48_server_start::{Server, serve, service_bin},
    a65::{ALL_ALLOWED, NO_P256},
    ledger::{assert_unchanged, ledger},
    tls_fixture::{DEFAULT_BUNDLES, PrivateDir, listener_variables},
};
use crate::harness::admin_tls::Fixture;

/// The variable of the policy and of its widening's acknowledgement.
const ALGORITHMS_VAR: &str = "SKYOAUTH_SIGNATURE_ALGORITHMS";
const ACKNOWLEDGE_VAR: &str = "SKYOAUTH_SIGNATURE_ALGORITHMS_ACKNOWLEDGE_WIDENING";

/// A bound on a refused start's run and on a stop, so a server that never
/// exits fails the test; never reached by a passing run.
const EXIT_GUARD: Duration = Duration::from_secs(60);

/// The stored `actor` of the reserved system actor (IR-058).
pub(super) const SYSTEM: &str = r#"{"id":"system","type":"system"}"#;

/// Malformed settings: an unknown state, and text that is no
/// comma-separated list.
const MALFORMED: [&str; 2] = ["p256=block", "p256 = refused"];
/// Settings that leave nothing usable: `ed25519` and `p256` both refused,
/// and every key refused.
const NOTHING_USABLE: [&str; 2] = [
    "ed25519=refused,p256=refused",
    "ed25519=refused,p256=refused,p384=refused,p521=refused,rsa=refused,rsa2048=refused",
];

/// An audit event as read here: actor, action, object, previous and new
/// revision, outcome.
pub(super) type Event = (String, String, String, Option<i64>, Option<i64>, String);

/// Every audit event after the sequence `head`, in chain order. Read-only
/// SQL: the registry reads no audit event back.
pub(super) async fn events_after(pool: &PgPool, head: i64) -> Vec<Event> {
    sqlx::query_as(
        "SELECT actor::text, action, object_id, previous_revision, new_revision, outcome \
         FROM audit_event WHERE sequence > $1 ORDER BY sequence",
    )
    .bind(head)
    .fetch_all(pool)
    .await
    .unwrap()
}

/// The event of the policy row's `action` on `instance_id` by the system,
/// the row at revision 1 before (`previous`) and after.
fn system_event(action: &str, instance_id: &str, previous: Option<i64>) -> Event {
    (
        SYSTEM.into(),
        format!("instance_security_policy.{action}"),
        instance_id.into(),
        previous,
        Some(1),
        "success".into(),
    )
}

/// The ID of the latest `change_algorithms` event, by sequence: the
/// `<event>` of the acknowledgement. Read-only SQL.
async fn latest_change(pool: &PgPool) -> String {
    sqlx::query_scalar(
        "SELECT id FROM audit_event \
         WHERE action = 'instance_security_policy.change_algorithms' \
         ORDER BY sequence DESC LIMIT 1",
    )
    .fetch_one(pool)
    .await
    .unwrap()
}

/// Sends `signal` (`-TERM`, `-KILL`) to the process `pid`.
fn signal(signal: &str, pid: u32) {
    let status = Command::new("kill")
        .args([signal, &pid.to_string()])
        .status()
        .unwrap();
    assert!(status.success(), "kill {signal} {pid}");
}

/// Stops a server that listens: `SIGTERM`, then its exit 0 within
/// [`EXIT_GUARD`] (a server that does not exit is killed and fails the
/// test).
pub(super) fn stop(mut server: Server) {
    let pid = server.0.id();
    signal("-TERM", pid);
    let status = std::thread::scope(|scope| {
        let (sent, received) = mpsc::channel();
        let child = &mut server.0;
        scope.spawn(move || {
            let _ = sent.send(child.wait());
        });
        match received.recv_timeout(EXIT_GUARD) {
            Ok(status) => status.unwrap(),
            Err(_) => {
                signal("-KILL", pid);
                panic!("the server did not stop");
            }
        }
    });
    assert_eq!(status.code(), Some(0), "the server's stop");
}

/// A test database with no row the server's start does not write, and the
/// files of its server: the TLS fixture's, and the socket's path.
pub(super) struct Installation {
    db: TestDb,
    /// The owner's pool, for the ledger and the read-only SQL.
    pub(super) pool: PgPool,
    url: String,
    pub(super) tls: Fixture,
    pub(super) files: PrivateDir,
    pub(super) socket: PathBuf,
    /// The trust anchors of its starts ([`DEFAULT_BUNDLES`] unless a test
    /// sets others).
    pub(super) bundles: &'static [(&'static str, &'static [&'static str])],
}

impl Installation {
    /// A fresh, migrated database: no policy row, no audit event.
    pub(super) async fn new() -> Self {
        let mut db = TestDb::create().await;
        let pool = db.pool().await;
        let url = db.runtime_login_url().await;
        let files = PrivateDir::new();
        let socket = files.file("local.sock", "");
        fs::remove_file(&socket).unwrap();
        let installation = Self {
            db,
            pool,
            url,
            tls: Fixture::load(),
            bundles: DEFAULT_BUNDLES,
            files,
            socket,
        };
        assert_eq!(installation.policy().await, None);
        assert_eq!(ledger(&installation.pool).await.head, 0);
        installation
    }

    /// The server's whole environment, with `algorithms` and `acknowledge`
    /// set when given.
    pub(super) fn variables(
        &self,
        algorithms: Option<&str>,
        acknowledge: Option<&str>,
    ) -> HashMap<&'static str, OsString> {
        let mut variables = listener_variables(&self.tls, &self.files, self.bundles);
        variables.extend([
            ("SKYOAUTH_DATABASE_URL", OsString::from(&self.url)),
            ("SKYOAUTH_ADDR", OsString::from("127.0.0.1:0")),
            (
                "SKYOAUTH_LOCAL_SOCKET",
                self.socket.clone().into_os_string(),
            ),
            ("RUST_LOG", OsString::from("info")),
            ("NO_COLOR", OsString::from("1")),
        ]);
        if let Some(value) = algorithms {
            variables.insert(ALGORITHMS_VAR, OsString::from(value));
        }
        if let Some(value) = acknowledge {
            variables.insert(ACKNOWLEDGE_VAR, OsString::from(value));
        }
        variables
    }

    /// A start that serves: the server and the admin listener's address.
    pub(super) async fn serve(
        &self,
        algorithms: Option<&str>,
        acknowledge: Option<&str>,
    ) -> (Server, String) {
        let variables = self.variables(algorithms, acknowledge);
        tokio::task::spawn_blocking(move || serve(&variables))
            .await
            .unwrap()
    }

    /// A start run to its exit within [`EXIT_GUARD`], asserted refused:
    /// exit 1, no `listening` line, no socket left at its path. Its whole
    /// output, standard output then standard error.
    pub(super) async fn refused(
        &self,
        algorithms: Option<&str>,
        acknowledge: Option<&str>,
    ) -> String {
        let mut command = Command::new(service_bin());
        command
            .env_clear()
            .envs(self.variables(algorithms, acknowledge))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let child = command.spawn().expect("the server starts");
        let pid = child.id();
        let output = tokio::task::spawn_blocking(move || {
            let (sent, received) = mpsc::channel();
            std::thread::spawn(move || {
                let _ = sent.send(child.wait_with_output());
            });
            received.recv_timeout(EXIT_GUARD).unwrap_or_else(|_| {
                signal("-KILL", pid);
                panic!("the refused start did not exit");
            })
        })
        .await
        .unwrap()
        .unwrap();
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.status.code(), Some(1), "{text}");
        assert!(!text.contains("listening"), "{text}");
        assert!(
            fs::symlink_metadata(&self.socket).is_err(),
            "a socket is left at its path: {text}"
        );
        text
    }

    /// The row's `instance_id`, `signature_algorithm_policy` and revision,
    /// if there is a row. Read-only SQL.
    pub(super) async fn policy(&self) -> Option<(String, String, i64)> {
        sqlx::query_as(
            "SELECT instance_id, signature_algorithm_policy, revision \
             FROM instance_security_policy",
        )
        .fetch_optional(&self.pool)
        .await
        .unwrap()
    }

    pub(super) async fn finish(self) {
        self.db.drop([self.pool]).await;
    }
}

/// A first start with the default policy (the row created with every key
/// `allowed`, one `create` event by the system) and a restart with
/// `p256=refused`, each stopped: the narrowing mirrored at revision 1 with
/// one `change_algorithms` event by the system. Returns the installation
/// and the row's `instance_id`.
async fn narrowed() -> (Installation, String) {
    let installation = Installation::new().await;
    let (server, _) = installation.serve(None, None).await;
    stop(server);
    let (instance_id, stored, revision) = installation.policy().await.unwrap();
    assert_eq!((stored.as_str(), revision), (ALL_ALLOWED, 1));
    assert_eq!(
        events_after(&installation.pool, 0).await,
        [system_event("create", &instance_id, None)]
    );
    let head = ledger(&installation.pool).await.head;
    let (server, _) = installation.serve(Some("p256=refused"), None).await;
    stop(server);
    assert_eq!(
        installation.policy().await,
        Some((instance_id.clone(), NO_P256.to_owned(), 1))
    );
    assert_eq!(
        events_after(&installation.pool, head).await,
        [system_event("change_algorithms", &instance_id, Some(1))]
    );
    (installation, instance_id)
}

/// A malformed `SKYOAUTH_SIGNATURE_ALGORITHMS` (an unknown state, text that
/// is no comma-separated list) and one that leaves nothing usable
/// (`ed25519` and `p256` both refused, every key refused) each make the
/// built server exit 1 before it connects to the database (no `connecting`
/// line), naming the variable and not its value, without listening (no
/// `listening` line, no socket) and without writing: on an empty
/// installation no row is created, and on one a first start created, the
/// row and every table are unchanged. The control: the default start
/// serves and creates the row.
#[tokio::test(flavor = "multi_thread")]
async fn a65_neg_the_server_binary_refuses_a_malformed_or_nothing_usable_policy_without_listening()
{
    let installation = Installation::new().await;
    for round in ["an empty installation", "an installation with its row"] {
        let before = ledger(&installation.pool).await;
        let row = installation.policy().await;
        for value in MALFORMED.iter().chain(&NOTHING_USABLE) {
            let text = installation.refused(Some(value), None).await;
            assert!(
                text.contains(&format!("{ALGORITHMS_VAR} ")),
                "{value}: {text}"
            );
            assert!(!text.contains(value), "{value} is echoed: {text}");
            assert!(!text.contains("connecting"), "{value}: {text}");
            assert_unchanged(
                &format!("{round}: a start with {value:?}"),
                &before,
                &ledger(&installation.pool).await,
            );
            assert_eq!(installation.policy().await, row, "{round}: {value}");
        }
        if row.is_none() {
            // The control: the default start serves and creates the row.
            let (server, _) = installation.serve(None, None).await;
            stop(server);
            let (_, stored, revision) = installation.policy().await.unwrap();
            assert_eq!((stored.as_str(), revision), (ALL_ALLOWED, 1));
        }
    }
    installation.finish().await;
}

/// A restart of the built server with `SKYOAUTH_SIGNATURE_ALGORITHMS`
/// narrowed (`p256=refused`, after a first start with every key `allowed`)
/// serves and has mirrored the narrowing into the row: the canonical text
/// with `p256` refused, at the same revision 1, with exactly one more
/// audit event, `instance_security_policy.change_algorithms` by the system
/// on the instance, outcome `success`. A narrowing needs no
/// acknowledgement, and none is set.
#[tokio::test(flavor = "multi_thread")]
async fn a65_pos_the_server_binary_mirrors_a_narrowing_at_restart() {
    let (installation, _) = narrowed().await;
    installation.finish().await;
}

/// After that narrowing, a restart of the built server with the variable
/// unset (every key `allowed`: `p256` widened from `refused`) and no
/// acknowledgement exits 1 without serving and without writing, printing
/// the acknowledgement that would pass: exactly
/// `<the latest change_algorithms event ID>;<the row's text>;<the
/// configured text>`. A stale acknowledgement (`initial;...`, as before the
/// first change) is refused the same way, and never echoed.
#[tokio::test(flavor = "multi_thread")]
async fn a65_neg_the_server_binary_refuses_a_widening_without_its_acknowledgement() {
    let (installation, instance_id) = narrowed().await;
    let expected = format!(
        "{};{NO_P256};{ALL_ALLOWED}",
        latest_change(&installation.pool).await
    );
    let printed = format!("set {ACKNOWLEDGE_VAR} to exactly {expected}");
    let before = ledger(&installation.pool).await;
    let stale = format!("initial;{NO_P256};{ALL_ALLOWED}");
    for acknowledge in [None, Some(stale.as_str())] {
        let text = installation.refused(None, acknowledge).await;
        assert!(text.contains(&printed), "{acknowledge:?}: {text}");
        assert!(!text.contains("initial;"), "{acknowledge:?}: {text}");
        assert_unchanged(
            &format!("a widening start with {acknowledge:?}"),
            &before,
            &ledger(&installation.pool).await,
        );
        assert_eq!(
            installation.policy().await,
            Some((instance_id.clone(), NO_P256.to_owned(), 1))
        );
    }
    installation.finish().await;
}

/// After that narrowing, a restart of the built server with the variable
/// unset and `SKYOAUTH_SIGNATURE_ALGORITHMS_ACKNOWLEDGE_WIDENING` exactly
/// `<the latest change_algorithms event ID>;<the row's text>;<the
/// configured text>` serves and has applied the widening: every key
/// `allowed`, at the same revision 1, with exactly one more audit event,
/// `instance_security_policy.change_algorithms` by the system.
#[tokio::test(flavor = "multi_thread")]
async fn a65_pos_the_server_binary_applies_a_widening_with_its_exact_acknowledgement() {
    let (installation, instance_id) = narrowed().await;
    let acknowledgement = format!(
        "{};{NO_P256};{ALL_ALLOWED}",
        latest_change(&installation.pool).await
    );
    let head = ledger(&installation.pool).await.head;
    let (server, _) = installation.serve(None, Some(&acknowledgement)).await;
    stop(server);
    assert_eq!(
        installation.policy().await,
        Some((instance_id.clone(), ALL_ALLOWED.to_owned(), 1))
    );
    assert_eq!(
        events_after(&installation.pool, head).await,
        [system_event("change_algorithms", &instance_id, Some(1))]
    );
    installation.finish().await;
}
