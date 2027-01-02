//! A48 from the server binary's own start: `skyoauth-service` run on an
//! empty installation (a migrated database holding no row the start does
//! not write), with `SKYOAUTH_SINGLE_ACTOR_MODE` in its environment as a
//! deployment sets it, its deployment-local socket and its admin listener;
//! then the built `skyoauth-operator`'s `status`, `bootstrap` and a toggle
//! of the second-approver gate (tasks §8 A48: "with `single_actor_mode` set
//! in deployment configuration, one `security_admin` turns it on or off";
//! IR-053). `security::a48_chain_policy` drives the same rule on the
//! library calls the start makes; here the process is the server's, so the
//! variable's reading, the mirror, the two listeners and their order are
//! the binary's own.
//!
//! **The binaries.** `SKYOAUTH_SERVICE_BIN` names the built
//! `skyoauth-service` and `SKYOAUTH_OPERATOR_BIN` the built
//! `skyoauth-operator`; both must be set, so the test fails, never skips,
//! without them. The server gets no variable of the test's environment: its
//! database URL (a login of the runtime role), `127.0.0.1:0` for both TCP
//! listeners, a socket in a private directory, the TLS fixture's server
//! certificate, key and trust anchors, and the variable under test. The
//! admin listener's port is read from its `admin listener listening` line.
//!
//! **Controls.** The same start without the variable mirrors
//! `single_actor_mode` off, and the same toggle is then pending and applies
//! nothing.

use std::{
    collections::{HashMap, VecDeque},
    ffi::OsString,
    fs,
    io::{BufRead as _, BufReader},
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::mpsc,
    time::{Duration, Instant},
};

use serde_json::{Value, json};
use skyoauth_scenarios::pg::TestDb;
use skyoauth_service::persistence::registry::get_instance_security_policy;

use super::{
    a22_binary::Workstation,
    a48_chain::{UPDATE, toggle},
    a48_chain_fixture::{FIRST, SYSTEM, events_after, hex, line_value, operator},
    tls_fixture::{DEFAULT_BUNDLES, PrivateDir, listener_variables},
};
use crate::harness::{
    admin_tls::{Fixture, spki},
    local_client_round_trip::{operator_bin, run_checked},
};

/// The variable naming the built server binary.
const SERVICE_BIN_VAR: &str = "SKYOAUTH_SERVICE_BIN";
/// A bound on the start, so a server that never listens fails the test;
/// never reached by a passing run.
const START_GUARD: Duration = Duration::from_secs(60);
/// The log lines kept for a failed start.
const LOG_TAIL: usize = 50;

pub(super) fn service_bin() -> PathBuf {
    let path = std::env::var_os(SERVICE_BIN_VAR)
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| panic!("{SERVICE_BIN_VAR} must name the built skyoauth-service binary"));
    let path = PathBuf::from(path);
    assert!(path.is_file(), "{SERVICE_BIN_VAR} names no file");
    path
}

/// The running server, killed when dropped.
pub(super) struct Server(pub(super) Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The value of `addr=` in a log line.
fn logged_address(line: &str) -> String {
    line.split_whitespace()
        .find_map(|word| word.strip_prefix("addr="))
        .unwrap_or_else(|| panic!("no address: {line}"))
        .to_owned()
}

/// Starts the server with `variables` and no other environment: the server
/// and the admin listener's address, once it is listening.
pub(super) fn serve(variables: &HashMap<&'static str, OsString>) -> (Server, String) {
    let (server, _, admin) = launch(variables, false);
    (server, admin)
}

/// [`serve`], also giving the public listener's address when it was logged;
/// with `public`, only once it was.
pub(super) fn launch(
    variables: &HashMap<&'static str, OsString>,
    public: bool,
) -> (Server, Option<String>, String) {
    let mut command = Command::new(service_bin());
    command
        .env_clear()
        .envs(variables)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut server = Server(command.spawn().expect("the server starts"));
    let output = server.0.stdout.take().expect("the piped log");
    let (line, lines) = mpsc::channel();
    // Reads to the end, so that the server never blocks on a full pipe.
    std::thread::spawn(move || {
        for read in BufReader::new(output).lines() {
            let Ok(read) = read else { break };
            let _ = line.send(read);
        }
    });
    // One deadline for the whole start, so that a server that keeps logging
    // and never listens fails too; the last lines say why.
    let deadline = Instant::now() + START_GUARD;
    let mut log = VecDeque::new();
    let (mut address, mut admin) = (None, None);
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let read = match lines.recv_timeout(left) {
            Ok(read) if !left.is_zero() => read,
            _ => panic!("the server did not listen: {log:#?}"),
        };
        if read.contains("admin listener listening") {
            admin = Some(logged_address(&read));
        } else if read.contains(" listening addr=") {
            address = Some(logged_address(&read));
        }
        if let Some(admin) = &admin
            && (!public || address.is_some())
        {
            return (server, address, admin.clone());
        }
        if log.len() == LOG_TAIL {
            log.pop_front();
        }
        log.push_back(read);
    }
}

/// One start on an empty installation, with `SKYOAUTH_SINGLE_ACTOR_MODE`
/// set to `single_actor_mode` when given; then `status`, `bootstrap` and
/// the gate's toggle on by the bootstrapped `security_admin`. Asserts the
/// mirrored mode, and that the toggle applies at once exactly when the mode
/// is on.
async fn start_then_toggle(single_actor_mode: Option<&str>) {
    let single = single_actor_mode == Some("true");
    let mut db = TestDb::create().await;
    let pool = db.pool().await;
    let url = db.runtime_login_url().await;
    let tls = Fixture::load();
    let files = PrivateDir::new();
    let socket = files.file("local.sock", "");
    fs::remove_file(&socket).unwrap();
    let mut variables = listener_variables(&tls, &files, DEFAULT_BUNDLES);
    variables.extend([
        ("SKYOAUTH_DATABASE_URL", OsString::from(url)),
        ("SKYOAUTH_ADDR", OsString::from("127.0.0.1:0")),
        ("SKYOAUTH_LOCAL_SOCKET", socket.clone().into_os_string()),
        ("RUST_LOG", OsString::from("info")),
        ("NO_COLOR", OsString::from("1")),
    ]);
    if let Some(value) = single_actor_mode {
        variables.insert("SKYOAUTH_SINGLE_ACTOR_MODE", OsString::from(value));
    }
    assert_eq!(
        events_after(&pool, 0).await,
        [],
        "an empty installation has no audit event"
    );
    let (server, address) = tokio::task::spawn_blocking(move || serve(&variables))
        .await
        .unwrap();

    // The start's one write: the policy row, with the variable's mode.
    let policy = get_instance_security_policy(&pool).await.unwrap();
    assert_eq!(
        (
            policy.single_actor_mode,
            policy.widening_second_approver,
            policy.revision
        ),
        (single, false, 1)
    );
    let started = events_after(&pool, 0).await;
    assert_eq!(started.len(), 1, "{started:?}");
    assert_eq!(
        (started[0].0.as_str(), started[0].1.as_str()),
        ("instance_security_policy.create", SYSTEM)
    );

    // The socket: `status` prints the mirrored instance, `bootstrap` adopts
    // it. The socket's service UID is this process's.
    let uid = {
        use std::os::unix::fs::MetadataExt as _;
        fs::symlink_metadata(&socket).unwrap().uid().to_string()
    };
    let local = |command: &str, rest: &[&str]| {
        let mut arguments: Vec<OsString> = vec![
            command.into(),
            "--socket".into(),
            socket.clone().into_os_string(),
            "--service-uid".into(),
            uid.clone().into(),
        ];
        arguments.extend(rest.iter().map(OsString::from));
        let (code, stdout, stderr) = run_checked(&operator_bin(), &arguments, command);
        assert_eq!((code, stderr.as_str()), (0, ""), "{command}: {stdout}");
        stdout
    };
    let status = local("status", &[]);
    assert_eq!(line_value(&status, "instance_id"), policy.instance_id);
    let key = files.file("first.der", "");
    fs::write(&key, spki(&tls, FIRST).as_ref()).unwrap();
    let recovery = hex(&ed25519_dalek::SigningKey::from_bytes(&[0x48; 32])
        .verifying_key()
        .to_bytes());
    let bootstrap = local(
        "bootstrap",
        &[
            "--instance-id",
            &policy.instance_id,
            "--credential-spki",
            key.to_str().unwrap(),
            "--trust-anchor",
            DEFAULT_BUNDLES[0].0,
            "--recovery-key",
            &recovery,
        ],
    );
    let admin = line_value(&bootstrap, "admin_id");

    // The toggle over mutual TLS.
    let first = Workstation::at(&tls, &address, &policy.instance_id, FIRST);
    let head = events_after(&pool, 0).await.len();
    let run = first.run(&UPDATE, &toggle("true", "1", &["--json"]));
    assert_eq!((run.code, run.stderr.as_str()), (0, ""), "{run:?}");
    let answered: Value = serde_json::from_str(&run.stdout).unwrap();
    let after = get_instance_security_policy(&pool).await.unwrap();
    let events = events_after(&pool, i64::try_from(head).unwrap()).await;
    let events: Vec<(&str, &str)> = events
        .iter()
        .map(|(action, actor, _)| (action.as_str(), actor.as_str()))
        .collect();
    let actor = operator(&admin);
    assert_eq!(after.single_actor_mode, single);
    if single {
        assert_eq!(answered["result"], json!("applied"), "{answered}");
        assert_eq!((after.widening_second_approver, after.revision), (true, 2));
        assert_eq!(
            events,
            [("instance_security_policy.update", actor.as_str())]
        );
    } else {
        assert_eq!(answered["result"], json!("pending"), "{answered}");
        assert_eq!((after.widening_second_approver, after.revision), (false, 1));
        assert_eq!(
            events,
            [("administrative_operation.create", actor.as_str())]
        );
    }
    drop(server);
    db.drop([pool]).await;
}

/// See the module docs.
#[tokio::test(flavor = "multi_thread")]
async fn a48_pos_the_server_start_mirrors_single_actor_mode_and_one_admin_toggles_at_once() {
    start_then_toggle(Some("true")).await;
}

/// See the module docs: the control.
#[tokio::test(flavor = "multi_thread")]
async fn a48_neg_a_server_start_without_single_actor_mode_leaves_the_toggle_pending() {
    start_then_toggle(None).await;
}
