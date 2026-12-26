//! The one same-job run in real time (A64; layout §5 Q6: "one same-job
//! Linux run uses real time"): the built service (`SKYOAUTH_SERVICE_BIN`)
//! serves a fresh database (the helper's `fresh`: migrated, its runtime
//! role and a login of it) on its deployment-local socket, in a private
//! directory, with the system clock; the operator binary bootstraps the
//! instance there and issues a challenge (online commands), checks, signs
//! and verifies it as the workstation (offline commands, no `--now`: the
//! system clock), and restores with the response; the same response again
//! is refused. Nothing here injects a clock, and the served binary takes
//! none. The served binary's log is scanned for the test keys' seeds
//! (`secrets`).
//!
//! Timing: the start is awaited on the server's `listening` line (logged
//! after the socket is served), within [`START_GUARD`], never a sleep; each
//! operator command has its own default waits.

use std::{
    ffi::OsString,
    io::{BufRead as _, BufReader, Read},
    os::unix::fs::MetadataExt as _,
    path::Path,
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex, mpsc},
    thread::JoinHandle,
    time::{Duration, Instant},
};

use super::{
    Database, Run, TRUST_ANCHOR, TempDir, helper, identity, operator, secrets::seeds_in, spki,
    test_key, var,
};

/// The longest wait for the server's start: a guard against a hang, never
/// reached by a passing run.
const START_GUARD: Duration = Duration::from_secs(60);

/// The served binary, killed when dropped, and its log: standard output
/// and standard error, each read to its end on a thread of its own.
struct Server {
    child: Child,
    log: Arc<Mutex<Vec<u8>>>,
    readers: Vec<JoinHandle<()>>,
}

impl Server {
    /// Starts the served binary with `variables` and no other environment,
    /// and returns once it logged `listening`.
    fn start(variables: &[(&str, OsString)]) -> Self {
        let mut child = Command::new(var("SKYOAUTH_SERVICE_BIN"))
            .env_clear()
            .envs(variables.iter().map(|(k, v)| (k, v)))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("the served binary starts");
        let log = Arc::new(Mutex::new(Vec::new()));
        let (line, lines) = mpsc::channel();
        let mut readers = Vec::new();
        let out: Box<dyn Read + Send> = Box::new(child.stdout.take().unwrap());
        let err: Box<dyn Read + Send> = Box::new(child.stderr.take().unwrap());
        for stream in [out, err] {
            let log = Arc::clone(&log);
            let line = line.clone();
            readers.push(std::thread::spawn(move || {
                let mut reader = BufReader::new(stream);
                let mut read = Vec::new();
                while reader.read_until(b'\n', &mut read).unwrap_or(0) > 0 {
                    log.lock().unwrap().extend_from_slice(&read);
                    let _ = line.send(String::from_utf8_lossy(&read).into_owned());
                    read.clear();
                }
            }));
        }
        let server = Self {
            child,
            log,
            readers,
        };
        let deadline = Instant::now() + START_GUARD;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match lines.recv_timeout(left) {
                Ok(read) if read.contains(" listening") && read.contains("addr=") => break,
                Ok(_) if !left.is_zero() => {}
                _ => panic!("the served binary did not listen: {}", server.log_text()),
            }
        }
        server
    }

    fn log_text(&self) -> String {
        String::from_utf8_lossy(&self.log.lock().unwrap()).into_owned()
    }

    /// Stops the server and returns its whole log.
    fn stop(mut self) -> Vec<u8> {
        let _ = self.child.kill();
        let _ = self.child.wait();
        for reader in self.readers.drain(..) {
            reader.join().unwrap();
        }
        std::mem::take(&mut *self.log.lock().unwrap())
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// `value` without the quotes the operator's output puts around a string.
fn unquoted(value: &str) -> &str {
    value
        .strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .unwrap_or(value)
}

#[test]
fn a64_pos_one_recovery_in_real_time_on_the_served_binary() {
    let database = Database::new("live");
    let url = helper(&["fresh", "--database", &database.0]).ok("fresh");
    let url = url.stdout.trim_end().to_owned();
    let dir = TempDir::new();
    let socket = dir.path("local.sock");
    let server = Server::start(&[
        ("SKYOAUTH_DATABASE_URL", url.into()),
        ("SKYOAUTH_ADDR", "127.0.0.1:0".into()),
        ("SKYOAUTH_LOCAL_SOCKET", socket.clone().into_os_string()),
        ("RUST_LOG", "info".into()),
        ("NO_COLOR", "1".into()),
    ]);
    // The socket's owner is this process's user, the service UID.
    let uid = std::fs::symlink_metadata(&socket)
        .unwrap()
        .uid()
        .to_string();
    let local = |command: &str, rest: &[OsString]| -> Run {
        let mut arguments: Vec<OsString> = vec![
            command.into(),
            "--socket".into(),
            socket.clone().into_os_string(),
            "--service-uid".into(),
            uid.clone().into(),
        ];
        arguments.extend_from_slice(rest);
        operator(&arguments)
    };
    let path = |file: &Path| file.as_os_str().to_owned();

    // The service's host: bootstrap with the recovery key `recovery`, then
    // a challenge for the replacement, rotating to `other`.
    let status = local("status", &[]).ok("status");
    let instance_id = unquoted(status.line("instance_id")).to_owned();
    let first = dir.file("first.der", &spki("other"), 0o600);
    let (_, recovery_key) = test_key("recovery");
    let (_, new_key) = test_key("other");
    local(
        "bootstrap",
        &[
            "--instance-id".into(),
            instance_id.clone().into(),
            "--credential-spki".into(),
            path(&first),
            "--trust-anchor".into(),
            TRUST_ANCHOR.into(),
            "--recovery-key".into(),
            recovery_key.clone().into(),
        ],
    )
    .ok("bootstrap");
    let replacement = dir.file("replacement.der", &spki("rfc8032_test1"), 0o600);
    let challenge = dir.path("challenge");
    let issued = local(
        "issue-challenge",
        &[
            "--credential-spki".into(),
            path(&replacement),
            "--trust-anchor".into(),
            TRUST_ANCHOR.into(),
            "--new-recovery-key".into(),
            new_key.clone().into(),
            "--out".into(),
            path(&challenge),
        ],
    )
    .ok("issue-challenge");
    assert!(
        issued.stdout.contains(&identity("rfc8032_test1")),
        "{issued:?}"
    );

    // The workstation, on the system clock: no `--now`.
    let expect: Vec<OsString> = vec![
        "--challenge".into(),
        path(&challenge),
        "--instance-id".into(),
        instance_id.into(),
        "--epoch".into(),
        "1".into(),
        "--replacement-identity".into(),
        identity("rfc8032_test1").into(),
        "--trust-anchor".into(),
        TRUST_ANCHOR.into(),
        "--new-recovery-key".into(),
        new_key.into(),
    ];
    let checked = operator(&[&["verify-challenge".into()], &expect[..]].concat()).ok("verify");
    assert!(!checked.line("clock").contains("--now"), "{checked:?}");
    assert_eq!(checked.line("replacement_confirmed"), "yes");
    let (seed, _) = test_key("recovery");
    let seed_file = dir.file("seed", format!("{seed}\n").as_bytes(), 0o600);
    let response = dir.path("response");
    operator(
        &[
            &[
                "sign".into(),
                "--seed-file".into(),
                path(&seed_file),
                "--out".into(),
                path(&response),
            ],
            &expect[..],
        ]
        .concat(),
    )
    .ok("sign");
    operator(&[
        OsString::from("verify-response"),
        "--challenge".into(),
        path(&challenge),
        "--response".into(),
        path(&response),
        "--key".into(),
        recovery_key.into(),
    ])
    .ok("verify-response");

    // The service's host again: restored, and the replay refused.
    let restored = local("restore", &["--response".into(), path(&response)]).ok("restore");
    assert_eq!(
        unquoted(restored.line("recovery_key_epoch")),
        "2",
        "{restored:?}"
    );
    let replayed = local("restore", &["--response".into(), path(&response)]);
    assert_eq!(replayed.code, 1, "{replayed:?}");
    assert!(replayed.stderr.contains("not_restorable"), "{replayed:?}");

    let log = server.stop();
    let text = String::from_utf8_lossy(&log);
    assert!(text.contains("listening"), "the log was read: {text}");
    assert_eq!(
        seeds_in(&log),
        Vec::<String>::new(),
        "the served binary's log"
    );
}
