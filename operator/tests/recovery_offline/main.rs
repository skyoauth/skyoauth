//! Target `recovery_offline`: the tests of the `recovery-offline` job, the
//! third job of A64's three-job chain (docs/testing/conformance-layout.md
//! §5 Q6; leg `recovery-offline/ubuntu`, macOS and Windows deferred).
//! **Evidence for A64's M1a stage**, which is `implemented`.
//!
//! The chain (`scripts/ci/recovery-offline.sh`, which the three ci.yml jobs
//! run):
//!
//! 1. `recovery-offline-emit` (PostgreSQL) issues a restoration challenge
//!    on a fresh database with the clock at a fixed `issued_at`, through
//!    the helper example `recovery_offline_db` of `skyoauth-scenarios`
//!    (the registry's `issue_recovery_challenge` with that `now`; the
//!    served binary takes no injected clock), and hands on `challenge`,
//!    `instance`, `clock` and `database.sql`, a pg_dump of the database;
//!    then the hybrid pair's chain, in `pair/`: `skyoauth-operator keygen`
//!    makes a new pair (its key file removed in that job; `new-recovery.pub`
//!    and the printed `keygen` handed on), and a second database,
//!    bootstrapped with the TEST-ONLY pair `a`, issues a challenge to
//!    rotate to it, handed on as above;
//! 2. `recovery-offline-sign` (the operator binary only) checks, signs and
//!    verifies the challenge offline with `--now` one minute after
//!    `issued_at`, and hands on `response` and `clock` with that time; and
//!    the pair's challenge in `pair/`, signed with `a`'s key file
//!    (`--key-file`), the generated public key file given unchanged
//!    (`--new-recovery-key-file`);
//! 3. `recovery-offline` (PostgreSQL) restores the dump into the database
//!    `SKYOAUTH_RECOVERY_OFFLINE_DATABASE`, and the pair's into that name
//!    with `_pair` appended, and runs this target, the only tests of the
//!    chain, which upload the leg's one JUnit report.
//!
//! What the tests read, each a failure when missing (never a skip): the
//! artifacts under `SKYOAUTH_RECOVERY_OFFLINE_DIR` (`emit/` and `sign/`),
//! the restored database, `SKYOAUTH_IT_DATABASE_URL` (a role with
//! `CREATEDB` and `CREATEROLE`), the helper `SKYOAUTH_RECOVERY_OFFLINE_HELPER`
//! and the served binary `SKYOAUTH_SERVICE_BIN`. The manifest gives the
//! target `test = false`, so no `cargo test` or `cargo nextest` run of the
//! workspace or the package builds or lists it (the `rust`, `msrv`,
//! `service-nextest`, coverage and `operator` jobs, where those inputs are
//! absent): only `--test recovery_offline` does, in the chain's last job.
//!
//! - `applied`: the chain's response applied with the helper's
//!   `restore_operator` at the carried clock, each test on its own copy of
//!   the restored database: restored, a replay refused, refused for another
//!   instance (the workstation's check, and the registry of an instance
//!   issued the same challenge ID), refused from its expiry and restored a
//!   microsecond before it;
//! - `pair`: the hybrid pair's chain: the generated pair is the
//!   challenge's new recovery key (the identity `keygen` printed), the
//!   response signed with `--key-file` verifies with `a`'s public key file
//!   and restores at the carried clock, and a replay is refused; a key
//!   file of another mode or owner is refused before anything is signed;
//! - `restored_state`: what the dump and its import keep besides the
//!   challenge: a consumed `single_use` proof stays consumed, and bootstrap
//!   stays closed;
//! - `real_time`: the one same-job run in real time: the built service on
//!   its deployment-local socket and the operator binary's online and
//!   offline commands with the system clock, no `--now`;
//! - `secrets`: no private seed of the TEST-ONLY recovery keys, raw, in
//!   hexadecimal or in base64, in the dumped database, the artifacts or
//!   the served binary's log, nor any seed or P-384 scalar of the TEST-ONLY
//!   pairs, with a control that the scan finds a planted one in each
//!   encoding.
//!
//! The operator package keeps no dependency on the service: the helper and
//! the served binary run as processes. Unix only, like the chain's leg.

#![cfg(unix)]

mod applied;
mod pair;
mod real_time;
mod restored_state;
// Shared with the `operator` target; `decode_base64` is its alone.
#[allow(dead_code)]
#[path = "../support/secret_scan.rs"]
mod secret_scan;
mod secrets;

use std::{
    ffi::OsStr,
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::atomic::{AtomicU32, Ordering},
};

use serde_json::Value;
use skyoauth_operator::recovery::{KEY_FILE_HEADER, PUBLIC_KEY_FILE_HEADER};

/// The operator binary, built with this target.
const OPERATOR: &str = env!("CARGO_BIN_EXE_skyoauth-operator");

/// The trust anchor of the chain's credentials (the helper's).
const TRUST_ANCHOR: &str = "deployment/operator-ca";

/// The DER prefix of an Ed25519 `SubjectPublicKeyInfo` (RFC 8410).
const ED25519_SPKI_PREFIX: &str = "302a300506032b6570032100";

/// One minute in microseconds: the chain's step between its clocks.
const STEP: i64 = 60_000_000;

/// The value of the variable `name`, which the chain's job sets.
///
/// # Panics
///
/// When it is unset or empty: the tests never pass without the chain.
fn var(name: &str) -> String {
    std::env::var(name)
        .ok()
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| {
            panic!(
                "{name} must be set: the recovery_offline target runs in the recovery-offline job \
                 (scripts/ci/recovery-offline.sh, tests/conformance/README.md)"
            )
        })
}

/// The file `name` of the artifact of the chain's job `job` (`emit` or
/// `sign`).
fn artifact(job: &str, name: &str) -> PathBuf {
    let path = Path::new(&var("SKYOAUTH_RECOVERY_OFFLINE_DIR"))
        .join(job)
        .join(name);
    assert!(
        path.is_file(),
        "the {job} artifact has no file {name}: the chain's earlier job did not hand it on"
    );
    path
}

fn read_json(path: &Path) -> Value {
    let text = std::fs::read_to_string(path).unwrap();
    serde_json::from_str(&text).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

fn integer(value: &Value, member: &str) -> i64 {
    value[member]
        .as_i64()
        .unwrap_or_else(|| panic!("no integer {member} in {value}"))
}

fn string(value: &Value, member: &str) -> String {
    value[member]
        .as_str()
        .unwrap_or_else(|| panic!("no string {member} in {value}"))
        .to_owned()
}

/// What the chain carried: the instance, the clocks and the challenge's
/// expiry.
struct Chain {
    instance_id: String,
    recovery_key_epoch: i64,
    issued_at: i64,
    signed_at: i64,
    expires_at: i64,
    operation_id: String,
}

impl Chain {
    /// The Ed25519 chain's.
    fn read() -> Self {
        Self::read_in("")
    }

    /// The hybrid pair's chain's, in `pair/` of each artifact.
    fn read_pair() -> Self {
        Self::read_in(PAIR)
    }

    /// The chain whose files are under `dir` of each artifact.
    fn read_in(dir: &str) -> Self {
        let file = |job: &str, name: &str| read_json(&artifact(job, &format!("{dir}{name}")));
        let instance = file("emit", "instance");
        let emitted = file("emit", "clock");
        let signed = file("sign", "clock");
        let challenge = file("emit", "challenge");
        let response = file("sign", "response");
        let chain = Self {
            instance_id: string(&instance, "instance_id"),
            recovery_key_epoch: integer(&instance, "recovery_key_epoch"),
            issued_at: integer(&emitted, "issued_at"),
            signed_at: integer(&signed, "signed_at"),
            expires_at: integer(&challenge, "expires_at"),
            operation_id: string(&challenge, "operation_id"),
        };
        // One clock state: the sign job carried the emit job's issue time
        // on and signed a step after it, inside the TTL.
        assert_eq!(integer(&signed, "issued_at"), chain.issued_at);
        assert_eq!(chain.signed_at, chain.issued_at + STEP);
        assert!(chain.applied_at() < chain.expires_at);
        assert_eq!(string(&response, "operation_id"), chain.operation_id);
        chain
    }

    /// The restore time: a step after the signature.
    fn applied_at(&self) -> i64 {
        self.signed_at + STEP
    }
}

/// The test key `name` of the committed TEST-ONLY key file: (seed, public
/// key), each as lowercase hexadecimal.
fn test_key(name: &str) -> (String, String) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../tests/conformance/fixtures/_recovery/recovery.test-key.json");
    let keys = read_json(&path);
    let key = (keys["keys"].as_array().unwrap().iter())
        .find(|key| key["name"] == name)
        .unwrap_or_else(|| panic!("no test key {name}"));
    (string(key, "seed"), string(key, "public_key"))
}

/// Every test key's name.
const TEST_KEYS: [&str; 3] = ["recovery", "other", "rfc8032_test1"];

/// The directory of the hybrid pair's chain in each artifact.
const PAIR: &str = "pair/";

/// Every TEST-ONLY pair's name, and the pair the pair's chain bootstraps
/// with and signs with.
const PAIR_TEST_KEYS: [&str; 4] = ["a", "b", "c", "d"];
const PAIR_SIGNER: &str = "a";

/// The TEST-ONLY pair `name` of the committed key file: (ML-DSA-87 seed,
/// P-384 scalar, public key, recovery identity), each as lowercase text.
fn pair_key(name: &str) -> [String; 4] {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../tests/conformance/fixtures/_recovery/recovery_pair.test-key.json");
    let keys = read_json(&path);
    let key = (keys["keys"].as_array().unwrap().iter())
        .find(|key| key["name"] == name)
        .unwrap_or_else(|| panic!("no test pair {name}"));
    ["seed", "private_key", "public_key", "identity"].map(|m| string(key, m).to_ascii_lowercase())
}

/// The pair `name`'s key file (mode `mode`) and public key file (mode
/// 0644), new files `NAME.key` and `NAME.pub` of `dir`.
fn pair_files(dir: &TempDir, name: &str, mode: u32) -> (PathBuf, PathBuf) {
    let [seed, scalar, public, _] = pair_key(name);
    let key = format!("{KEY_FILE_HEADER}\n{seed}\n{scalar}\n");
    let public = format!("{PUBLIC_KEY_FILE_HEADER}\n{public}\n");
    (
        dir.file(&format!("{name}.key"), key.as_bytes(), mode),
        dir.file(&format!("{name}.pub"), public.as_bytes(), 0o644),
    )
}

/// A finished process: its exit code, standard output and standard error.
#[derive(Debug)]
struct Run {
    code: i32,
    stdout: String,
    stderr: String,
}

impl From<Output> for Run {
    fn from(output: Output) -> Self {
        Self {
            code: output.status.code().expect("the process exited"),
            stdout: String::from_utf8(output.stdout).unwrap(),
            stderr: String::from_utf8(output.stderr).unwrap(),
        }
    }
}

impl Run {
    /// The value of the line `name: value` of standard output.
    fn line(&self, name: &str) -> &str {
        let prefix = format!("{name}: ");
        (self.stdout.lines())
            .find_map(|line| line.strip_prefix(prefix.as_str()))
            .unwrap_or_else(|| panic!("no {name}: line in {self:?}"))
    }

    /// Asserts exit 0 and nothing on standard error.
    fn ok(self, what: &str) -> Self {
        assert_eq!(
            (self.code, self.stderr.as_str()),
            (0, ""),
            "{what}: {self:?}"
        );
        self
    }
}

fn run(program: &str, arguments: &[&OsStr]) -> Run {
    Command::new(program)
        .args(arguments)
        .output()
        .unwrap_or_else(|err| panic!("{program}: {err}"))
        .into()
}

/// Runs the operator binary.
fn operator<S: AsRef<OsStr>>(arguments: &[S]) -> Run {
    let arguments: Vec<&OsStr> = arguments.iter().map(AsRef::as_ref).collect();
    run(OPERATOR, &arguments)
}

/// Runs the helper `recovery_offline_db`, which reads
/// `SKYOAUTH_IT_DATABASE_URL` from the inherited environment.
fn helper<S: AsRef<OsStr>>(arguments: &[S]) -> Run {
    var("SKYOAUTH_IT_DATABASE_URL");
    let arguments: Vec<&OsStr> = arguments.iter().map(AsRef::as_ref).collect();
    run(&var("SKYOAUTH_RECOVERY_OFFLINE_HELPER"), &arguments)
}

/// A database of this test, dropped when this is dropped. It exists only
/// once the helper reported that it created the database, so a setup that
/// failed because the name was taken drops nothing.
struct Database {
    name: String,
    /// Made by the helper's `fresh`, with its two roles.
    fresh: bool,
}

impl Database {
    /// A new database name of this process: letters, digits and
    /// underscores.
    fn name_for(tag: &str) -> String {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        format!(
            "a64_ro_{tag}_{}_{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        )
    }

    /// A copy of the database the chain's job restored from the dump.
    fn restored(tag: &str) -> Self {
        Self::cloned(Self::name_for(tag))
    }

    /// Such a copy under the name `name`.
    fn cloned(name: String) -> Self {
        Self::cloned_from(&var("SKYOAUTH_RECOVERY_OFFLINE_DATABASE"), name)
    }

    /// A copy of the database the chain's job restored from the pair's
    /// dump (`SKYOAUTH_RECOVERY_OFFLINE_DATABASE` and `_pair`).
    fn restored_pair(tag: &str) -> Self {
        let template = format!("{}_pair", var("SKYOAUTH_RECOVERY_OFFLINE_DATABASE"));
        Self::cloned_from(&template, Self::name_for(tag))
    }

    /// A copy of `template` under the name `name`.
    fn cloned_from(template: &str, name: String) -> Self {
        helper(&["clone", "--template", template, "--database", &name]).ok("clone");
        Self { name, fresh: false }
    }

    /// A database of the helper's `fresh`, and its login's URL.
    fn fresh(tag: &str) -> (Self, String) {
        let name = Self::name_for(tag);
        let made = helper(&["fresh", "--database", &name]).ok("fresh");
        let url = made.stdout.trim_end().to_owned();
        (Self { name, fresh: true }, url)
    }

    /// Restores `response` at `at` with the helper.
    fn restore(&self, response: &Path, at: i64) -> Run {
        helper(&[
            OsStr::new("restore"),
            OsStr::new("--database"),
            OsStr::new(&self.name),
            OsStr::new("--response"),
            response.as_os_str(),
            OsStr::new("--at"),
            OsStr::new(&at.to_string()),
        ])
    }
}

impl Drop for Database {
    fn drop(&mut self) {
        let command = if self.fresh { "drop-fresh" } else { "drop" };
        let dropped = helper(&[command, "--database", &self.name]);
        if !std::thread::panicking() {
            dropped.ok("drop");
        }
    }
}

/// A fresh private directory (mode 0700) under the system's temporary
/// directory, removed when dropped.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!(
            "skyoauth-recovery-offline-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let mut builder = std::fs::DirBuilder::new();
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.create(&path).unwrap();
        Self(path)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    /// Writes `bytes` to the new file `name`, of mode `mode`.
    fn file(&self, name: &str, bytes: &[u8], mode: u32) -> PathBuf {
        use std::{io::Write as _, os::unix::fs::OpenOptionsExt as _};
        let path = self.path(name);
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&path)
            .unwrap();
        file.write_all(bytes).unwrap();
        path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn from_hex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "{text}");
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

/// The Ed25519 `SubjectPublicKeyInfo` DER of the test key `name`.
fn spki(name: &str) -> Vec<u8> {
    from_hex(&format!("{ED25519_SPKI_PREFIX}{}", test_key(name).1))
}

/// The public identity of the test key `name`'s SPKI, by the library.
fn identity(name: &str) -> String {
    skyoauth_operator::identity::public_identity_of_spki(&spki(name)).unwrap()
}
