//! The recovery keys of journey M1a-5 ([`super`]): the committed TEST-ONLY
//! keys ([`test_key`]) and the pair `fresh`, which the built
//! `skyoauth-operator keygen` makes on the workstation during the run
//! ([`keygen`]), with the flags and files that give each to a command.
//!
//! `keygen` (docs/proposals/recovery-hybrid-key.md, section 5) writes the
//! key file (`--out`, mode 0600, secret) and the public key file
//! (`--public-out`, mode 0644), and prints the key's algorithm and recovery
//! identity only. The journey asserts the two files are one pair (by the
//! library's parsers of the two formats), their modes and lengths, and that
//! the printed identity is the public key file's; then that an existing
//! output, either one, is refused (exit 3) and left as it was, and that an
//! output that cannot be created is refused (exit 3), with no new file left
//! in either case: when the public key file cannot be created, the key file
//! `keygen` had already written is removed. The two files then go
//! unchanged to the commands: the public key file to `issue-challenge`,
//! `verify-challenge` and `sign` (`--new-recovery-key-file`), to
//! `bootstrap` and `verify-response` (`--recovery-key-file`), and the key
//! file to `sign` (`--key-file`).
//!
//! The generated key is random, so its seed and scalar (read back from the
//! key file) are held values ([`Held`]) no output may show, and its
//! identity is shown as `[the identity of fresh]` once the test
//! asserted it is the public key file's ([`super::named`]): two runs still
//! give byte-identical transcripts. No key file is committed.

use std::{fs, os::unix::fs::PermissionsExt as _};

use skyoauth_operator::recovery::{
    KEY_FILE_HEADER, KEY_FILE_LENGTH, PUBLIC_KEY_FILE_HEADER, PUBLIC_KEY_FILE_LENGTH, RecoveryKey,
    RecoveryKeyAlgorithm, parse_key_file, parse_public_key_file, recovery_key_identity,
};
use skyoauth_service::persistence::registry::RecoveryState;

use super::super::installation::{Installation, hex};
use super::super::runner::Transcript;
use super::{Held, named};

/// The name of the pair `keygen` makes, and of its two files (`NAME.key`,
/// `NAME.pub`) in the workstation's directory.
pub(super) const GENERATED: &str = "fresh";

/// Bytes from lowercase hexadecimal digits.
pub(super) fn unhex(digits: &str) -> Vec<u8> {
    (0..digits.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&digits[at..at + 2], 16).unwrap())
        .collect()
}

/// A recovery key of the journey: a committed TEST-ONLY key, an Ed25519
/// key of `recovery.test-key.json` or a pair of
/// `recovery_pair.test-key.json`, or the pair [`GENERATED`].
pub(super) struct TestKey {
    pub(super) name: &'static str,
    pub(super) algorithm: RecoveryKeyAlgorithm,
    /// An Ed25519 key's seed; a pair's ML-DSA-87 seed and P-384 scalar.
    pub(super) secrets: Vec<String>,
    /// The public key's encoding, in lowercase hexadecimal.
    pub(super) public: String,
    /// The recovery identity, computed from the encoding (and, for a
    /// committed pair, equal to the fixture's; for the generated pair, to
    /// the one `keygen` printed).
    pub(super) identity: String,
    /// The generated pair's key file and public key file, as `keygen`
    /// wrote them; `None` for a committed key, whose files the test writes.
    files: Option<(String, String)>,
}

pub(super) fn test_key(name: &'static str) -> TestKey {
    for (file, algorithm, secrets) in [
        (
            "recovery.test-key.json",
            RecoveryKeyAlgorithm::Ed25519,
            &["seed"][..],
        ),
        (
            "recovery_pair.test-key.json",
            RecoveryKeyAlgorithm::MlDsa87P384,
            &["seed", "private_key"][..],
        ),
    ] {
        let path = format!(
            "{}/conformance/fixtures/_recovery/{file}",
            env!("CARGO_MANIFEST_DIR")
        );
        let fixture: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
        let Some(key) = fixture["keys"]
            .as_array()
            .unwrap()
            .iter()
            .find(|key| key["name"] == name)
        else {
            continue;
        };
        let member = |member: &str| key[member].as_str().unwrap().to_ascii_lowercase();
        let public = member("public_key");
        let identity = recovery_key_identity(algorithm, &unhex(&public));
        if algorithm == RecoveryKeyAlgorithm::MlDsa87P384 {
            assert_eq!(member("identity"), identity, "the identity of {name}");
        }
        return TestKey {
            name,
            algorithm,
            secrets: secrets.iter().map(|secret| member(secret)).collect(),
            public,
            identity,
            files: None,
        };
    }
    panic!("the test key `{name}`");
}

impl TestKey {
    pub(super) const fn is_pair(&self) -> bool {
        matches!(self.algorithm, RecoveryKeyAlgorithm::MlDsa87P384)
    }

    /// Whether `key`, of a plan, is this key.
    pub(super) fn is(&self, key: &RecoveryKey) -> bool {
        key.algorithm() == self.algorithm
            && key.to_hex() == self.public
            && key.identity() == self.identity
    }

    /// Whether `state` stores this key.
    pub(super) fn is_stored(&self, state: &RecoveryState) -> bool {
        state.recovery_key_algorithm == self.algorithm.name()
            && hex(&state.recovery_public_key) == self.public
            && state.recovery_key_identity == self.identity
    }

    /// The flag and value that give this public key to a command of
    /// `installation`: `hex_flag` and the hexadecimal of an Ed25519 key, or
    /// `file_flag` and a pair's public key file `NAME.pub`: the one
    /// `keygen` wrote, unchanged, or a committed pair's, written here to
    /// the workstation's directory.
    pub(super) fn public_flag(
        &self,
        installation: &Installation,
        hex_flag: &str,
        file_flag: &str,
    ) -> [String; 2] {
        if let Some((_, public)) = &self.files {
            [file_flag.to_owned(), public.clone()]
        } else if self.is_pair() {
            let file = installation.seed_file(
                &format!("{}.pub", self.name),
                &format!("{PUBLIC_KEY_FILE_HEADER}\n{}", self.public),
            );
            [file_flag.to_owned(), file]
        } else {
            [hex_flag.to_owned(), self.public.clone()]
        }
    }

    /// [`Self::public_flag`] as a transcript shows it.
    pub(super) fn public_shown(&self, hex_flag: &str, file_flag: &str) -> String {
        if self.is_pair() {
            format!("{file_flag} {}.pub", self.name)
        } else {
            format!("{hex_flag} HEX")
        }
    }

    /// The flag and file of `sign`'s signing key, mode 0600: the key file
    /// `keygen` wrote, unchanged, or in the workstation's directory an
    /// Ed25519 key's seed file `NAME.seed` or a committed pair's key file
    /// `NAME.key`.
    pub(super) fn signer_flag(&self, installation: &Installation) -> [String; 2] {
        if let Some((key, _)) = &self.files {
            ["--key-file".to_owned(), key.clone()]
        } else if self.is_pair() {
            let text = format!(
                "{KEY_FILE_HEADER}\n{}\n{}",
                self.secrets[0], self.secrets[1]
            );
            let file = installation.seed_file(&format!("{}.key", self.name), &text);
            ["--key-file".to_owned(), file]
        } else {
            let file = installation.seed_file(&format!("{}.seed", self.name), &self.secrets[0]);
            ["--seed-file".to_owned(), file]
        }
    }

    /// [`Self::signer_flag`] as a transcript shows it.
    pub(super) fn signer_shown(&self) -> String {
        if self.is_pair() {
            format!("--key-file {}.key", self.name)
        } else {
            format!("--seed-file {}.seed", self.name)
        }
    }
}

/// The permission bits of the file at `path`, which must exist.
fn mode(path: &str) -> u32 {
    fs::symlink_metadata(path).unwrap().permissions().mode() & 0o7777
}

/// Whether anything is at `path`, a dangling symbolic link included.
fn exists(path: &str) -> bool {
    fs::symlink_metadata(path).is_ok()
}

/// `keygen --out OUT --public-out PUBLIC` on the workstation of
/// `installation`.
fn run_keygen(installation: &Installation, out: &str, public: &str) -> (i32, String, String) {
    installation.offline(&["keygen", "--out", out, "--public-out", public])
}

/// `keygen` on the workstation of `installation`, shown: the pair
/// [`GENERATED`], its files checked, its secrets added to `held`; then each
/// refusal of an output, shown. Panics on any other outcome.
pub(super) fn keygen(t: &mut Transcript, held: &mut Held, installation: &Installation) -> TestKey {
    t.caption(
        "On the workstation, offline: keygen makes a new recovery key, the hybrid pair \"fresh\"",
    );
    t.command(format!(
        "operator keygen --out {GENERATED}.key --public-out {GENERATED}.pub"
    ));
    let key_path = installation.file_path(&format!("{GENERATED}.key"));
    let public_path = installation.file_path(&format!("{GENERATED}.pub"));
    assert!(
        !exists(&key_path) && !exists(&public_path),
        "keygen's outputs exist before it runs"
    );
    let run = run_keygen(installation, &key_path, &public_path);

    // The files: one pair, of the formats' lengths and modes.
    let key_text = fs::read(&key_path).expect("keygen wrote its key file");
    let public_text = fs::read(&public_path).expect("keygen wrote its public key file");
    let secrets: Vec<String> = std::str::from_utf8(&key_text)
        .unwrap()
        .lines()
        .skip(1)
        .map(str::to_owned)
        .collect();
    assert_eq!(secrets.len(), 2, "the key file's seed and scalar");
    for secret in &secrets {
        held.0.push(("a generated key's secret", secret.clone()));
    }
    let (exit, stdout, stderr) = held.check(run);
    assert_eq!((exit, stderr.as_str()), (0, ""), "keygen: {stdout}");
    assert_eq!(
        (key_text.len(), public_text.len()),
        (KEY_FILE_LENGTH, PUBLIC_KEY_FILE_LENGTH),
        "the lengths of the key file and the public key file"
    );
    assert_eq!(
        (mode(&key_path), mode(&public_path)),
        (0o600, 0o644),
        "the modes of the key file and the public key file"
    );
    let signer = parse_key_file(&key_text).expect("keygen's key file parses");
    let public_key = parse_public_key_file(&public_text).expect("keygen's public key file parses");
    assert_eq!(
        signer.public_key().as_bytes(),
        public_key.as_bytes(),
        "the key file's public key is the public key file's"
    );
    let public = hex(public_key.as_bytes());
    let identity = recovery_key_identity(RecoveryKeyAlgorithm::MlDsa87P384, public_key.as_bytes());
    assert_eq!(public_key.identity(), identity);
    assert_eq!(
        stdout,
        format!("recovery_key_algorithm: mldsa87+p384\nrecovery_key_identity: {identity}\n"),
        "keygen prints the algorithm and the public key file's identity, and nothing else"
    );
    let generated = TestKey {
        name: GENERATED,
        algorithm: RecoveryKeyAlgorithm::MlDsa87P384,
        secrets,
        public,
        identity,
        files: Some((key_path, public_path)),
    };
    let mut lines = named(stdout.lines().map(str::to_owned).collect(), &[&generated]);
    lines.push(format!(
        "{GENERATED}.key: mode 0600, {KEY_FILE_LENGTH} bytes, secret (never shown); \
         {GENERATED}.pub: mode 0644, {PUBLIC_KEY_FILE_LENGTH} bytes"
    ));
    t.output(&lines);
    t.note(
        "The printed identity is the public key file's; verify-challenge and status name the key by it.\n\
         The two files go unchanged to the commands below.",
    );
    refusals(t, held, installation, &generated, (&key_text, &public_text));
    generated
}

/// `keygen` refused (exit 3) for each output that exists or cannot be
/// created, shown; no new file is left, and the generated pair's files
/// keep their `bytes`.
fn refusals(
    t: &mut Transcript,
    held: &Held,
    installation: &Installation,
    generated: &TestKey,
    bytes: (&[u8], &[u8]),
) {
    let (key_path, public_path) = generated.files.as_ref().unwrap();
    let other_key = installation.file_path("other.key");
    let other_public = installation.file_path("other.pub");
    let missing_key = installation.file_path("missing/other.key");
    let missing_public = installation.file_path("missing/other.pub");
    t.caption("keygen never overwrites a file, and a failed run leaves no new file");
    for (shown, out, public, message) in [
        (
            format!("--out {GENERATED}.key --public-out other.pub"),
            key_path,
            &other_public,
            "--out: the file already exists; it is never overwritten",
        ),
        (
            format!("--out other.key --public-out {GENERATED}.pub"),
            &other_key,
            public_path,
            "--public-out: the file already exists; it is never overwritten",
        ),
        (
            "--out missing/other.key --public-out other.pub".to_owned(),
            &missing_key,
            &other_public,
            "--out: the file cannot be created (entity not found)",
        ),
        (
            "--out other.key --public-out missing/other.pub".to_owned(),
            &other_key,
            &missing_public,
            "--public-out: the file cannot be created (entity not found)",
        ),
    ] {
        t.command(format!("operator keygen {shown}"));
        let (exit, stdout, stderr) = held.check(run_keygen(installation, out, public));
        assert_eq!(
            (exit, stdout.as_str(), stderr.as_str()),
            (3, "", format!("skyoauth-operator: {message}\n").as_str()),
            "keygen {shown}"
        );
        for path in [&other_key, &other_public, &missing_key, &missing_public] {
            assert!(!exists(path), "keygen {shown} left a new file");
        }
        assert!(
            fs::read(key_path).unwrap() == bytes.0 && fs::read(public_path).unwrap() == bytes.1,
            "keygen {shown} changed the generated pair's files"
        );
        assert_eq!(
            (mode(key_path), mode(public_path)),
            (0o600, 0o644),
            "keygen {shown} changed a mode"
        );
        t.output(&[
            message.to_owned(),
            "exit code 3".to_owned(),
            format!(
                "no new file: neither other.key nor other.pub exists; {GENERATED}.key and \
                 {GENERATED}.pub are unchanged"
            ),
        ]);
    }
}
