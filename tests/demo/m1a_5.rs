//! Demo journey M1a-5 (docs/proposals/demo-walkthroughs.md §1, M1a):
//! recovery. The operator signs a challenge offline, the registry verifies
//! it, a replacement credential is enrolled, and a replay is refused; the
//! journey runs it twice, in the challenge format v2
//! (docs/proposals/recovery-hybrid-key.md): with an Ed25519 recovery key,
//! and with the hybrid pair `mldsa87+p384`. The viewer sees the
//! instance-bound challenge the service issues, the signature made on the
//! workstation (its key and its bytes never shown), the restore, the same
//! response refused a second time, and the move from the Ed25519 key to a
//! pair. It maps to
//! A32 (the recovery half: "signed recovery restores", "replayed
//! recovery"), as `security::a32` tests it
//! (`a32_pos_signed_recovery_restores_a_replacement_operator`,
//! `a32_neg_a_replayed_recovery_is_refused`, and of
//! `a32_neg_a_restore_must_be_the_one_its_challenge_names` the response
//! signed by another key), and to A64's Linux leg in part: the
//! instance-bound challenge response, and the wrong-instance and expired
//! challenge refused by the workstation's check, which the
//! `skyoauth-operator` tests (`operator/tests/challenge`) cover; A64's
//! own tests include `security::a64_hermetic`, the operator target's
//! `cli::a64` and the `recovery_offline` target of the offline chain.
//! It is a walk-through, not evidence: these tests are not scenario tests,
//! no name in them matches `a\d\d_` and no stage lists them; those tests
//! stay the proof.
//!
//! Two sides, as in production, both the built `skyoauth-operator`
//! ([`super::installation`] runs it):
//!
//! - **The service's host** runs the binary's socket commands (`bootstrap`,
//!   `issue-challenge`, `preview`, `restore`, `status`) against the
//!   service's deployment-local transport on a socket in a private
//!   directory, its clock fixed at [`T0`].
//! - **The workstation** runs its offline commands (`verify-challenge`,
//!   `sign`, `verify-response`) on the files the socket commands read and
//!   write, `--now` the transport's [`T0`]. `sign` reads a committed
//!   TEST-ONLY recovery key from a file of mode 0600: an Ed25519 key's seed
//!   (`--seed-file`; `recovery.test-key.json`) or a pair's key file, its
//!   seed and scalar (`--key-file`; `recovery_pair.test-key.json`), both
//!   under `tests/conformance/fixtures/_recovery/`. A command is given an
//!   Ed25519 public key in hexadecimal, a pair's in its public key file.
//!
//! The operators are TLS fixture keys, so the admin listener (mutual TLS)
//! shows who is an operator: `remote status`.
//!
//! Each half runs on its own served installation (a fresh database, the
//! startup mirror, the socket and the listener). The first is
//! bootstrapped with the Ed25519 key `recovery`:
//!
//! 1. `bootstrap`: the first `security_admin` and the recovery key, epoch
//!    1; `remote status` answers its key and refuses the replacement's
//!    (`unauthenticated`);
//! 2. `issue-challenge` for the replacement, rotating to the pair `a` (the
//!    move from an Ed25519 key to a pair): `M` goes to `--out` only, and
//!    expires 300 seconds after the issue (the transport's default TTL);
//! 3. `verify-challenge` accepts `M`, confirms the replacement and names
//!    both recovery keys by their algorithm and recovery identity; the same
//!    command with another instance ID, and with `--now` at the expiry,
//!    refuses it;
//! 4. `sign` with the recovery key; `sign` with another key,
//!    `rfc8032_test1`, is refused (`KeyMismatch`: it is not the plan's
//!    recovery key), so the test signs `M` with that key itself
//!    (`ed25519-dalek`) for the response the registry refuses;
//!    `verify-response` with the enrolled recovery public key accepts the
//!    first response and refuses the other;
//! 5. `preview` of the first response: the plan, epoch 2; nothing written,
//!    the replacement still unauthenticated;
//! 6. `restore` of the other key's response: `not_restorable`, nothing
//!    written (it differs from the previewed one in its signature only);
//! 7. `restore` of the previewed response: the replacement enrolled, the
//!    bootstrap credential revoked, epoch 2; `remote status` answers the
//!    replacement's key and refuses the old one; the recovery state and the
//!    audit events (the issue, the restore, the rotation) are read back;
//! 8. the same `restore` again: `not_restorable`, nothing written;
//! 9. `status --reconcile restore` with the response: `committed`, the
//!    recovery state the registry holds, its key named by algorithm and
//!    identity and never by its hex, and the one revoked credential;
//!    nothing written.
//!
//! The second is bootstrapped with the pair `a` (`--recovery-key-file`)
//! and runs the same steps with pairs: the rotation to `b`, signed with
//! `--key-file`; the pair `c` refused by `sign` (`KeyMismatch`); and, in
//! place of another key's response, which the test cannot sign with a
//! pair (the operator's pair signer signs only a challenge that passed its
//! checks, with the plan's key), the first response with one hexadecimal
//! digit of its signature changed, which `verify-response` refuses
//! (`BadSignature`) and so does the registry.
//!
//! Each installation restores once. A second restore on one installation
//! would misreport: the registry finds the credentials a restore revoked by
//! their `revoked_at`, equal to the operation's `consumed_at`
//! (`READ_STATUS`), and the transport's clock is fixed at [`T0`], so a
//! second restore would also list the credential the first revoked.
//!
//! After each refusal of the registry, the preview and the status,
//! [`unchanged_line`] (`demo::helpers`, shared with the other journeys)
//! reads every table of the database back and the audit chain, against
//! the ledger taken before it
//! ([`crate::security::ledger`]), and fails the journey if anything
//! changed.
//!
//! The journey asserts every outcome as it goes, so it fails, whatever its
//! golden says, if the service stops verifying the signature, accepts a
//! replay, refuses with another code, if a refusal, the preview or the
//! status writes anything, if the restore enrolls another replacement
//! than the plan's, leaves the old credential usable or rotates to another
//! key, if the status reports another recovery state or restore than the
//! registry's or shows the recovery key's hex, or if the workstation
//! accepts another instance, an expired challenge, another key's or a
//! damaged signature, or signs with a key that is not the plan's.
//!
//! It does not show the consumed-challenge check: the refusal of the
//! replayed `restore` is `not_restorable`, the one code of every reason, so
//! a service that dropped that check alone gives the same reply at the
//! wire (the mutant survives here by design); the A32 test
//! `a32_neg_a_replayed_recovery_is_refused` is what catches it.
//!
//! Redaction: the binary prints neither `M`, a signature, a seed nor a
//! scalar. The seeds and scalars of the committed test keys are refused in
//! the transcript by `Secrets::for_database`; each `M` and each signature,
//! read back from the files or made by the test, are registered here
//! ([`Secrets::add`]), so a slip of any of them into the transcript fails
//! the run; the machine values of the second installation are checked in
//! [`run`]. Neither output of `issue-challenge`, or of a later socket or
//! offline command, holds a value held by then, `M` and a run's own
//! signature included ([`Held::check`]). A recovery identity
//! (`recovery-sha384:` and 96 hexadecimal digits) is a hex run of a
//! signature's length, which the redaction check refuses: the transcript
//! shows it as `[the identity of NAME]`, NAME the test key's, once the
//! test asserted it is that key's ([`named`]). No record holds a path or a
//! time of the machine: the times are the fixed clock's ([`T0`]).
//!
//! Every ID comes from seeded generators, so two runs give the same
//! transcript, each random `instance_id` shown as `ID`
//! ([`two_runs_give_byte_identical_transcripts`]); the golden test
//! ([`the_transcript_matches_its_golden`]) compares with
//! `tests/demo/golden/m1a/m1a-5.jsonl` (`runner::finish`).
//!
//! Not shown: the socket's JSON lines
//! (`harness::local_transport_wire::the_golden_exchange_is_the_services`
//! pins their bytes); a hardware signer; the macOS and Windows legs of
//! A64; the bootstrap half of A32 (M1a-6 shows a closed bootstrap); and a
//! challenge issued for another instance, which the service never issues
//! (`a32_neg_a_restore_must_be_the_one_its_challenge_names`).

use std::fs;

use ed25519_dalek::{Signer as _, SigningKey};
use skyoauth_operator::{
    local::{Op, Reply, parse_reply},
    recovery::{
        KEY_FILE_HEADER, PUBLIC_KEY_FILE_HEADER, RecoveryKey, RecoveryKeyAlgorithm,
        RestorationPlanV2, parse_challenge_v2, recovery_key_identity,
    },
};
use skyoauth_service::persistence::{
    PgPool,
    registry::{
        self, AdminRole, AuthorizedOperator, OperatorRequest, OperatorScope, RecoveryState,
    },
};

use super::helpers::unchanged_line;
use super::installation::{Installation, SECURITY_ADMIN, hex, shown};
use super::redaction::{self, Secrets};
use super::runner::{self, Journey, Transcript, count};
use crate::security::{
    ledger::{audit_head, ledger},
    local_fixture::T0,
    tls_fixture::CLIENT_CA_REF,
};

/// The journey's ids and title (§6.1, §6.2).
pub(super) static JOURNEY: Journey = Journey {
    milestone: "M1a",
    id: "M1a-5",
    title: "Recovery: signed offline, a replacement enrolled, a replay refused",
};

/// The TLS fixture leaf of the replacement `security_admin`'s key, under
/// `client_ca`.
const REPLACEMENT: &str = "client_p256";
/// The instance ID the workstation's check is asked about in vain.
const OTHER_INSTANCE_ID: &str = "019a9f3c-5b2e-7c41-9d8e-000000000055";
/// The committed TEST-ONLY Ed25519 recovery keys ([`test_key`]): the
/// bootstrap key, and the key `sign` refuses, which signs the response the
/// registry refuses.
const RECOVERY: &str = "recovery";
const WRONG_SIGNER: &str = "rfc8032_test1";
/// The committed TEST-ONLY pairs ([`test_key`]): the key the Ed25519 half
/// rotates to, which is also the pair half's bootstrap key; the key the
/// pair half rotates to; and the key `sign` refuses there.
const PAIR: &str = "a";
const PAIR_ROTATED: &str = "b";
const PAIR_WRONG: &str = "c";
/// The transport's default challenge TTL, in microseconds
/// (`Settings::challenge_ttl`).
const TTL_MICROS: i64 = 300_000_000;
/// The longest line of an error output shown before it is broken.
const WIDTH: usize = 100;

/// Bytes from lowercase hexadecimal digits.
fn unhex(digits: &str) -> Vec<u8> {
    (0..digits.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&digits[at..at + 2], 16).unwrap())
        .collect()
}

/// A committed TEST-ONLY recovery key: an Ed25519 key of
/// `recovery.test-key.json` or a pair of `recovery_pair.test-key.json`.
struct TestKey {
    name: &'static str,
    algorithm: RecoveryKeyAlgorithm,
    /// An Ed25519 key's seed; a pair's ML-DSA-87 seed and P-384 scalar.
    secrets: Vec<String>,
    /// The public key's encoding, in lowercase hexadecimal.
    public: String,
    /// The recovery identity, computed from the encoding (and, for a pair,
    /// equal to the fixture's).
    identity: String,
}

fn test_key(name: &'static str) -> TestKey {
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
        };
    }
    panic!("the test key `{name}`");
}

impl TestKey {
    const fn is_pair(&self) -> bool {
        matches!(self.algorithm, RecoveryKeyAlgorithm::MlDsa87P384)
    }

    /// Whether `key`, of a plan, is this key.
    fn is(&self, key: &RecoveryKey) -> bool {
        key.algorithm() == self.algorithm
            && key.to_hex() == self.public
            && key.identity() == self.identity
    }

    /// Whether `state` stores this key.
    fn is_stored(&self, state: &RecoveryState) -> bool {
        state.recovery_key_algorithm == self.algorithm.name()
            && hex(&state.recovery_public_key) == self.public
            && state.recovery_key_identity == self.identity
    }

    /// The flag and value that give this public key to a command of
    /// `installation`: `hex_flag` and the hexadecimal of an Ed25519 key, or
    /// `file_flag` and a pair's public key file, `NAME.pub` in the
    /// workstation's directory.
    fn public_flag(
        &self,
        installation: &Installation,
        hex_flag: &str,
        file_flag: &str,
    ) -> [String; 2] {
        if self.is_pair() {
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
    fn public_shown(&self, hex_flag: &str, file_flag: &str) -> String {
        if self.is_pair() {
            format!("{file_flag} {}.pub", self.name)
        } else {
            format!("{hex_flag} HEX")
        }
    }

    /// The flag and file of `sign`'s signing key, mode 0600 in the
    /// workstation's directory: an Ed25519 key's seed file `NAME.seed`, a
    /// pair's key file `NAME.key`.
    fn signer_flag(&self, installation: &Installation) -> [String; 2] {
        if self.is_pair() {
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
    fn signer_shown(&self) -> String {
        if self.is_pair() {
            format!("--key-file {}.key", self.name)
        } else {
            format!("--seed-file {}.seed", self.name)
        }
    }
}

/// `lines` with each recovery identity of `keys`, quoted or not, shown as
/// `[the identity of NAME]`.
fn named(lines: Vec<String>, keys: &[&TestKey]) -> Vec<String> {
    lines
        .into_iter()
        .map(|mut line| {
            for key in keys {
                let name = format!("[the identity of {}]", key.name);
                line = line
                    .replace(&format!("\"{}\"", key.identity), &name)
                    .replace(&key.identity, &name);
            }
            line
        })
        .collect()
}

/// The values no output of a run may hold: the test keys' secrets, `M` and
/// the signatures.
struct Held(Vec<(&'static str, String)>);

impl Held {
    /// `run`, after asserting neither of its outputs holds a held value.
    #[track_caller]
    fn check(&self, run: (i32, String, String)) -> (i32, String, String) {
        for (label, value) in &self.0 {
            assert!(
                !run.1.contains(value.as_str()) && !run.2.contains(value.as_str()),
                "an output holds {label}"
            );
        }
        run
    }
}

/// The standard output of `run`, which must have succeeded.
#[track_caller]
fn succeeded(what: &str, run: (i32, String, String)) -> String {
    let (exit, stdout, stderr) = run;
    assert_eq!((exit, stderr.as_str()), (0, ""), "{what}: {stdout}");
    stdout
}

/// The error output of `run`, refused (exit 1) as `refused (code): …`.
#[track_caller]
fn refused(what: &str, run: (i32, String, String), code: &str) -> String {
    let (exit, stdout, stderr) = run;
    assert_eq!(exit, 1, "{what}: {stdout}{stderr}");
    assert!(
        stderr.starts_with(&format!("skyoauth-operator: refused ({code}): ")),
        "{what}: {stderr}"
    );
    stderr
}

/// The value of the line `name: …` of `printed`, its quotes removed.
#[track_caller]
fn member<'a>(printed: &'a str, name: &str) -> &'a str {
    printed
        .lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(": "))
        .unwrap_or_else(|| panic!("no {name}: {printed}"))
        .trim_matches('"')
}

/// Asserts the members of `printed`, each with its expected value.
#[track_caller]
fn assert_members(what: &str, printed: &str, expected: &[(&str, &str)]) {
    for (name, value) in expected {
        assert_eq!(member(printed, name), *value, "{what}: {name}: {printed}");
    }
}

/// An error output as a transcript shows it: without the program's name,
/// each line broken at a space after [`WIDTH`] columns at most, and the
/// exit code.
fn error_lines(stderr: &str) -> Vec<String> {
    let text = stderr.strip_prefix("skyoauth-operator: ").unwrap_or(stderr);
    let mut lines: Vec<String> = Vec::new();
    for source in text.lines() {
        let mut line = String::new();
        for word in source.split(' ') {
            if !line.is_empty() && line.len() + 1 + word.len() > WIDTH {
                lines.push(std::mem::take(&mut line));
            }
            if !line.is_empty() {
                line.push(' ');
            }
            line.push_str(word);
        }
        lines.push(line);
    }
    lines.push("exit code 1".to_owned());
    lines
}

/// The instance `security_admin` the key of the TLS leaf `identity`
/// authorizes, if any (the registry's own answer, asserted and not shown).
async fn authorized(pool: &PgPool, identity: &str) -> Option<AuthorizedOperator> {
    registry::authorize_operator(
        pool,
        &OperatorRequest {
            public_identity: identity,
            scope: OperatorScope::Instance,
            role: AdminRole::SecurityAdmin,
        },
    )
    .await
    .unwrap()
}

/// `remote status` as `leaf`, which the listener must answer.
#[track_caller]
fn authenticated(installation: &Installation, who: &str, leaf: &str) -> String {
    installation.read(leaf, ["status"], &[]);
    format!("{who}: result ok, an operator of this instance")
}

/// `remote status` as `leaf`, which the listener must refuse.
#[track_caller]
fn unauthenticated(installation: &Installation, who: &str, leaf: &str) -> String {
    installation.refused(leaf, ["status"], &[], "unauthenticated");
    format!("{who}: refused (unauthenticated), exit code 1")
}

/// A signed response file: its operation ID and its signature.
fn response(path: &str) -> (String, String) {
    let value: serde_json::Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    (
        value["operation_id"].as_str().unwrap().to_owned(),
        value["signature"].as_str().unwrap().to_owned(),
    )
}

/// The signature of `message` by the Ed25519 test key `key`, made here
/// (`sign` refuses a key that is not the plan's), in hexadecimal.
fn ed25519_signature(key: &TestKey, message: &[u8]) -> String {
    let seed: [u8; 32] = unhex(&key.secrets[0]).try_into().unwrap();
    let signing = SigningKey::from_bytes(&seed);
    assert_eq!(
        hex(signing.verifying_key().as_bytes()),
        key.public,
        "{}",
        key.name
    );
    let signature = signing.sign(message);
    signing
        .verifying_key()
        .verify_strict(message, &signature)
        .expect("the other key's signature verifies with that key");
    hex(&signature.to_bytes())
}

/// `signature`, in hexadecimal, with its middle digit changed.
fn damaged(signature: &str) -> String {
    let mut digits = signature.as_bytes().to_vec();
    let middle = digits.len() / 2;
    digits[middle] = if digits[middle] == b'0' { b'1' } else { b'0' };
    String::from_utf8(digits).unwrap()
}

// ---------------------------------------------------------------------------
// The journey

/// An instance `security_admin`: its IDs.
struct Operator {
    admin: String,
    credential: String,
    binding: String,
}

/// One restore: the recovery key of `epoch`, `signer`, signs; the restore
/// enrolls the key of the TLS leaf `leaf` under `anchor`, revokes
/// `current`, whose key is `old_leaf`'s, and rotates to `new`.
struct Rotation<'k> {
    epoch: i64,
    signer: &'k TestKey,
    new: &'k TestKey,
    current: Operator,
    old_leaf: &'static str,
    leaf: &'static str,
    anchor: &'static str,
}

impl Rotation<'_> {
    /// The new epoch, which is also the recovery state's new revision.
    fn new_epoch(&self) -> String {
        (self.epoch + 1).to_string()
    }
}

/// An issued challenge: its file, as `--out` wrote it and as a transcript
/// names it, and what the test checks against.
struct Issued {
    file: String,
    name: &'static str,
    operation_id: String,
    expires: String,
    message: Vec<u8>,
    plan: RestorationPlanV2,
    /// The audit chain's last sequence before the issue.
    head: i64,
}

/// One half of the journey: its installation, started, and what its steps
/// check against.
struct Half<'a> {
    installation: &'a Installation,
    pool: PgPool,
    instance_id: String,
    now: i64,
    now_text: String,
}

impl Half<'_> {
    /// `printed` as a transcript shows it: the instance ID as `ID`, each
    /// recovery identity of `keys` by its key's name.
    fn lines(&self, printed: &str, keys: &[&TestKey]) -> Vec<String> {
        named(shown(printed.lines(), &self.instance_id), keys)
    }

    /// `issue-challenge` for `rotation`, its challenge written to the file
    /// `name`, shown and checked.
    async fn issue(
        &self,
        t: &mut Transcript,
        held: &mut Held,
        rotation: &Rotation<'_>,
        name: &'static str,
    ) -> Issued {
        let new_key = rotation.new.public_flag(
            self.installation,
            "--new-recovery-key",
            "--new-recovery-key-file",
        );
        t.command(format!(
            "operator issue-challenge --credential-spki new.der --trust-anchor REF {} --out {name}",
            rotation
                .new
                .public_shown("--new-recovery-key", "--new-recovery-key-file")
        ));
        let file = self.installation.file_path(name);
        let key_file = self.installation.key_file(rotation.leaf);
        let head = audit_head(&self.pool).await;
        let run = self.installation.local_run(
            "issue-challenge",
            &[
                "--credential-spki",
                &key_file,
                "--trust-anchor",
                rotation.anchor,
                &new_key[0],
                &new_key[1],
                "--out",
                &file,
            ],
        );
        let line = fs::read(&file).unwrap();
        let Ok(Reply::Issued(issued)) = parse_reply(Op::IssueChallenge, &line) else {
            panic!("--out is not an issue_challenge reply");
        };
        held.0.push(("M", hex(&issued.challenge)));
        let printed = succeeded("issue-challenge", held.check(run));
        let challenge = parse_challenge_v2(&issued.challenge)
            .unwrap_or_else(|err| panic!("the issued M does not parse: {err:?}"));
        let plan = challenge.plan().clone();
        assert!(
            challenge.operation_id() == issued.operation_id
                && challenge.expected_revision() == issued.expected_revision
                && challenge.expires_at_micros() == issued.expires_at
                && challenge.expires_at_micros() == self.now + TTL_MICROS,
            "M does not hold the reply's operation, revision and expiry, one default TTL on"
        );
        let replacement = self.installation.identity(rotation.leaf);
        assert!(
            plan.instance_id == self.instance_id
                && plan.recovery_key_epoch == rotation.epoch
                && plan.public_identity == replacement
                && plan.trust_anchor_ref == rotation.anchor
                && rotation.signer.is(&plan.recovery_public_key)
                && rotation.new.is(&plan.new_recovery_public_key),
            "the plan is not the one requested"
        );
        assert!(
            plan.admin_id != rotation.current.admin
                && plan.credential_id != rotation.current.credential
                && plan.binding_id != rotation.current.binding,
            "the plan reuses the current operator's IDs"
        );
        let expires = issued.expires_at.to_string();
        assert_members(
            "issue-challenge",
            &printed,
            &[
                ("operation_id", &issued.operation_id),
                ("expires_at", &expires),
                ("replacement_identity", &replacement),
            ],
        );
        t.output(&printed.lines().collect::<Vec<_>>());
        Issued {
            file,
            name,
            operation_id: issued.operation_id,
            expires,
            message: issued.challenge,
            plan,
            head,
        }
    }

    /// `verify-challenge` of `issued` with the values of `rotation`, for
    /// `instance` at `now`.
    fn verify_challenge(
        &self,
        issued: &Issued,
        rotation: &Rotation<'_>,
        instance: &str,
        now: &str,
    ) -> (i32, String, String) {
        let new_key = rotation.new.public_flag(
            self.installation,
            "--new-recovery-key",
            "--new-recovery-key-file",
        );
        let epoch = rotation.epoch.to_string();
        let replacement = self.installation.identity(rotation.leaf);
        self.installation.offline(&[
            "verify-challenge",
            "--challenge",
            &issued.file,
            "--instance-id",
            instance,
            "--epoch",
            &epoch,
            "--replacement-identity",
            &replacement,
            "--trust-anchor",
            rotation.anchor,
            &new_key[0],
            &new_key[1],
            "--now",
            now,
        ])
    }

    /// [`Self::verify_challenge`] for this instance now, which must confirm
    /// the replacement and name both keys, shown.
    fn confirm(&self, t: &mut Transcript, held: &Held, issued: &Issued, rotation: &Rotation<'_>) {
        t.command(format!(
            "operator verify-challenge --challenge {} --instance-id ID --epoch {} [the plan's values] --now T",
            issued.name, rotation.epoch
        ));
        t.note(format!(
            "[the plan's values]: --replacement-identity, --trust-anchor, {}; T: {}",
            rotation
                .new
                .public_shown("--new-recovery-key", "--new-recovery-key-file"),
            self.now_text
        ));
        let printed = succeeded(
            "verify-challenge",
            held.check(self.verify_challenge(issued, rotation, &self.instance_id, &self.now_text)),
        );
        assert!(
            printed.ends_with(
                "replacement_confirmed: yes\nresult: ok; every check passed, the replacement is \
                 confirmed\n"
            ),
            "{printed}"
        );
        assert_members(
            "verify-challenge",
            &printed,
            &[
                ("recovery_key_algorithm", rotation.signer.algorithm.name()),
                ("recovery_key_identity", &rotation.signer.identity),
                ("new_recovery_key_algorithm", rotation.new.algorithm.name()),
                ("new_recovery_key_identity", &rotation.new.identity),
            ],
        );
        assert!(
            !printed.contains(&rotation.signer.public) && !printed.contains(&rotation.new.public),
            "verify-challenge shows a recovery key's hex"
        );
        t.output(&self.lines(&printed, &[rotation.signer, rotation.new]));
    }

    /// `sign` of `issued` with `signer`'s key and the values of `rotation`,
    /// the response written to `out`.
    fn sign(
        &self,
        issued: &Issued,
        rotation: &Rotation<'_>,
        signer: &TestKey,
        out: &str,
    ) -> (i32, String, String) {
        let signer_file = signer.signer_flag(self.installation);
        let new_key = rotation.new.public_flag(
            self.installation,
            "--new-recovery-key",
            "--new-recovery-key-file",
        );
        let epoch = rotation.epoch.to_string();
        let replacement = self.installation.identity(rotation.leaf);
        self.installation.offline(&[
            "sign",
            "--challenge",
            &issued.file,
            &signer_file[0],
            &signer_file[1],
            "--out",
            out,
            "--instance-id",
            &self.instance_id,
            "--epoch",
            &epoch,
            "--replacement-identity",
            &replacement,
            "--trust-anchor",
            rotation.anchor,
            &new_key[0],
            &new_key[1],
            "--now",
            &self.now_text,
        ])
    }

    /// [`Self::sign`] with the rotation's recovery key into the file
    /// `name`, shown: the response file and its signature.
    fn signed(
        &self,
        t: &mut Transcript,
        held: &mut Held,
        issued: &Issued,
        rotation: &Rotation<'_>,
        name: &str,
    ) -> (String, String) {
        t.command(format!(
            "operator sign --challenge {} {} --out {name} (the same checks' flags)",
            issued.name,
            rotation.signer.signer_shown()
        ));
        let out = self.installation.file_path(name);
        let run = self.sign(issued, rotation, rotation.signer, &out);
        let (operation_id, signature) = response(&out);
        assert_eq!(operation_id, issued.operation_id, "{name}");
        held.0.push(("a signature", signature.clone()));
        let printed = succeeded("sign", held.check(run));
        t.output(&printed.lines().collect::<Vec<_>>());
        (out, signature)
    }

    /// `verify-response` of the file `response` to `issued` with `key`.
    fn verify_response(
        &self,
        issued: &Issued,
        response: &str,
        key: &TestKey,
    ) -> (i32, String, String) {
        let flag = key.public_flag(self.installation, "--key", "--recovery-key-file");
        self.installation.offline(&[
            "verify-response",
            "--challenge",
            &issued.file,
            "--response",
            response,
            &flag[0],
            &flag[1],
        ])
    }

    /// [`Self::verify_response`] of the response file `name` with the
    /// rotation's recovery key, which must accept it, shown.
    fn verified(
        &self,
        t: &mut Transcript,
        held: &Held,
        issued: &Issued,
        rotation: &Rotation<'_>,
        (file, name): (&str, &str),
    ) {
        t.command(format!(
            "operator verify-response --challenge {} --response {name} {} (of \"{}\")",
            issued.name,
            rotation.signer.public_shown("--key", "--recovery-key-file"),
            rotation.signer.name
        ));
        let printed = succeeded(
            "verify-response",
            held.check(self.verify_response(issued, file, rotation.signer)),
        );
        t.output(&printed.lines().collect::<Vec<_>>());
    }

    /// `restore` of the response file `name`, which must enroll the plan's
    /// replacement, shown with `remote status` and the recovery state and
    /// audit events read back.
    async fn restored(
        &self,
        t: &mut Transcript,
        held: &Held,
        issued: &Issued,
        rotation: &Rotation<'_>,
        (file, name): (&str, &str),
    ) {
        let plan = &issued.plan;
        let epoch = rotation.new_epoch();
        t.command(format!("operator restore --response {name}"));
        let printed = succeeded(
            "restore",
            held.check(
                self.installation
                    .local_run("restore", &["--response", file]),
            ),
        );
        assert_members(
            "restore",
            &printed,
            &[
                ("admin_id", &plan.admin_id),
                ("credential_id", &plan.credential_id),
                ("binding_id", &plan.binding_id),
                ("revoked_credential_count", "1"),
                ("revoked_credential_ids", "1"),
                ("revoked_credential_id", &rotation.current.credential),
                ("revoked_credential_ids_complete", "yes"),
                ("recovery_key_epoch", &epoch),
                ("recovery_state_revision", &epoch),
            ],
        );
        t.output(&self.lines(&printed, &[rotation.new]));

        t.command("operator remote status, as the replacement's key, then as the old key");
        let lines = [
            authenticated(self.installation, "the replacement's key", rotation.leaf),
            unauthenticated(self.installation, "the old key", rotation.old_leaf),
        ];
        t.output(&lines);
        let replacement = self.installation.identity(rotation.leaf);
        let operator = authorized(&self.pool, &replacement)
            .await
            .expect("the replacement authorizes");
        assert!(
            (
                &operator.admin_id,
                &operator.credential_id,
                &operator.binding_id
            ) == (&plan.admin_id, &plan.credential_id, &plan.binding_id),
            "the replacement authorizes as another operator than the plan's"
        );
        let old = self.installation.identity(rotation.old_leaf);
        assert!(
            authorized(&self.pool, &old).await.is_none(),
            "the old key still authorizes"
        );

        t.command("registry::get_recovery_state(); the audit events from the issue on");
        let state = self.installation.recovery_state().await.unwrap();
        assert!(
            state.recovery_key_epoch == rotation.epoch + 1
                && rotation.new.is_stored(&state)
                && state.revision == rotation.epoch + 1
                && state.bootstrap_closed
                && state.instance_id == self.instance_id,
            "the recovery state after the restore"
        );
        let events = self.installation.events_after(issued.head).await;
        let actions: Vec<(&str, &str)> = events
            .iter()
            .map(|event| (event.action.as_str(), event.outcome.as_str()))
            .collect();
        assert_eq!(
            actions,
            [
                ("administrative_operation.create", "success"),
                ("admin_identity.restore", "success"),
                ("recovery_state.rotate_key", "success"),
            ],
            "the issue, the restore and the rotation"
        );
        let head = audit_head(&self.pool).await;
        assert_eq!(head, issued.head + 3);
        let mut lines = vec![
            format!(
                "recovery key: epoch {epoch}, {}, the public key of \"{}\" (the plan's); bootstrap \
                 still closed",
                rotation.new.algorithm.name(),
                rotation.new.name
            ),
            format!("audit chain's last sequence {}:", count(head)),
        ];
        lines.extend(
            actions
                .iter()
                .map(|(action, outcome)| format!("  {action}, {outcome}")),
        );
        t.output(&lines);
    }

    /// `status --reconcile restore` with the response file `name` after
    /// the restore of `issued`: `committed`, the recovery key named by its
    /// algorithm and identity only; nothing written.
    async fn status(
        &self,
        t: &mut Transcript,
        held: &Held,
        issued: &Issued,
        rotation: &Rotation<'_>,
        (file, name): (&str, &str),
    ) {
        let plan = &issued.plan;
        let epoch = rotation.new_epoch();
        t.command(format!(
            "operator status --reconcile restore --response {name}"
        ));
        let before = ledger(&self.pool).await;
        let printed = succeeded(
            "status",
            held.check(
                self.installation
                    .local_run("status", &["--reconcile", "restore", "--response", file]),
            ),
        );
        assert_members(
            "status",
            &printed,
            &[
                ("server_time", &self.now_text),
                ("instance_id", &self.instance_id),
                ("recovery_key_epoch", &epoch),
                ("recovery_state_revision", &epoch),
                ("recovery_key_algorithm", rotation.new.algorithm.name()),
                ("recovery_key_identity", &rotation.new.identity),
                ("operation_state", "restored"),
                ("expires_at", &issued.expires),
                ("settles_at", "null"),
                ("restored_at", &self.now_text),
                ("admin_id", &plan.admin_id),
                ("credential_id", &plan.credential_id),
                ("binding_id", &plan.binding_id),
                ("revoked_credential_count", "1"),
                ("revoked_credential_ids", "1"),
                ("revoked_credential_id", &rotation.current.credential),
                ("enrolled_state", "null"),
                ("enrolled_admin_id", "null"),
                ("enrolled_credential_id", "null"),
                ("enrolled_trust_anchor_sha256", "null"),
                ("verdict", "committed"),
            ],
        );
        assert!(
            !printed.contains("recovery_public_key") && !printed.contains(&rotation.new.public),
            "the status output shows the recovery key's hex"
        );
        let mut lines = self.lines(&printed, &[rotation.new]);
        assert!(
            lines
                .iter()
                .all(|line| redaction::secret_shapes(line, false).is_empty()),
            "the status output holds a secret's shape"
        );
        lines.push(unchanged_line(&self.pool, "the status request", &before).await);
        t.output(&lines);
    }

    /// Steps 2 to 9 of the module docs for `rotation`, `wrong` the key
    /// `sign` refuses.
    #[allow(clippy::too_many_lines)]
    async fn full_rotation(
        &self,
        t: &mut Transcript,
        held: &mut Held,
        rotation: &Rotation<'_>,
        wrong: &TestKey,
    ) {
        let installation = self.installation;
        let pool = &self.pool;

        // 2. The challenge.
        t.caption(
            "The first key is lost: the service issues a challenge for a replacement, bound to this instance",
        );
        let issued = self.issue(t, held, rotation, "challenge").await;

        // 3. The workstation's check.
        t.caption(
            "On the workstation, offline: the challenge is checked against what the operator approves",
        );
        self.confirm(t, held, &issued, rotation);
        for (what, command, instance, at, code) in [
            (
                "another instance",
                "the same, with --instance-id of another instance".to_owned(),
                OTHER_INSTANCE_ID,
                self.now_text.as_str(),
                "OtherInstance",
            ),
            (
                "the expiry",
                format!("the same, with --now {} (expires_at)", issued.expires),
                self.instance_id.as_str(),
                issued.expires.as_str(),
                "Expired",
            ),
        ] {
            t.command(format!("operator verify-challenge: {command}"));
            let run = held.check(self.verify_challenge(&issued, rotation, instance, at));
            assert!(
                run.1.ends_with(&format!("result: refused ({code})\n")),
                "{what}: {}",
                run.1
            );
            let stderr = refused(what, run, code);
            t.output(&error_lines(&stderr));
        }

        // 4. Signing.
        t.caption(
            "The recovery key signs on the workstation: its secret and the signature stay in files",
        );
        let (response_file, signature) = self.signed(t, held, &issued, rotation, "response");
        t.command(format!(
            "operator sign ... {} --out other-response",
            wrong.signer_shown()
        ));
        t.note(format!(
            "\"{}\" is a TEST-ONLY key that is not the plan's recovery key",
            wrong.name
        ));
        let other_file = installation.file_path("other-response");
        let stderr = refused(
            "sign with another key",
            held.check(self.sign(&issued, rotation, wrong, &other_file)),
            "KeyMismatch",
        );
        assert!(
            fs::metadata(&other_file).is_err(),
            "a refused sign wrote its --out"
        );
        t.output(&error_lines(&stderr));
        let (other_signature, how) = if rotation.signer.is_pair() {
            (
                damaged(&signature),
                "other-response: the response with one hexadecimal digit of its signature changed, made\n\
                 by the test (no command signs with a key that is not the plan's)"
                    .to_owned(),
            )
        } else {
            (
                ed25519_signature(wrong, &issued.message),
                format!(
                    "other-response: the challenge signed with \"{}\" by the test itself (ed25519-dalek),\n\
                     as no command signs with a key that is not the plan's",
                    wrong.name
                ),
            )
        };
        assert_ne!(signature, other_signature, "the two signatures");
        held.0.push(("a signature", other_signature.clone()));
        fs::write(
            &other_file,
            format!(
                "{{\"operation_id\":\"{}\",\"signature\":\"{other_signature}\"}}\n",
                issued.operation_id
            ),
        )
        .unwrap();
        t.note(how);
        self.verified(t, held, &issued, rotation, (&response_file, "response"));
        t.command("operator verify-response: the same, with --response other-response");
        let code = if rotation.signer.is_pair() {
            "BadSignature"
        } else {
            "NotVerified"
        };
        let stderr = refused(
            "the other response",
            held.check(self.verify_response(&issued, &other_file, rotation.signer)),
            code,
        );
        t.output(&error_lines(&stderr));

        // 5. Preview.
        t.caption(
            "Preview of the signed response: what its restore would enroll; it grants nothing",
        );
        t.command("operator preview --response response");
        let before = ledger(pool).await;
        let printed = succeeded(
            "preview",
            held.check(installation.local_run("preview", &["--response", &response_file])),
        );
        let plan = &issued.plan;
        assert_members(
            "preview",
            &printed,
            &[
                ("admin_id", &plan.admin_id),
                ("credential_id", &plan.credential_id),
                ("binding_id", &plan.binding_id),
                ("new_recovery_key_epoch", &rotation.new_epoch()),
                ("expires_at", &issued.expires),
            ],
        );
        let mut lines = self.lines(&printed, &[rotation.signer, rotation.new]);
        lines.push(unchanged_line(pool, "the preview", &before).await);
        t.output(&lines);
        t.command("operator remote status, as the replacement's key");
        t.output(&[unauthenticated(
            installation,
            "the replacement's key",
            rotation.leaf,
        )]);

        // 6. The registry verifies.
        t.caption(
            "The registry verifies: the same challenge with another signature restores nothing",
        );
        t.command("operator restore --response other-response");
        let before = ledger(pool).await;
        let stderr = refused(
            "the restore with another signature",
            held.check(installation.local_run("restore", &["--response", &other_file])),
            "not_restorable",
        );
        let mut lines = error_lines(&stderr);
        lines.push(unchanged_line(pool, "the restore with another signature", &before).await);
        t.output(&lines);

        // 7. Restore.
        t.caption(
            "Restore: the replacement is enrolled, the old credential revoked, the recovery key rotated",
        );
        self.restored(t, held, &issued, rotation, (&response_file, "response"))
            .await;

        // 8. The replay.
        t.caption("The same response a second time: refused, nothing written");
        t.command("operator restore --response response");
        let before = ledger(pool).await;
        let stderr = refused(
            "the replayed restore",
            held.check(installation.local_run("restore", &["--response", &response_file])),
            "not_restorable",
        );
        let mut lines = error_lines(&stderr);
        lines.push(unchanged_line(pool, "the replayed restore", &before).await);
        t.output(&lines);
        t.command("operator remote status, as the replacement's key");
        t.output(&[authenticated(
            installation,
            "the replacement's key",
            rotation.leaf,
        )]);
        t.note("not_restorable is one code for every reason: a bad signature, a consumed, expired or unknown challenge");

        // 9. The status.
        t.caption(
            "Status, reconciling the restore: the recovery state and the restore the service reports",
        );
        self.status(t, held, &issued, rotation, (&response_file, "response"))
            .await;
    }
}

/// `bootstrap` on the socket of `installation`, started as `instance_id`,
/// with the pair `key` (its public key file) and the first
/// `security_admin` [`SECURITY_ADMIN`]'s key: asserts the recovery state
/// it stored, its one audit event and the operator, and returns the
/// output and the operator.
async fn bootstrap_pair(
    installation: &mut Installation,
    instance_id: &str,
    key: &TestKey,
) -> (String, Operator) {
    let recovery_key = key.public_flag(installation, "--recovery-key", "--recovery-key-file");
    let credential = installation.key_file(SECURITY_ADMIN);
    let mark = audit_head(installation.pool()).await;
    let printed = installation.local(
        "bootstrap",
        &[
            "--instance-id",
            instance_id,
            "--credential-spki",
            &credential,
            "--trust-anchor",
            CLIENT_CA_REF,
            &recovery_key[0],
            &recovery_key[1],
        ],
    );
    let bootstrapped = Operator {
        admin: member(&printed, "admin_id").to_owned(),
        credential: member(&printed, "credential_id").to_owned(),
        binding: member(&printed, "binding_id").to_owned(),
    };
    let state = installation
        .recovery_state()
        .await
        .expect("a recovery state after the bootstrap");
    assert!(
        state.instance_id == instance_id
            && state.bootstrap_closed
            && key.is_stored(&state)
            && state.recovery_key_epoch == 1
            && state.revision == 1,
        "the recovery state was not written as requested"
    );
    let events = installation.events_after(mark).await;
    let events: Vec<(&str, &str, &str)> = events
        .iter()
        .map(|event| {
            (
                event.action.as_str(),
                event.actor.as_str(),
                event.outcome.as_str(),
            )
        })
        .collect();
    assert_eq!(
        events,
        [(
            "recovery_state.create",
            r#"{"id":"deployment_operator","type":"operator"}"#,
            "success"
        )],
        "the bootstrap's events"
    );
    let operator = authorized(installation.pool(), &installation.identity(SECURITY_ADMIN))
        .await
        .expect("the bootstrapped key authorizes");
    assert!(
        (
            &operator.admin_id,
            &operator.credential_id,
            &operator.binding_id
        ) == (
            &bootstrapped.admin,
            &bootstrapped.credential,
            &bootstrapped.binding
        ),
        "the bootstrapped key authorizes as another operator than the reply's"
    );
    (printed, bootstrapped)
}

/// Runs the journey: its Ed25519 half on `first` and its pair half on
/// `second`, both fresh installations; returns its transcript, the values
/// it may not show in `held`. Panics on any outcome the journey does not
/// expect.
#[allow(clippy::too_many_lines)]
async fn journey(
    first: &mut Installation,
    second: &mut Installation,
    held: &mut Held,
) -> Transcript {
    let keys = [RECOVERY, WRONG_SIGNER, PAIR, PAIR_ROTATED, PAIR_WRONG].map(test_key);
    let [recovery, wrong, pair, pair_rotated, pair_wrong] = &keys;
    for key in &keys {
        for secret in &key.secrets {
            held.0.push(("a test key's secret", secret.clone()));
        }
    }
    let now = i64::try_from(T0.as_micros()).unwrap();
    let now_text = now.to_string();

    let mut t = Transcript::new(&JOURNEY);
    t.caption(
        "Recovery: an instance-bound challenge, signed offline, verified by the registry; a replay refused",
    );
    t.note(
        "operator: the built skyoauth-operator. Its commands are shown shortened, without their connection\n\
         flags: --socket and --service-uid on the service's host, the mutual TLS flags of `remote`.\n\
         The workstation's commands are offline. No seed, key file, challenge or signature is shown.",
    );
    t.note(
        "Twice: with an Ed25519 recovery key, then on another installation with the hybrid pair\n\
         mldsa87+p384. Every recovery key is a committed TEST-ONLY key, named in quotes. A recovery\n\
         identity is \"recovery-sha384:\" and 96 hexadecimal digits, as long as a signature's hex, which\n\
         no transcript shows: it is shown as [the identity of NAME], NAME its key's.",
    );

    // The Ed25519 half. 1. Bootstrap.
    let instance_id = first.start().await;
    t.caption(
        "An Ed25519 recovery key: the deployment operator bootstraps one security_admin and the key \"recovery\"",
    );
    t.note("instance_id: a new UUIDv7, random, so shown as ID below");
    t.command(format!(
        "operator bootstrap --instance-id ID --credential-spki admin.der --trust-anchor {CLIENT_CA_REF} \
         --recovery-key HEX"
    ));
    let bootstrapped = first.bootstrap().await;
    t.output(&shown(bootstrapped.printed.lines(), &instance_id));
    let state = first.recovery_state().await.unwrap();
    assert!(recovery.is_stored(&state), "the bootstrap's recovery key");
    let operator = authorized(first.pool(), &first.identity(SECURITY_ADMIN))
        .await
        .expect("the bootstrapped key authorizes");
    assert!(
        (
            &operator.admin_id,
            &operator.credential_id,
            &operator.binding_id
        ) == (
            &bootstrapped.admin,
            &bootstrapped.credential,
            &bootstrapped.binding
        ),
        "the bootstrapped key authorizes as another operator than the reply's"
    );
    t.command("operator remote status, as the bootstrapped key, then as the replacement's key");
    t.output(&[
        authenticated(first, "the bootstrapped key", SECURITY_ADMIN),
        unauthenticated(first, "the replacement's key", REPLACEMENT),
    ]);
    let half = Half {
        installation: first,
        pool: first.pool().clone(),
        instance_id,
        now,
        now_text: now_text.clone(),
    };
    let current = Operator {
        admin: bootstrapped.admin,
        credential: bootstrapped.credential,
        binding: bootstrapped.binding,
    };
    half.full_rotation(
        &mut t,
        held,
        &Rotation {
            epoch: 1,
            signer: recovery,
            new: pair,
            current,
            old_leaf: SECURITY_ADMIN,
            leaf: REPLACEMENT,
            anchor: CLIENT_CA_REF,
        },
        wrong,
    )
    .await;

    // The pair half. 1. Bootstrap.
    let instance_id = second.start().await;
    t.caption(
        "The hybrid pair: another installation, bootstrapped with one security_admin and the pair \"a\"",
    );
    t.note("instance_id: another new UUIDv7, also shown as ID");
    t.command(format!(
        "operator bootstrap --instance-id ID --credential-spki admin.der --trust-anchor REF \
         --recovery-key-file {}.pub",
        pair.name
    ));
    t.note(format!("REF: {CLIENT_CA_REF}, as above"));
    let (printed, current) = bootstrap_pair(second, &instance_id, pair).await;
    t.output(&shown(printed.lines(), &instance_id));
    t.command("operator remote status, as the bootstrapped key, then as the replacement's key");
    t.output(&[
        authenticated(second, "the bootstrapped key", SECURITY_ADMIN),
        unauthenticated(second, "the replacement's key", REPLACEMENT),
    ]);
    let half = Half {
        installation: second,
        pool: second.pool().clone(),
        instance_id,
        now,
        now_text,
    };
    half.full_rotation(
        &mut t,
        held,
        &Rotation {
            epoch: 1,
            signer: pair,
            new: pair_rotated,
            current,
            old_leaf: SECURITY_ADMIN,
            leaf: REPLACEMENT,
            anchor: CLIENT_CA_REF,
        },
        pair_wrong,
    )
    .await;

    t.caption(
        "Signed offline with either key, verified by the registry: each replacement enrolled, each replay refused",
    );
    t
}

/// The journey on two fresh installations, with the secrets of that run:
/// the first installation's, and the values held. The transcript is
/// checked against the second installation's machine values here, as
/// [`runner::finish`] takes one run's secrets.
async fn run() -> (Transcript, Secrets) {
    let mut first = Installation::new().await;
    let mut second = Installation::new().await;
    let mut held = Held(Vec::new());
    let transcript = journey(&mut first, &mut second, &mut held).await;
    let second_secrets = second.finish().await;
    let bytes = transcript.to_jsonl();
    let records = runner::check_format(&JOURNEY, &bytes).unwrap_or_else(|problems| {
        panic!(
            "the transcript is not in the checker's format:\n{}",
            problems.join("\n")
        )
    });
    let raw: Vec<&str> = bytes.lines().collect();
    let leaks = redaction::check(&records, &raw, &second_secrets);
    assert!(
        leaks.is_empty(),
        "the transcript holds a value of the second installation:\n{}",
        leaks.join("\n")
    );
    let mut secrets = first.finish().await;
    for (label, value) in held.0 {
        secrets.add(label, &value);
    }
    (transcript, secrets)
}

/// The journey's transcript passes the format and redaction checks, is
/// written to `SKYOAUTH_DEMO_OUT` when that is set, and equals the
/// committed golden `tests/demo/golden/m1a/m1a-5.jsonl` (or is written as
/// it with `SKYOAUTH_DEMO_BLESS=1`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_transcript_matches_its_golden() {
    let (transcript, secrets) = run().await;
    runner::finish(&transcript, &secrets);
}

/// Two runs on two fresh databases give byte-identical transcripts (§6.6).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_runs_give_byte_identical_transcripts() {
    let (first, first_secrets) = run().await;
    let (second, second_secrets) = run().await;
    runner::assert_identical(&first, &second, &[&first_secrets, &second_secrets]);
}
