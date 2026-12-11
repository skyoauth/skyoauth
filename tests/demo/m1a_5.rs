//! Demo journey M1a-5 (docs/proposals/demo-walkthroughs.md §1, M1a):
//! recovery. The operator signs a challenge offline, the registry verifies
//! it, a replacement credential is enrolled, and a replay is refused. The
//! viewer sees the instance-bound challenge the service issues, the
//! signature made on the workstation (its key and its bytes never shown),
//! the restore, and the same response refused a second time. It maps to
//! A32 (the recovery half: "signed recovery restores", "replayed
//! recovery"), as `security::a32` tests it
//! (`a32_pos_signed_recovery_restores_a_replacement_operator`,
//! `a32_neg_a_replayed_recovery_is_refused`, and of
//! `a32_neg_a_restore_must_be_the_one_its_challenge_names` the response
//! signed by another key), and to A64's Linux leg in part: the
//! instance-bound challenge response, and the wrong-instance and expired
//! challenge refused by the workstation's check, which the
//! `skyoauth-operator` tests (`operator/tests/challenge`) cover; A64 has
//! no test registered yet.
//! It is a walk-through, not evidence: these tests are not scenario tests,
//! no name in them matches `a\d\d_` and no stage lists them; those tests
//! stay the proof.
//!
//! Two sides, as in production:
//!
//! - **The service side is the deployment-local socket**, as raw JSON
//!   lines: the service's own [`LocalTransport`], which `serve()` runs at
//!   `SKYOAUTH_LOCAL_SOCKET`, bound here by the journey on a socket in a
//!   private directory (mode 0700, this process's UID; its path is never
//!   shown) with the journey's fixed clock and `SequentialIds` (seed 0),
//!   and served on a task until the journey ends ([`Socket`]). Each
//!   request is the line the workstation's codec writes
//!   (`skyoauth_operator::local::Request::encode`), sent on a connection
//!   of its own, the write half then closed, and the reply read to its
//!   end ([`Socket::send`]); the reply is parsed with the codec's
//!   `parse_reply` for the assertions. A `command` record names the
//!   operation and its members; the `output` shows the request and the
//!   reply byte for byte, broken after each member ([`wire_lines`]), with
//!   two values replaced by what they are: the signature
//!   ([`SIGNATURE_SHOWN`]) and `M` ([`CHALLENGE_SHOWN`]: hundreds of
//!   hexadecimal digits on the wire, read on the workstation instead).
//! - **The workstation side is the operator library**
//!   (`skyoauth_operator::recovery`), as captioned library calls:
//!   `parse_challenge` reads `M`, `check_challenge` checks it against what
//!   the operator approves (and refuses it for another instance and at its
//!   expiry), and `sign_challenge` signs it with a `SoftwareSigner` of the
//!   committed TEST-ONLY recovery key `recovery`
//!   (`tests/conformance/fixtures/_recovery/recovery.test-key.json`), whose
//!   seed no record shows. A second test key of that file, `rfc8032_test1`,
//!   signs the same `M` for the response the registry refuses.
//!
//! The steps, against a fresh test database:
//!
//! 1. the transport bound and served (its socket's mode and owner shown);
//! 2. `bootstrap` over the socket: the first `security_admin` (operator
//!    key 1) and the recovery key `recovery`, epoch 1; the key authorizes
//!    as that `security_admin` (`registry::authorize_operator`);
//! 3. `issue_challenge` over the socket for a replacement (operator key 2,
//!    rotating to the test key `other`): the reply's `M` is read on the
//!    workstation, member by member: the instance, epoch 1, the
//!    replacement the service generated, the expiry 300 seconds after the
//!    issue (the transport's default TTL);
//! 4. on the workstation: `check_challenge` accepts `M` for this instance
//!    with the replacement confirmed, refuses it for another instance and
//!    at its expiry; `sign_challenge` signs it, the signature checked with
//!    the recovery public key before it is returned;
//! 5. the registry verifies: a `restore` with the same `M` signed by
//!    `rfc8032_test1` (a signature that the workstation's self-check
//!    accepts against that key's own public key) is `not_restorable`, and
//!    writes nothing;
//! 6. `preview` of the signed response: the plan's replacement and epoch 2;
//!    nothing written, the replacement's key authorizes nothing yet;
//! 7. `restore`: the replacement enrolled, the bootstrap credential
//!    revoked, epoch 2; the replacement's key authorizes as that
//!    `security_admin`, the old key as nobody, the recovery state holds the
//!    plan's key at epoch 2, and the audit chain is intact at 4, its
//!    events (the bootstrap, the issue, the restore and the rotation) read
//!    back by sequence, action and outcome ([`audit_actions`], a read-only
//!    query: no registry call lists events);
//! 8. the same `restore` line, byte for byte, a second time:
//!    `not_restorable`, nothing written, the replacement still the one
//!    authorized;
//! 9. `status` with the restore's operation ID
//!    (`StatusRequest::reconciling_restore`): the recovery state the
//!    registry holds (the instance, epoch 2, revision 2, the plan's key;
//!    `bootstrap_closed` is no member of the reply and is read with
//!    `get_recovery_state`), the operation `restored` (`RestoreVerdict`
//!    `Committed`) with the plan's replacement and the one credential
//!    revoked, no credential state (none asked); nothing written, and the
//!    reply holds no signature and no seed.
//!
//! Once per refusal, after the preview and after the status,
//! [`unchanged_line`] reads every table of the database back and the
//! audit chain, against the ledger taken before it
//! ([`crate::security::ledger`]), and fails the journey if anything
//! changed.
//!
//! The journey asserts every outcome as it goes, so it fails, whatever its
//! golden says, if the service stops verifying the signature, accepts a
//! replay, refuses with another code, if a refusal, the preview or the
//! status writes anything, if the restore enrolls another replacement
//! than the plan's, leaves an old credential usable or rotates to another
//! key, if the status reports another recovery state or restore than the
//! registry's, or if the workstation's check accepts another instance or
//! an expired challenge.
//!
//! It does not show the consumed-challenge check: the refusal of the
//! replayed `restore` is `not_restorable`, the one code of every reason, so
//! a service that dropped that check alone gives the same reply at the
//! wire (the mutant survives here by design); the A32 test
//! `a32_neg_a_replayed_recovery_is_refused` is what catches it.
//!
//! Redaction: the seeds of the committed test keys are refused in the
//! transcript by `Secrets::for_database` with every test-key value; the
//! two signatures, the operator keys' seeds and the socket's directory are
//! registered here ([`Secrets::add`]), so a slip of any of them fails the
//! run. No record holds a path, a process ID or a time of the machine: the
//! times are the fixed clock's ([`T0`]), shown relative to it except in
//! the raw replies, whose `expires_at` is that clock's.
//!
//! Every ID comes from one `SequentialIds` (seed 0), owned by the
//! transport, so two runs give the same transcript
//! ([`two_runs_give_byte_identical_transcripts`]); the golden test
//! ([`the_transcript_matches_its_golden`]) compares with
//! `tests/demo/golden/m1a/m1a-5.jsonl` (`runner::finish`). Nothing sleeps:
//! each exchange blocks until the transport answers, bounded by
//! [`IO_GUARD`] only so that a hung transport fails the test.
//!
//! Not shown: the `skyoauth-operator` command line, whose online commands
//! run these exchanges over the same socket and whose `sign` signs from a
//! seed file (`docs/proposals/operator-cli-online.md`, tested by
//! `harness::local_client_round_trip`); a hardware signer; the macOS and
//! Windows legs of A64; the bootstrap half of A32 (M1a-6 shows a closed
//! bootstrap); and a challenge issued for another instance, which the
//! service never issues (`a32_neg_a_restore_must_be_the_one_its_challenge_names`).

use std::{
    fs,
    io::{Read as _, Write as _},
    net::Shutdown,
    os::unix::{
        fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _},
        net::UnixStream,
    },
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use ed25519_dalek::SigningKey;
use skyoauth_operator::{
    identity::public_identity_of_spki,
    local::{
        BootstrapRequest, CallError, ErrorCode, IssueChallengeRequest, Op, OperationState, Reply,
        Request, ResponseRequest, RestoreVerdict, StatusRequest, parse_reply,
    },
    recovery::{
        CHALLENGE_PREFIX, Challenge, Expectations, RecoveryPublicKey, Refusal, SignedResponse,
        SoftwareSigner, check_challenge, parse_challenge, sign_challenge, verify_response,
    },
};
use skyoauth_scenarios::pg::TestDb;
use skyoauth_service::{
    ids::test_support::SequentialIds,
    local_transport::LocalTransport,
    operation::Clock,
    persistence::{
        PgPool,
        registry::{self, AdminRole, AuthorizedOperator, OperatorRequest, OperatorScope},
    },
};
use tokio::{sync::oneshot, task::JoinHandle};

use super::redaction::Secrets;
use super::runner::{self, Journey, Transcript, count};
use crate::security::ledger::{Ledger, assert_unchanged, audit_head, ledger};

/// The journey's ids and title (§6.1, §6.2).
pub(super) static JOURNEY: Journey = Journey {
    milestone: "M1a",
    id: "M1a-5",
    title: "Recovery: signed offline, a replacement enrolled, a replay refused",
};

/// The instance's ID, a UUIDv7 (IR-057): shown, since the challenge is
/// bound to it.
const INSTANCE_ID: &str = "019a9f3c-5b2e-7c41-9d8e-000000000005";
/// The instance the workstation's check is asked about in vain.
const OTHER_INSTANCE_ID: &str = "019a9f3c-5b2e-7c41-9d8e-000000000055";
const TRUST_ANCHOR: &str = "deployment/operator-ca";
/// The seeds of the two operators' mTLS keys ([`spki`]): the first
/// `security_admin`'s and the replacement's. Never shown; registered as
/// secrets.
const FIRST: u8 = 0x51;
const REPLACEMENT: u8 = 0x52;
/// The committed TEST-ONLY recovery keys ([`test_key`]): the bootstrap
/// key, the key a restore rotates to, and the key that signs the response
/// the registry refuses.
const RECOVERY: &str = "recovery";
const ROTATED: &str = "other";
const WRONG_SIGNER: &str = "rfc8032_test1";
/// The transport's clock (whole seconds from the Unix epoch): every
/// request of the journey is answered at this time, and the workstation
/// checks at it too. Shown only relative to itself, outside the raw
/// replies.
const T0: u64 = 1_790_000_000;
/// The transport's default challenge TTL (`Settings::challenge_ttl`).
const TTL: Duration = Duration::from_secs(300);
/// What a record shows for a signature in a request line.
const SIGNATURE_SHOWN: &str = "<signature: 64 bytes, not shown>";
/// What a record shows for `M` in the `issue_challenge` reply.
const CHALLENGE_SHOWN: &str = "<M in hexadecimal: read on the workstation below>";
/// A bound on each socket read and write, so that a hung transport fails
/// the test instead of hanging it; never reached by a passing run, and
/// nothing waits on it.
const IO_GUARD: Duration = Duration::from_secs(60);

/// The DER prefix of an Ed25519 `SubjectPublicKeyInfo`.
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// The DER `SubjectPublicKeyInfo` of the operator key of `seed`: the
/// Ed25519 public key of the 32 bytes `seed`.
fn spki(seed: u8) -> Vec<u8> {
    let mut der = ED25519_SPKI_PREFIX.to_vec();
    der.extend_from_slice(
        SigningKey::from_bytes(&[seed; 32])
            .verifying_key()
            .as_bytes(),
    );
    der
}

/// The canonical public identity of the operator key of `seed`, as the
/// service derives it from the DER.
fn identity(seed: u8) -> String {
    public_identity_of_spki(&spki(seed)).expect("an Ed25519 SubjectPublicKeyInfo")
}

fn lower_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    out
}

fn from_hex(hex: &str) -> Vec<u8> {
    assert!(
        hex.len().is_multiple_of(2),
        "an even number of hexadecimal digits"
    );
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hexadecimal"))
        .collect()
}

/// The committed TEST-ONLY recovery key `name` of
/// `tests/conformance/fixtures/_recovery/recovery.test-key.json`: its
/// signer (made from its seed, which no record shows) and its public key,
/// checked to be the signer's.
fn test_key(name: &str) -> (SoftwareSigner, RecoveryPublicKey) {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/conformance/fixtures/_recovery/recovery.test-key.json"
    );
    let fixture: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
    let key = fixture["keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|key| key["name"] == name)
        .unwrap_or_else(|| panic!("the test key `{name}`"));
    let public_key = RecoveryPublicKey::from_hex(key["public_key"].as_str().unwrap()).unwrap();
    let mut seed: [u8; 32] = from_hex(key["seed"].as_str().unwrap())
        .try_into()
        .expect("a 32-byte seed");
    // `from_seed` wipes `seed`.
    let signer = SoftwareSigner::from_seed(&mut seed).unwrap();
    assert!(
        skyoauth_operator::recovery::RecoverySigner::public_key(&signer) == public_key,
        "the test key `{name}`: its public key is not its seed's"
    );
    (signer, public_key)
}

/// The seeds of every committed TEST-ONLY recovery key of
/// `tests/conformance/fixtures/_recovery/recovery.test-key.json`, in
/// lowercase hexadecimal: what no reply may hold.
fn test_key_seeds() -> Vec<String> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/conformance/fixtures/_recovery/recovery.test-key.json"
    );
    let fixture: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
    let seeds: Vec<String> = fixture["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|key| key["seed"].as_str().unwrap().to_ascii_lowercase())
        .collect();
    assert!(!seeds.is_empty(), "the test keys' seeds");
    seeds
}

// ---------------------------------------------------------------------------
// The service side: the transport on a private socket

/// The transport's clock: always [`T0`].
struct DemoClock;

impl Clock for DemoClock {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(T0)
    }
}

fn micros(time: SystemTime) -> i64 {
    i64::try_from(time.duration_since(UNIX_EPOCH).unwrap().as_micros()).unwrap()
}

/// A fresh private directory under the system's temporary directory, its
/// symbolic links resolved, mode 0700, removed when dropped. Its path
/// holds this process's ID, so it is never shown (and is registered as a
/// secret by [`Socket::start`]).
struct PrivateDir(PathBuf);

impl PrivateDir {
    fn new() -> Self {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let path = fs::canonicalize(std::env::temp_dir())
            .unwrap()
            .join(format!(
                "skyoauth-demo-m1a-5-{}-{}",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::Relaxed)
            ));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }
}

impl Drop for PrivateDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The service's transport served on a task at a socket in a private
/// directory, as `serve()` serves it at its configured path.
struct Socket {
    path: PathBuf,
    shutdown: oneshot::Sender<()>,
    task: JoinHandle<()>,
    _dir: PrivateDir,
}

impl Socket {
    /// Binds the transport on `pool` with the fixed clock and `SequentialIds`
    /// (seed 0) as this process's UID, and serves it. The directory's path
    /// is registered in `secrets`.
    async fn start(pool: &PgPool, secrets: &mut Secrets) -> Self {
        let dir = PrivateDir::new();
        secrets.add(
            "the socket's directory",
            dir.0.to_str().expect("a UTF-8 path"),
        );
        let transport = LocalTransport::new(
            pool.clone(),
            Arc::new(DemoClock),
            Arc::new(SequentialIds::new()),
            None,
        );
        let listener = transport
            .bind(&dir.0.join("local.sock"))
            .await
            .unwrap_or_else(|err| panic!("the transport's bind: {err:?}"));
        let path = listener.path().to_path_buf();
        let (shutdown, stopped) = oneshot::channel::<()>();
        let task = tokio::spawn(listener.serve(async move {
            let _ = stopped.await;
        }));
        Self {
            path,
            shutdown,
            task,
            _dir: dir,
        }
    }

    /// The socket's mode and whether this process's UID owns it, as the
    /// transport left it.
    fn mode_and_owner(&self) -> (u32, bool) {
        let socket = fs::symlink_metadata(&self.path).unwrap();
        let dir = fs::symlink_metadata(self.path.parent().unwrap()).unwrap();
        (
            socket.permissions().mode() & 0o7777,
            socket.uid() == dir.uid(),
        )
    }

    /// One exchange: `request` written on a connection of its own, the
    /// write half closed, and the whole reply read. Blocks (on the
    /// blocking pool) until the transport answers and closes.
    async fn send(&self, request: &[u8]) -> Vec<u8> {
        let path = self.path.clone();
        let request = request.to_vec();
        tokio::task::spawn_blocking(move || {
            let mut stream = UnixStream::connect(&path).unwrap();
            stream.set_read_timeout(Some(IO_GUARD)).unwrap();
            stream.set_write_timeout(Some(IO_GUARD)).unwrap();
            stream.write_all(&request).unwrap();
            stream.shutdown(Shutdown::Write).unwrap();
            let mut reply = Vec::new();
            stream.read_to_end(&mut reply).unwrap();
            reply
        })
        .await
        .unwrap()
    }

    async fn stop(self) {
        let _ = self.shutdown.send(());
        tokio::time::timeout(IO_GUARD, self.task)
            .await
            .expect("the transport stops")
            .unwrap();
    }
}

/// The request line of `request`, as the workstation's codec writes it.
fn line_of(request: &Request) -> Vec<u8> {
    request
        .encode()
        .unwrap_or_else(|_| panic!("the request encodes"))
        .as_bytes()
        .to_vec()
}

/// A request or reply line as a transcript shows it: `label` and the line
/// without its newline, broken after each member (after every comma
/// outside a string), each later piece indented; then each `(value,
/// shown)` replaced by `shown`, where `value` must occur exactly once.
/// Panics unless the line is one printable ASCII line with its newline.
fn wire_lines(label: &str, line: &[u8], replace: &[(&str, &str)]) -> Vec<String> {
    let text = std::str::from_utf8(line).expect("a UTF-8 line");
    let text = text.strip_suffix('\n').expect("a line feed at its end");
    assert!(
        text.bytes().all(|b| (0x20..0x7f).contains(&b)),
        "one printable ASCII line"
    );
    for (value, _) in replace {
        assert!(
            text.matches(value).count() == 1,
            "a replaced value occurs exactly once in its line"
        );
    }
    let mut pieces = vec![String::new()];
    let (mut in_string, mut escaped) = (false, false);
    for c in text.chars() {
        pieces.last_mut().unwrap().push(c);
        if escaped {
            escaped = false;
        } else if in_string && c == '\\' {
            escaped = true;
        } else if c == '"' {
            in_string = !in_string;
        } else if c == ',' && !in_string {
            pieces.push(String::new());
        }
    }
    pieces
        .into_iter()
        .enumerate()
        .map(|(i, piece)| {
            let piece = replace
                .iter()
                .fold(piece, |piece, (value, shown)| piece.replace(value, shown));
            if i == 0 {
                format!("{label} {piece}")
            } else {
                format!("{:width$} {piece}", "", width = label.len())
            }
        })
        .collect()
}

/// The parsed reply to a request of `op`, after asserting it is a
/// success; panics otherwise.
#[track_caller]
fn expect_success(what: &str, op: Op, reply: &[u8]) -> Reply {
    match parse_reply(op, reply) {
        Ok(reply) => reply,
        Err(CallError::Refused(code)) => panic!("{what}: refused, {}", code.as_str()),
        Err(_) => panic!("{what}: not a reply of the transport"),
    }
}

/// Asserts that `reply` is the refusal `not_restorable`, exactly.
#[track_caller]
fn expect_not_restorable(what: &str, op: Op, reply: &[u8]) {
    match parse_reply(op, reply) {
        Err(CallError::Refused(ErrorCode::NotRestorable)) => {}
        Err(CallError::Refused(code)) => {
            panic!(
                "{what}: {}, where not_restorable was expected",
                code.as_str()
            )
        }
        Ok(_) => panic!("{what}: accepted, where not_restorable was expected"),
        Err(_) => panic!("{what}: not a reply of the transport"),
    }
    assert!(
        reply == b"{\"error\":\"not_restorable\"}\n",
        "{what}: the refusal is not exactly the one line"
    );
}

// ---------------------------------------------------------------------------
// The registry's view, at library level

/// The instance `security_admin` the operator key of `seed` authorizes, if
/// any.
async fn authorized(pool: &PgPool, seed: u8) -> Option<AuthorizedOperator> {
    registry::authorize_operator(
        pool,
        &OperatorRequest {
            public_identity: &identity(seed),
            scope: OperatorScope::Instance,
            role: AdminRole::SecurityAdmin,
        },
    )
    .await
    .unwrap()
}

/// What `registry::authorize_operator` gives for the key of `seed`, as a
/// transcript shows it.
fn authorized_line(who: &str, found: Option<&AuthorizedOperator>) -> String {
    match found {
        Some(found) => format!(
            "{who}: security_admin {}\n  credential {}, binding {}",
            found.admin_id, found.credential_id, found.binding_id
        ),
        None => format!("{who}: no operator (None)"),
    }
}

/// The audit events, by sequence: each its sequence, action and outcome, a
/// read-only query of the `audit_event` table (no registry call lists
/// events), as `security::ledger` reads every table.
async fn audit_actions(pool: &PgPool) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT 'sequence ' || sequence::text || ': ' || action || ', ' || outcome \
         FROM audit_event ORDER BY sequence",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

/// The events of the journey, in chain order: the bootstrap, the issue,
/// and the restore's two (the registry's action names).
const EXPECTED_ACTIONS: [&str; 4] = [
    "sequence 1: recovery_state.create, success",
    "sequence 2: administrative_operation.create, success",
    "sequence 3: admin_identity.restore, success",
    "sequence 4: recovery_state.rotate_key, success",
];

/// The line a transcript shows once every table and the audit chain are
/// found as `before` left them ([`assert_unchanged`]). Panics otherwise.
async fn unchanged_line(pool: &PgPool, what: &str, before: &Ledger) -> String {
    let after = ledger(pool).await;
    assert_unchanged(what, before, &after);
    format!(
        "written: nothing (every table row for row as before; audit chain intact, last sequence {})",
        count(after.head)
    )
}

/// The workstation's check of `challenge` for `instance_id` at `now`,
/// expecting what the operator approves: epoch 1, the replacement's
/// public identity under the trust anchor, and the rotated key.
fn check<'c>(
    challenge: &'c Challenge,
    instance_id: &str,
    now: SystemTime,
    replacement: &str,
    rotated: &RecoveryPublicKey,
) -> Result<skyoauth_operator::recovery::VerifiedChallenge<'c>, Refusal> {
    check_challenge(
        challenge,
        &Expectations {
            instance_id,
            now_micros: micros(now),
            recovery_key_epoch: Some(1),
            replacement_public_identity: Some(replacement),
            trust_anchor_ref: Some(TRUST_ANCHOR),
            new_recovery_public_key: Some(rotated),
        },
    )
}

/// A refusal of the workstation's check as a transcript shows it, after
/// asserting it is `expected`.
#[track_caller]
fn expect_refusal(what: &str, outcome: Result<impl Sized, Refusal>, expected: Refusal) -> String {
    match outcome {
        Err(refusal) if refusal == expected => {
            format!("refused: {} ({refusal})", refusal_name(refusal))
        }
        Err(refusal) => panic!(
            "{what}: {}, where {} was expected",
            refusal_name(refusal),
            refusal_name(expected)
        ),
        Ok(_) => panic!(
            "{what}: accepted, where {} was expected",
            refusal_name(expected)
        ),
    }
}

fn refusal_name(refusal: Refusal) -> &'static str {
    match refusal {
        Refusal::OtherInstance => "Refusal::OtherInstance",
        Refusal::Expired => "Refusal::Expired",
        Refusal::ExpiresTooLate => "Refusal::ExpiresTooLate",
        Refusal::OtherEpoch => "Refusal::OtherEpoch",
        Refusal::OtherReplacementIdentity => "Refusal::OtherReplacementIdentity",
        Refusal::OtherTrustAnchor => "Refusal::OtherTrustAnchor",
        Refusal::OtherNewRecoveryKey => "Refusal::OtherNewRecoveryKey",
    }
}

/// The `restore` (or `preview`) request of `response`.
fn response_request(response: &SignedResponse) -> ResponseRequest {
    ResponseRequest {
        operation_id: response.operation_id().to_owned(),
        signature: *response.signature(),
    }
}

/// The `command` record of a request of `op`: the operation and its
/// members, by name.
fn command(op: Op, members: &str) -> String {
    format!("local socket: {{\"op\":\"{}\", {members}}}", op.as_str())
}

// ---------------------------------------------------------------------------
// The journey

/// Runs the journey on `pool` (a fresh test database) and returns its
/// transcript; the signatures, the operator keys' seeds and the socket's
/// directory are registered in `secrets`. Panics on any outcome the
/// journey does not expect.
#[allow(clippy::too_many_lines)]
async fn journey(pool: &PgPool, secrets: &mut Secrets) -> Transcript {
    for seed in [FIRST, REPLACEMENT] {
        secrets.add("an operator key's seed", &lower_hex(&[seed; 32]));
    }
    let now = UNIX_EPOCH + Duration::from_secs(T0);
    let (recovery_signer, recovery_key) = test_key(RECOVERY);
    let (_, rotated_key) = test_key(ROTATED);
    let (wrong_signer, wrong_key) = test_key(WRONG_SIGNER);

    let mut t = Transcript::new(&JOURNEY);
    t.caption(
        "Recovery: an instance-bound challenge, signed offline, verified by the registry; a replay refused",
    );
    t.note(
        "The service side: the deployment-local socket that serve() runs, here on a private socket, as raw\n\
         JSON lines (one request per connection, each shown broken after its members).\n\
         The workstation side: captioned calls of the skyoauth-operator library. No seed and no signature is shown.",
    );

    // 1. The transport.
    t.caption("Setup: the service's local transport on a private socket");
    t.command(
        "LocalTransport::new(pool, the fixed clock, SequentialIds).bind(<private directory>/local.sock).serve()",
    );
    let socket = Socket::start(pool, secrets).await;
    let (mode, own) = socket.mode_and_owner();
    assert!(
        mode == 0o600 && own,
        "the socket is not mode 0600 and the service UID's"
    );
    t.output(&[
        "socket: mode 0600, owned by the service UID (this process's); its path is not shown",
    ]);

    // 2. Bootstrap.
    t.caption(
        "The deployment operator bootstraps the instance: one security_admin and the recovery key",
    );
    let bootstrap = line_of(&Request::Bootstrap(BootstrapRequest {
        instance_id: INSTANCE_ID.into(),
        credential_spki: spki(FIRST),
        trust_anchor_ref: TRUST_ANCHOR.into(),
        recovery_public_key: recovery_key,
    }));
    t.command(command(
        Op::Bootstrap,
        "instance_id, credential_spki, trust_anchor_ref, recovery_public_key",
    ));
    let reply = socket.send(&bootstrap).await;
    let Reply::Bootstrapped(bootstrapped) = expect_success("the bootstrap", Op::Bootstrap, &reply)
    else {
        panic!("the bootstrap: another reply");
    };
    assert!(
        bootstrapped.instance_id == INSTANCE_ID,
        "the bootstrap names another instance"
    );
    let mut lines = vec![
        "with operator key 1 (its DER public key) and the TEST-ONLY recovery key \"recovery\" (its public key)"
            .to_owned(),
    ];
    lines.extend(wire_lines("request:", &bootstrap, &[]));
    lines.extend(wire_lines("reply:", &reply, &[]));
    t.output(&lines);

    t.command("registry::authorize_operator(operator key 1, instance, security_admin)");
    let first = authorized(pool, FIRST).await.expect("the first operator");
    assert!(
        (&first.admin_id, &first.credential_id, &first.binding_id)
            == (
                &bootstrapped.admin_id,
                &bootstrapped.credential_id,
                &bootstrapped.binding_id
            ),
        "operator key 1 does not authorize as the bootstrapped security_admin"
    );
    let state = registry::get_recovery_state(pool).await.unwrap().unwrap();
    assert!(
        state.recovery_key_epoch == 1
            && state.recovery_public_key == recovery_key.as_bytes()
            && state.bootstrap_closed,
        "the recovery state after the bootstrap"
    );
    t.output(&[
        authorized_line("operator key 1", Some(&first)),
        "recovery key: epoch 1, the public key of \"recovery\"; bootstrap closed".into(),
    ]);

    // 3. The challenge.
    t.caption(
        "Operator key 1 is lost: the service issues a challenge for a replacement, bound to this instance",
    );
    let issue = line_of(&Request::IssueChallenge(IssueChallengeRequest {
        credential_spki: spki(REPLACEMENT),
        trust_anchor_ref: TRUST_ANCHOR.into(),
        new_recovery_public_key: rotated_key,
    }));
    t.command(command(
        Op::IssueChallenge,
        "credential_spki, trust_anchor_ref, new_recovery_public_key",
    ));
    let reply = socket.send(&issue).await;
    let Reply::Issued(issued) = expect_success("the issue", Op::IssueChallenge, &reply) else {
        panic!("the issue: another reply");
    };
    let challenge_hex = lower_hex(&issued.challenge);
    let mut lines = vec![
        "for operator key 2 (its DER public key), rotating to the TEST-ONLY key \"other\" (its public key)"
            .to_owned(),
    ];
    lines.extend(wire_lines("request:", &issue, &[]));
    lines.extend(wire_lines(
        "reply:",
        &reply,
        &[(challenge_hex.as_str(), CHALLENGE_SHOWN)],
    ));
    t.output(&lines);

    // 4. On the workstation.
    t.caption("On the workstation, offline: M is read, member by member");
    t.command("skyoauth_operator::recovery::parse_challenge(M)");
    let challenge = parse_challenge(&issued.challenge)
        .unwrap_or_else(|err| panic!("the issued M does not parse: {err:?}"));
    let plan = challenge.plan().clone();
    let replacement = identity(REPLACEMENT);
    assert!(
        challenge.operation_id() == issued.operation_id
            && challenge.expected_revision() == issued.expected_revision
            && challenge.expires_at_micros() == issued.expires_at,
        "M does not hold the reply's operation, revision and expiry"
    );
    let ttl = challenge.expires_at_micros() - micros(now);
    assert!(
        ttl == i64::try_from(TTL.as_micros()).unwrap(),
        "the challenge does not expire one default TTL after its issue"
    );
    assert!(
        plan.instance_id == INSTANCE_ID
            && plan.recovery_key_epoch == 1
            && plan.public_identity == replacement
            && plan.trust_anchor_ref == TRUST_ANCHOR
            && plan.new_recovery_public_key == rotated_key,
        "the plan is not the one requested"
    );
    assert!(
        plan.admin_id != first.admin_id
            && plan.credential_id != first.credential_id
            && plan.binding_id != first.binding_id,
        "the plan reuses the first operator's IDs"
    );
    t.output(&[
        format!(
            "M: {} bytes, the prefix \"skyoauth.recovery_challenge.v1\" and canonical JSON",
            runner::decimal(u64::try_from(issued.challenge.len()).unwrap())
        ),
        format!(
            "id: {}, kind operator_restoration, expected_revision {}",
            challenge.operation_id(),
            count(challenge.expected_revision())
        ),
        format!(
            "expires_at: {} s after the issue (the transport's default TTL)",
            runner::decimal(TTL.as_secs())
        ),
        format!("plan.instance_id: {}", plan.instance_id),
        format!(
            "plan.recovery_key_epoch: {}",
            count(plan.recovery_key_epoch)
        ),
        format!("plan.admin_id: {}", plan.admin_id),
        format!("plan.credential_id: {}", plan.credential_id),
        format!("plan.binding_id: {}", plan.binding_id),
        format!("plan.public_identity: {}", plan.public_identity),
        format!("plan.trust_anchor_ref: {}", plan.trust_anchor_ref),
        "plan.new_recovery_public_key: the public key of \"other\"".into(),
    ]);
    assert!(
        issued.challenge.starts_with(CHALLENGE_PREFIX),
        "M does not start with its prefix"
    );

    t.command(
        "skyoauth_operator::recovery::check_challenge(M, this instance, epoch 1, operator key 2, its anchor, \"other\", now)",
    );
    let verified = check(&challenge, INSTANCE_ID, now, &replacement, &rotated_key)
        .unwrap_or_else(|refusal| panic!("the check refuses M: {}", refusal_name(refusal)));
    assert!(
        verified.replacement_confirmed(),
        "the replacement is not confirmed"
    );
    t.output(&[
        "accepted: the instance, the epoch and the expiry; replacement confirmed",
        "(its public identity, trust anchor and new recovery key are the ones the operator approves)",
    ]);

    t.command(
        "skyoauth_operator::recovery::check_challenge(M, another instance, the same expectations, now)",
    );
    let shown = expect_refusal(
        "the check for another instance",
        check(
            &challenge,
            OTHER_INSTANCE_ID,
            now,
            &replacement,
            &rotated_key,
        ),
        Refusal::OtherInstance,
    );
    t.output(&[shown]);
    t.command("skyoauth_operator::recovery::check_challenge(M, this instance, at expires_at)");
    let shown = expect_refusal(
        "the check at the expiry",
        check(
            &challenge,
            INSTANCE_ID,
            now + TTL,
            &replacement,
            &rotated_key,
        ),
        Refusal::Expired,
    );
    t.output(&[shown]);

    t.caption("The recovery key signs M on the workstation: its seed stays there, the signature is not shown");
    t.command(
        "skyoauth_operator::recovery::sign_challenge(the checked M, SoftwareSigner of the TEST-ONLY key \"recovery\")",
    );
    let response = sign_challenge(&verified, &recovery_signer)
        .unwrap_or_else(|err| panic!("the signature: {err:?}"));
    secrets.add("the signature", &lower_hex(response.signature()));
    assert!(
        response.operation_id() == challenge.operation_id(),
        "the response names another operation"
    );
    assert!(
        verify_response(&recovery_key, &challenge, response.signature()).is_ok(),
        "the signature does not verify with the recovery key"
    );
    t.output(&[
        format!(
            "signed: 64 bytes over M, for operation {}",
            response.operation_id()
        ),
        "verified with the recovery public key (verify_strict) before it is returned".into(),
    ]);

    // 5. The registry verifies.
    t.caption("The registry verifies: the same M signed by another key restores nothing");
    t.command(
        "skyoauth_operator::recovery::sign_challenge(the checked M, SoftwareSigner of the TEST-ONLY key \"rfc8032_test1\")",
    );
    let wrong = sign_challenge(&verified, &wrong_signer)
        .unwrap_or_else(|err| panic!("the other key's signature: {err:?}"));
    secrets.add("another key's signature", &lower_hex(wrong.signature()));
    assert!(
        verify_response(&wrong_key, &challenge, wrong.signature()).is_ok()
            && verify_response(&recovery_key, &challenge, wrong.signature()).is_err(),
        "the other key's signature"
    );
    t.output(&["signed: 64 bytes, valid for that key's own public key, not the enrolled one"]);
    let wrong_restore = line_of(&Request::Restore(response_request(&wrong)));
    let wrong_hex = lower_hex(wrong.signature());
    t.command(command(Op::Restore, "operation_id, signature"));
    let before = ledger(pool).await;
    let reply = socket.send(&wrong_restore).await;
    expect_not_restorable("the restore signed by another key", Op::Restore, &reply);
    let mut lines = vec!["the response signed by \"rfc8032_test1\"".to_owned()];
    lines.extend(wire_lines(
        "request:",
        &wrong_restore,
        &[(wrong_hex.as_str(), SIGNATURE_SHOWN)],
    ));
    lines.extend(wire_lines("reply:", &reply, &[]));
    lines.push(unchanged_line(pool, "the restore signed by another key", &before).await);
    t.output(&lines);

    // 6. Preview.
    t.caption("Preview of the signed response: what its restore would enroll; it grants nothing");
    let response_hex = lower_hex(response.signature());
    let preview = line_of(&Request::Preview(response_request(&response)));
    t.command(command(Op::Preview, "operation_id, signature"));
    let before = ledger(pool).await;
    let reply = socket.send(&preview).await;
    let Reply::Previewed(previewed) = expect_success("the preview", Op::Preview, &reply) else {
        panic!("the preview: another reply");
    };
    assert!(
        (
            &previewed.admin_id,
            &previewed.credential_id,
            &previewed.binding_id
        ) == (&plan.admin_id, &plan.credential_id, &plan.binding_id)
            && previewed.new_recovery_key_epoch == 2
            && previewed.expires_at == challenge.expires_at_micros(),
        "the preview is not the plan's"
    );
    let mut lines = wire_lines(
        "request:",
        &preview,
        &[(response_hex.as_str(), SIGNATURE_SHOWN)],
    );
    lines.extend(wire_lines("reply:", &reply, &[]));
    lines.push(unchanged_line(pool, "the preview", &before).await);
    t.output(&lines);
    t.command("registry::authorize_operator(operator key 2, instance, security_admin)");
    let not_yet = authorized(pool, REPLACEMENT).await;
    assert!(not_yet.is_none(), "the preview enrolled the replacement");
    t.output(&[authorized_line("operator key 2", not_yet.as_ref())]);

    // 7. Restore.
    t.caption("Restore: the replacement is enrolled, the old credential revoked, the recovery key rotated");
    let restore = line_of(&Request::Restore(response_request(&response)));
    t.command(command(Op::Restore, "operation_id, signature"));
    let reply = socket.send(&restore).await;
    let Reply::Restored(restored) = expect_success("the restore", Op::Restore, &reply) else {
        panic!("the restore: another reply");
    };
    assert!(
        (
            &restored.admin_id,
            &restored.credential_id,
            &restored.binding_id
        ) == (&plan.admin_id, &plan.credential_id, &plan.binding_id)
            && restored.recovery_key_epoch == 2
            && restored.recovery_state_revision == 2
            && restored.revoked_credential_count == 1
            && restored.revoked_credential_ids == [first.credential_id.clone()],
        "the restore is not the plan's, or revoked another set"
    );
    let mut lines = wire_lines(
        "request:",
        &restore,
        &[(response_hex.as_str(), SIGNATURE_SHOWN)],
    );
    lines.extend(wire_lines("reply:", &reply, &[]));
    t.output(&lines);

    t.command(
        "registry::authorize_operator(operator key 2, then key 1, instance, security_admin); get_recovery_state()",
    );
    let replacement_operator = authorized(pool, REPLACEMENT)
        .await
        .expect("the replacement authorizes");
    assert!(
        (
            &replacement_operator.admin_id,
            &replacement_operator.credential_id,
            &replacement_operator.binding_id
        ) == (&plan.admin_id, &plan.credential_id, &plan.binding_id),
        "operator key 2 authorizes as another operator than the plan's"
    );
    let old = authorized(pool, FIRST).await;
    assert!(old.is_none(), "operator key 1 still authorizes");
    let state = registry::get_recovery_state(pool).await.unwrap().unwrap();
    assert!(
        state.recovery_key_epoch == 2
            && state.recovery_public_key == rotated_key.as_bytes()
            && state.revision == 2
            && state.bootstrap_closed
            && state.instance_id == INSTANCE_ID,
        "the recovery state after the restore"
    );
    let head = audit_head(pool).await;
    let events = audit_actions(pool).await;
    assert!(
        head == 4 && events == EXPECTED_ACTIONS,
        "the audit chain is not the bootstrap, the issue, the restore and the rotation"
    );
    let mut lines = vec![
        authorized_line("operator key 2", Some(&replacement_operator)),
        authorized_line("operator key 1", old.as_ref()),
        "recovery key: epoch 2, the public key of \"other\" (the plan's); bootstrap still closed"
            .into(),
        format!("audit chain intact, last sequence {}:", count(head)),
    ];
    lines.extend(events.iter().map(|event| format!("  {event}")));
    t.output(&lines);

    // 8. The replay.
    t.caption("The same response a second time, byte for byte: refused, nothing written");
    t.command(command(Op::Restore, "operation_id, signature"));
    let before = ledger(pool).await;
    let replay = line_of(&Request::Restore(response_request(&response)));
    assert!(replay == restore, "the replay is not the same line");
    let reply = socket.send(&replay).await;
    expect_not_restorable("the replayed restore", Op::Restore, &reply);
    let mut lines = vec!["the line of the restore above, byte for byte".to_owned()];
    lines.extend(wire_lines(
        "request:",
        &replay,
        &[(response_hex.as_str(), SIGNATURE_SHOWN)],
    ));
    lines.extend(wire_lines("reply:", &reply, &[]));
    lines.push(unchanged_line(pool, "the replayed restore", &before).await);
    let still = authorized(pool, REPLACEMENT).await;
    assert!(
        still.as_ref() == Some(&replacement_operator),
        "the replay changed who operator key 2 is"
    );
    t.output(&lines);
    t.note("not_restorable is one code for every reason: a bad signature, a consumed, expired or unknown challenge");

    // 9. The status.
    t.caption("Status, asked with the restore's operation ID: the recovery state and the restore it reports");
    let status = line_of(&Request::Status(StatusRequest::reconciling_restore(
        &response_request(&response),
    )));
    t.command(command(
        Op::Status,
        "operation_id, credential_spki, revoked_after",
    ));
    let before = ledger(pool).await;
    let reply = socket.send(&status).await;
    let Reply::Status(reported) = expect_success("the status", Op::Status, &reply) else {
        panic!("the status: another reply");
    };
    let state = registry::get_recovery_state(pool).await.unwrap().unwrap();
    assert!(
        state.recovery_key_epoch == 2
            && state.recovery_public_key == rotated_key.as_bytes()
            && state.revision == 2
            && state.bootstrap_closed
            && state.instance_id == INSTANCE_ID,
        "the recovery state at the status"
    );
    assert!(
        reported.server_time == micros(now)
            && reported.instance_id.as_deref() == Some(INSTANCE_ID)
            && reported.recovery_key_epoch == Some(2)
            && reported.recovery_state_revision == Some(2)
            && reported.recovery_public_key.as_deref() == Some(&rotated_key.as_bytes()[..])
            && (
                reported.instance_id.as_deref(),
                reported.recovery_key_epoch,
                reported.recovery_state_revision,
                reported.recovery_public_key.as_deref(),
            ) == (
                Some(state.instance_id.as_str()),
                Some(state.recovery_key_epoch),
                Some(state.revision),
                Some(&state.recovery_public_key[..]),
            ),
        "the status does not report the recovery state after the restore"
    );
    assert!(
        reported.operation_state == Some(OperationState::Restored)
            && RestoreVerdict::of(&reported) == RestoreVerdict::Committed
            && reported.expires_at == Some(challenge.expires_at_micros())
            && reported.settles_at.is_none()
            && reported.restored_at == Some(micros(now))
            && (
                reported.admin_id.as_ref(),
                reported.credential_id.as_ref(),
                reported.binding_id.as_ref()
            ) == (
                Some(&plan.admin_id),
                Some(&plan.credential_id),
                Some(&plan.binding_id)
            )
            && reported.revoked_credential_count == Some(1)
            && reported.revoked_credential_ids.as_deref()
                == Some(std::slice::from_ref(&first.credential_id)),
        "the status does not report the plan's restore"
    );
    assert!(
        reported.enrolled_state.is_none()
            && reported.enrolled_admin_id.is_none()
            && reported.enrolled_credential_id.is_none()
            && reported.enrolled_trust_anchor_sha256.is_none(),
        "the status reports a credential no request asked for"
    );
    // No signature and no seed in the reply, whatever the transcript's
    // redaction finds.
    let reply_text = std::str::from_utf8(&reply).expect("a UTF-8 reply");
    let mut held = vec![response_hex.clone(), wrong_hex.clone()];
    held.extend([FIRST, REPLACEMENT].map(|seed| lower_hex(&[seed; 32])));
    held.extend(test_key_seeds());
    assert!(
        held.iter()
            .all(|value| !reply_text.contains(value.as_str()))
            && super::redaction::secret_shapes(reply_text, false).is_empty(),
        "the status reply holds a signature, a seed or a secret's shape"
    );
    let mut lines = vec!["the operation ID of the restore above, and no key".to_owned()];
    lines.extend(wire_lines("request:", &status, &[]));
    lines.extend(wire_lines("reply:", &reply, &[]));
    lines.push(unchanged_line(pool, "the status request", &before).await);
    t.output(&lines);
    t.note(
        "status writes nothing: the recovery state (epoch 2, the key of \"other\", revision 2), the restore's\n\
         replacement and the credential it revoked; no signature, no seed",
    );

    socket.stop().await;
    t.caption(
        "Signed offline, verified by the registry: one replacement enrolled, the replay refused",
    );
    t
}

/// The journey on a fresh test database, with the secrets of that run.
async fn run() -> (Transcript, Secrets) {
    let db = TestDb::create().await;
    let pool = db.pool().await;
    let mut secrets = Secrets::for_database(&db);
    let transcript = journey(&pool, &mut secrets).await;
    db.drop([pool]).await;
    (transcript, secrets)
}

/// The journey's transcript passes the format and redaction checks, is
/// written to `SKYOAUTH_DEMO_OUT` when that is set, and equals the
/// committed golden `tests/demo/golden/m1a/m1a-5.jsonl` (or is written as
/// it with `SKYOAUTH_DEMO_BLESS=1`).
#[tokio::test]
async fn the_transcript_matches_its_golden() {
    let (transcript, secrets) = run().await;
    runner::finish(&transcript, &secrets);
}

/// Two runs on two fresh databases give byte-identical transcripts (§6.6).
#[tokio::test]
async fn two_runs_give_byte_identical_transcripts() {
    let (first, first_secrets) = run().await;
    let (second, second_secrets) = run().await;
    runner::assert_identical(&first, &second, &[&first_secrets, &second_secrets]);
}
