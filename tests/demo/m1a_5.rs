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
//! `skyoauth-operator` tests (`operator/tests/challenge`) cover; A64's
//! partial tests are `security::a64_hermetic`, the operator target's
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
//!   write. `sign` reads the committed TEST-ONLY recovery key `recovery`
//!   (`tests/conformance/fixtures/_recovery/recovery.test-key.json`) from a
//!   seed file of mode 0600; a second test key of that file,
//!   `rfc8032_test1`, signs the same challenge for the response the
//!   registry refuses. `--now` is the transport's [`T0`].
//!
//! The operators are TLS fixture keys, so the admin listener (mutual TLS)
//! shows who is an operator: `remote status`.
//!
//! The steps, on the served installation (a fresh database, the startup
//! mirror, the socket and the listener):
//!
//! 1. `bootstrap`: the first `security_admin` and the recovery key, epoch
//!    1; `remote status` answers its key and refuses the replacement's
//!    (`unauthenticated`);
//! 2. `issue-challenge` for the replacement, rotating to the test key
//!    `other`: `M` goes to `--out` only, and expires 300 seconds after the
//!    issue (the transport's default TTL);
//! 3. `verify-challenge` accepts `M` and confirms the replacement; the same
//!    command with another instance ID, and with `--now` at the expiry,
//!    refuses it;
//! 4. `sign` with each of the two keys; `verify-response` with the enrolled
//!    recovery public key accepts the first response and refuses the other;
//! 5. `preview` of the first response: the plan, epoch 2; nothing written,
//!    the replacement still unauthenticated;
//! 6. `restore` of the other key's response: `not_restorable`, nothing
//!    written (it differs from the previewed one in its signature only);
//! 7. `restore` of the previewed response: the replacement enrolled, the
//!    bootstrap credential revoked, epoch 2; `remote status` answers the
//!    replacement's key and refuses the old one; the recovery state and the
//!    audit events (the bootstrap, the issue, the restore, the rotation)
//!    are read back;
//! 8. the same `restore` again: `not_restorable`, nothing written;
//! 9. `status --reconcile restore` with the response: `committed`, the
//!    recovery state the registry holds and the one revoked credential;
//!    nothing written.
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
//! registry's, or if the workstation accepts another instance, an expired
//! challenge or another key's signature.
//!
//! It does not show the consumed-challenge check: the refusal of the
//! replayed `restore` is `not_restorable`, the one code of every reason, so
//! a service that dropped that check alone gives the same reply at the
//! wire (the mutant survives here by design); the A32 test
//! `a32_neg_a_replayed_recovery_is_refused` is what catches it.
//!
//! Redaction: the binary prints neither `M`, a signature nor a seed. The
//! seeds of the committed test keys are refused in the transcript by
//! `Secrets::for_database`; `M` and the two signatures, read back from the
//! files, are registered here ([`Secrets::add`]), so a slip of any of them
//! into the transcript fails the run. Neither output of `issue-challenge`,
//! or of a later socket or offline command, holds a value held by then, `M`
//! and a run's own signature included ([`Held::check`]). No record holds a path or a time of the machine: the
//! times are the fixed clock's ([`T0`]).
//!
//! Every ID comes from seeded generators, so two runs give the same
//! transcript, the random `instance_id` shown as `ID`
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

use skyoauth_operator::{
    local::{Op, Reply, parse_reply},
    recovery::parse_challenge,
};
use skyoauth_service::persistence::{
    PgPool,
    registry::{self, AdminRole, AuthorizedOperator, OperatorRequest, OperatorScope},
};

use super::helpers::unchanged_line;
use super::installation::{Installation, SECURITY_ADMIN, hex, shown};
use super::redaction::Secrets;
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
/// The committed TEST-ONLY recovery keys ([`test_key`]): the bootstrap
/// key, the key a restore rotates to, and the key that signs the response
/// the registry refuses.
const RECOVERY: &str = "recovery";
const ROTATED: &str = "other";
const WRONG_SIGNER: &str = "rfc8032_test1";
/// The transport's default challenge TTL, in microseconds
/// (`Settings::challenge_ttl`).
const TTL_MICROS: i64 = 300_000_000;
/// The longest line of an error output shown before it is broken.
const WIDTH: usize = 100;

/// A committed TEST-ONLY key of `recovery.test-key.json`: its seed and its
/// public key, both in lowercase hexadecimal.
struct TestKey {
    seed: String,
    public: String,
}

fn test_key(name: &str) -> TestKey {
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
    let member = |member: &str| key[member].as_str().unwrap().to_ascii_lowercase();
    TestKey {
        seed: member("seed"),
        public: member("public_key"),
    }
}

/// The values no output of a run may hold: the test keys' seeds, `M` and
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

// ---------------------------------------------------------------------------
// The journey

/// Runs the journey on `installation`, a fresh one, and returns its
/// transcript and the values it may not show. Panics on any outcome the
/// journey does not expect.
#[allow(clippy::too_many_lines)]
async fn journey(installation: &mut Installation) -> (Transcript, Held) {
    let recovery = test_key(RECOVERY);
    let rotated = test_key(ROTATED);
    let wrong = test_key(WRONG_SIGNER);
    let mut held = Held(
        [&recovery, &rotated, &wrong]
            .map(|key| ("a test key's seed", key.seed.clone()))
            .to_vec(),
    );
    let now = i64::try_from(T0.as_micros()).unwrap();
    let now_text = now.to_string();

    let mut t = Transcript::new(&JOURNEY);
    t.caption(
        "Recovery: an instance-bound challenge, signed offline, verified by the registry; a replay refused",
    );
    t.note(
        "operator: the built skyoauth-operator. Its commands are shown shortened, without their connection\n\
         flags: --socket and --service-uid on the service's host, the mutual TLS flags of `remote`.\n\
         The workstation's commands are offline. No seed, challenge or signature is shown.",
    );
    let instance_id = installation.start().await;
    t.note("instance_id: a new UUIDv7, random, so shown as ID below");
    let anchor = CLIENT_CA_REF;
    let replacement = installation.identity(REPLACEMENT);
    let replacement_key = installation.key_file(REPLACEMENT);

    // 1. Bootstrap.
    t.caption(
        "The deployment operator bootstraps the instance: one security_admin and the recovery key",
    );
    t.note("The recovery key is the public key of the committed TEST-ONLY key \"recovery\"");
    t.command(format!(
        "operator bootstrap --instance-id ID --credential-spki admin.der --trust-anchor {anchor} --recovery-key HEX"
    ));
    let first = installation.bootstrap().await;
    t.output(&shown(first.printed.lines(), &instance_id));
    let state = installation.recovery_state().await.unwrap();
    assert_eq!(hex(&state.recovery_public_key), recovery.public);
    let operator = authorized(installation.pool(), &installation.identity(SECURITY_ADMIN))
        .await
        .expect("the bootstrapped key authorizes");
    assert!(
        (
            &operator.admin_id,
            &operator.credential_id,
            &operator.binding_id
        ) == (&first.admin, &first.credential, &first.binding),
        "the bootstrapped key authorizes as another operator than the reply's"
    );
    t.command("operator remote status, as the bootstrapped key, then as the replacement's key");
    t.output(&[
        authenticated(installation, "the bootstrapped key", SECURITY_ADMIN),
        unauthenticated(installation, "the replacement's key", REPLACEMENT),
    ]);

    // 2. The challenge.
    t.caption(
        "The first key is lost: the service issues a challenge for a replacement, bound to this instance",
    );
    t.command("operator issue-challenge --credential-spki replacement.der --trust-anchor REF --new-recovery-key HEX --out challenge");
    let challenge_file = installation.file_path("challenge");
    let pool = installation.pool().clone();
    let bootstrapped_head = audit_head(&pool).await;
    let run = installation.local_run(
        "issue-challenge",
        &[
            "--credential-spki",
            &replacement_key,
            "--trust-anchor",
            anchor,
            "--new-recovery-key",
            &rotated.public,
            "--out",
            &challenge_file,
        ],
    );
    let line = fs::read(&challenge_file).unwrap();
    let Ok(Reply::Issued(issued)) = parse_reply(Op::IssueChallenge, &line) else {
        panic!("--out is not an issue_challenge reply");
    };
    held.0.push(("M", hex(&issued.challenge)));
    let printed = succeeded("issue-challenge", held.check(run));
    let challenge = parse_challenge(&issued.challenge)
        .unwrap_or_else(|err| panic!("the issued M does not parse: {err:?}"));
    let plan = challenge.plan().clone();
    assert!(
        challenge.operation_id() == issued.operation_id
            && challenge.expected_revision() == issued.expected_revision
            && challenge.expires_at_micros() == issued.expires_at
            && challenge.expires_at_micros() == now + TTL_MICROS,
        "M does not hold the reply's operation, revision and expiry, one default TTL on"
    );
    assert!(
        plan.instance_id == instance_id
            && plan.recovery_key_epoch == 1
            && plan.public_identity == replacement
            && plan.trust_anchor_ref == anchor
            && plan.new_recovery_public_key.to_hex() == rotated.public,
        "the plan is not the one requested"
    );
    assert!(
        plan.admin_id != first.admin
            && plan.credential_id != first.credential
            && plan.binding_id != first.binding,
        "the plan reuses the first operator's IDs"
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

    // 3. The workstation's check.
    t.caption(
        "On the workstation, offline: the challenge is checked against what the operator approves",
    );
    let verify = |instance: &str, now: &str| {
        installation.offline(&[
            "verify-challenge",
            "--challenge",
            &challenge_file,
            "--instance-id",
            instance,
            "--epoch",
            "1",
            "--replacement-identity",
            &replacement,
            "--trust-anchor",
            anchor,
            "--new-recovery-key",
            &rotated.public,
            "--now",
            now,
        ])
    };
    t.command(
        "operator verify-challenge --challenge challenge --instance-id ID --epoch 1 [the plan's values] --now T",
    );
    t.note(format!(
        "[the plan's values]: --replacement-identity, --trust-anchor, --new-recovery-key; T: {now_text}"
    ));
    let printed = succeeded(
        "verify-challenge",
        held.check(verify(&instance_id, &now_text)),
    );
    assert!(
        printed.ends_with(
            "replacement_confirmed: yes\nresult: ok; every check passed, the replacement is \
             confirmed\n"
        ),
        "{printed}"
    );
    t.output(&shown(printed.lines(), &instance_id));
    for (what, command, instance, at, code) in [
        (
            "another instance",
            "the same, with --instance-id of another instance".to_owned(),
            OTHER_INSTANCE_ID,
            now_text.as_str(),
            "OtherInstance",
        ),
        (
            "the expiry",
            format!("the same, with --now {expires} (expires_at)"),
            instance_id.as_str(),
            expires.as_str(),
            "Expired",
        ),
    ] {
        t.command(format!("operator verify-challenge: {command}"));
        let run = held.check(verify(instance, at));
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
        "The recovery key signs on the workstation: its seed and the signature stay in files",
    );
    let mut sign = |key: &TestKey, name: &str| {
        let seed_file = installation.seed_file(&format!("{name}.seed"), &key.seed);
        let out = installation.file_path(name);
        let run = installation.offline(&[
            "sign",
            "--challenge",
            &challenge_file,
            "--seed-file",
            &seed_file,
            "--out",
            &out,
            "--instance-id",
            &instance_id,
            "--epoch",
            "1",
            "--replacement-identity",
            &replacement,
            "--trust-anchor",
            anchor,
            "--new-recovery-key",
            &rotated.public,
            "--now",
            &now_text,
        ]);
        let (operation_id, signature) = response(&out);
        assert_eq!(operation_id, issued.operation_id, "{name}");
        held.0.push(("a signature", signature.clone()));
        let printed = succeeded("sign", held.check(run));
        (out, signature, printed)
    };
    t.command("operator sign --challenge challenge --seed-file SEED --out response (the same checks' flags)");
    t.note("SEED holds the TEST-ONLY key \"recovery\"");
    let (response_file, signature, printed) = sign(&recovery, "response");
    t.output(&printed.lines().collect::<Vec<_>>());
    t.command("operator sign ... --seed-file OTHER-SEED --out other-response");
    t.note("OTHER-SEED holds the TEST-ONLY key \"rfc8032_test1\", which is not enrolled");
    let (other_file, other_signature, printed) = sign(&wrong, "other-response");
    assert_ne!(signature, other_signature, "the two keys' signatures");
    t.output(&printed.lines().collect::<Vec<_>>());
    let verify = |file: &str, key: &str| {
        installation.offline(&[
            "verify-response",
            "--challenge",
            &challenge_file,
            "--response",
            file,
            "--key",
            key,
        ])
    };
    t.command("operator verify-response --challenge challenge --response response --key HEX (of \"recovery\")");
    let printed = succeeded(
        "verify-response",
        held.check(verify(&response_file, &recovery.public)),
    );
    t.output(&printed.lines().collect::<Vec<_>>());
    t.command("operator verify-response: the same, with --response other-response");
    let stderr = refused(
        "the other key's response",
        held.check(verify(&other_file, &recovery.public)),
        "NotVerified",
    );
    t.output(&error_lines(&stderr));
    // The other response is a signature of the same challenge, not damage.
    succeeded(
        "verify-response with the other key",
        held.check(verify(&other_file, &wrong.public)),
    );

    // 5. Preview.
    t.caption("Preview of the signed response: what its restore would enroll; it grants nothing");
    t.command("operator preview --response response");
    let before = ledger(&pool).await;
    let printed = succeeded(
        "preview",
        held.check(installation.local_run("preview", &["--response", &response_file])),
    );
    assert_members(
        "preview",
        &printed,
        &[
            ("admin_id", &plan.admin_id),
            ("credential_id", &plan.credential_id),
            ("binding_id", &plan.binding_id),
            ("new_recovery_key_epoch", "2"),
            ("expires_at", &expires),
        ],
    );
    let mut lines: Vec<String> = printed.lines().map(str::to_owned).collect();
    lines.push(unchanged_line(&pool, "the preview", &before).await);
    t.output(&lines);
    t.command("operator remote status, as the replacement's key");
    t.output(&[unauthenticated(
        installation,
        "the replacement's key",
        REPLACEMENT,
    )]);

    // 6. The registry verifies.
    t.caption("The registry verifies: the same challenge signed by another key restores nothing");
    t.command("operator restore --response other-response");
    let before = ledger(&pool).await;
    let stderr = refused(
        "the restore signed by another key",
        held.check(installation.local_run("restore", &["--response", &other_file])),
        "not_restorable",
    );
    let mut lines = error_lines(&stderr);
    lines.push(unchanged_line(&pool, "the restore signed by another key", &before).await);
    t.output(&lines);

    // 7. Restore.
    t.caption("Restore: the replacement is enrolled, the old credential revoked, the recovery key rotated");
    t.command("operator restore --response response");
    let printed = succeeded(
        "restore",
        held.check(installation.local_run("restore", &["--response", &response_file])),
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
            ("revoked_credential_id", &first.credential),
            ("revoked_credential_ids_complete", "yes"),
            ("recovery_key_epoch", "2"),
            ("recovery_state_revision", "2"),
        ],
    );
    t.output(&printed.lines().collect::<Vec<_>>());

    t.command("operator remote status, as the replacement's key, then as the old key");
    let lines = [
        authenticated(installation, "the replacement's key", REPLACEMENT),
        unauthenticated(installation, "the old key", SECURITY_ADMIN),
    ];
    t.output(&lines);
    let operator = authorized(&pool, &replacement)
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
    let old = installation.identity(SECURITY_ADMIN);
    assert!(
        authorized(&pool, &old).await.is_none(),
        "the old key still authorizes"
    );

    t.command("registry::get_recovery_state(); the audit events since the bootstrap");
    let state = installation.recovery_state().await.unwrap();
    assert!(
        state.recovery_key_epoch == 2
            && hex(&state.recovery_public_key) == rotated.public
            && state.revision == 2
            && state.bootstrap_closed
            && state.instance_id == instance_id,
        "the recovery state after the restore"
    );
    let events = installation.events_after(bootstrapped_head).await;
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
    let head = audit_head(&pool).await;
    assert_eq!(head, bootstrapped_head + 3);
    let mut lines = vec![
        "recovery key: epoch 2, the public key of \"other\" (the plan's); bootstrap still closed"
            .to_owned(),
        format!("audit chain's last sequence {}:", count(head)),
    ];
    lines.extend(
        actions
            .iter()
            .map(|(action, outcome)| format!("  {action}, {outcome}")),
    );
    t.output(&lines);

    // 8. The replay.
    t.caption("The same response a second time: refused, nothing written");
    t.command("operator restore --response response");
    let before = ledger(&pool).await;
    let stderr = refused(
        "the replayed restore",
        held.check(installation.local_run("restore", &["--response", &response_file])),
        "not_restorable",
    );
    let mut lines = error_lines(&stderr);
    lines.push(unchanged_line(&pool, "the replayed restore", &before).await);
    t.output(&lines);
    t.command("operator remote status, as the replacement's key");
    t.output(&[authenticated(
        installation,
        "the replacement's key",
        REPLACEMENT,
    )]);
    t.note("not_restorable is one code for every reason: a bad signature, a consumed, expired or unknown challenge");

    // 9. The status.
    t.caption(
        "Status, reconciling the restore: the recovery state and the restore the service reports",
    );
    t.command("operator status --reconcile restore --response response");
    let before = ledger(&pool).await;
    let printed = succeeded(
        "status",
        held.check(installation.local_run(
            "status",
            &["--reconcile", "restore", "--response", &response_file],
        )),
    );
    assert_members(
        "status",
        &printed,
        &[
            ("server_time", &now_text),
            ("instance_id", &instance_id),
            ("recovery_key_epoch", "2"),
            ("recovery_state_revision", "2"),
            ("recovery_public_key", &rotated.public),
            ("operation_state", "restored"),
            ("expires_at", &expires),
            ("settles_at", "null"),
            ("restored_at", &now_text),
            ("admin_id", &plan.admin_id),
            ("credential_id", &plan.credential_id),
            ("binding_id", &plan.binding_id),
            ("revoked_credential_count", "1"),
            ("revoked_credential_ids", "1"),
            ("revoked_credential_id", &first.credential),
            ("enrolled_state", "null"),
            ("enrolled_admin_id", "null"),
            ("enrolled_credential_id", "null"),
            ("enrolled_trust_anchor_sha256", "null"),
            ("verdict", "committed"),
        ],
    );
    assert!(
        super::redaction::secret_shapes(&printed, false).is_empty(),
        "the status output holds a secret's shape"
    );
    let mut lines = shown(printed.lines(), &instance_id);
    lines.push(unchanged_line(&pool, "the status request", &before).await);
    t.output(&lines);

    t.caption(
        "Signed offline, verified by the registry: one replacement enrolled, the replay refused",
    );
    (t, held)
}

/// The journey on a fresh installation, with the secrets of that run.
async fn run() -> (Transcript, Secrets) {
    let mut installation = Installation::new().await;
    let (transcript, held) = journey(&mut installation).await;
    let mut secrets = installation.finish().await;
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
