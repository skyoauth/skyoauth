//! The stage of the A32 tests of the hybrid recovery pair
//! (`security::a32_pair`): the TEST-ONLY pairs of
//! `tests/conformance/fixtures/_recovery/recovery_pair.test-key.json`,
//! their key files and public key files, and the built
//! `skyoauth-operator`'s bootstrap, issue, `verify-challenge` and `sign`
//! with either algorithm, on [`super::binary_local_fixture`]'s stage; the
//! signature's halves and its `(r, n - s)` variant; the refusals' exact
//! outputs and the stored recovery state and key history. A helper module
//! with no tests of its own, not a scenario.
//!
//! No secret is made here: the pairs are the file's (their public
//! encodings and identities computed outside the build), the Ed25519 keys
//! the fixture's seeds. A key whose halves come from two of the pairs is
//! written as a public key file only, for an issue, which needs no secret.

use std::{
    ffi::OsString,
    fs,
    io::Write as _,
    os::unix::fs::OpenOptionsExt as _,
    path::{Path, PathBuf},
};

use serde_json::Value;
use skyoauth_operator::{
    identity::public_identity_of_spki,
    local::{BootstrapRequest, CallError, ErrorCode, Op, Reply, ResponseRequest, parse_reply},
    recovery::{PairPublicKey, RecoveryPublicKey, parse_challenge_v2},
};

use super::{
    a22_binary::Run,
    binary_local_fixture::{Bootstrapped, Expect, INSTANCE, Issue, Local, Stage, hex},
    ledger::{assert_unchanged, ledger},
    local_fixture::{call, recovery_key},
};

// ---------------------------------------------------------------------------
// The test keys

/// A pair of `recovery_pair.test-key.json`: its secrets in lowercase
/// hexadecimal, its public key and identity as the file gives them.
pub(super) struct TestPair {
    pub(super) seed: String,
    pub(super) scalar: String,
    pub(super) public: PairPublicKey,
    pub(super) identity: String,
}

/// The pair named `name` (`a` to `d`).
pub(super) fn pair(name: &str) -> TestPair {
    let path = format!(
        "{}/conformance/fixtures/_recovery/recovery_pair.test-key.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let file: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    let key = file["keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|key| key["name"] == name)
        .unwrap_or_else(|| panic!("no pair {name}"));
    let text = |member: &str| key[member].as_str().unwrap().to_owned();
    let public = PairPublicKey::from_hex(&text("public_key")).unwrap();
    assert_eq!(public.identity(), text("identity"), "{name}");
    TestPair {
        seed: text("seed"),
        scalar: text("private_key"),
        public,
        identity: text("identity"),
    }
}

/// The public encoding whose ML-DSA-87 half is `mldsa`'s and whose P-384
/// half is `p384`'s (section 2: version, suite, the 2592-byte half with its
/// length, then the 97-byte point with its length).
pub(super) fn spliced(mldsa: &PairPublicKey, p384: &PairPublicKey) -> PairPublicKey {
    const P384_FIELD_AT: usize = 4 + 2592;
    let mut bytes = mldsa.as_bytes()[..P384_FIELD_AT].to_vec();
    bytes.extend_from_slice(&p384.as_bytes()[P384_FIELD_AT..]);
    PairPublicKey::from_bytes(&bytes).unwrap()
}

/// A recovery public key as a flag gives it: an Ed25519 key as HEX, a pair
/// in a public key file.
#[derive(Clone, Copy)]
pub(super) enum Key<'a> {
    Ed25519([u8; 32]),
    Pair(&'a PairPublicKey),
}

impl Key<'_> {
    pub(super) fn transported(self) -> RecoveryPublicKey {
        match self {
            Self::Ed25519(seed) => recovery_key(seed),
            Self::Pair(key) => RecoveryPublicKey::from_pair(key),
        }
    }
}

/// The signing key `sign` reads: a seed file or a pair's key file.
#[derive(Clone, Copy)]
pub(super) enum Signer<'a> {
    Seed([u8; 32]),
    Pair(&'a TestPair),
}

/// The group order `n` of P-384, big-endian.
pub(super) const P384_N: [u8; 48] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xc7, 0x63, 0x4d, 0x81, 0xf4, 0x37, 0x2d, 0xdf,
    0x58, 0x1a, 0x0d, 0xb2, 0x48, 0xb0, 0xa7, 0x7a, 0xec, 0xec, 0x19, 0x6a, 0xcc, 0xc5, 0x29, 0x73,
];

/// Where the ML-DSA-87 signature starts in the pair signature, and where
/// P-384's `r` and `s` start (section 4, "The encoding": 4729 bytes).
pub(super) const MLDSA_AT: usize = 4;
pub(super) const R_AT: usize = 4633;
pub(super) const S_AT: usize = R_AT + 48;
pub(super) const PAIR_SIGNATURE: usize = S_AT + 48;

/// `signature` with its P-384 `s` replaced by `n - s`.
pub(super) fn malleated(signature: &[u8]) -> Vec<u8> {
    assert_eq!(signature.len(), PAIR_SIGNATURE);
    let mut out = signature.to_vec();
    let mut borrow = 0_i16;
    for i in (0..48).rev() {
        let mut digit = i16::from(P384_N[i]) - i16::from(signature[S_AT + i]) - borrow;
        borrow = i16::from(digit < 0);
        if digit < 0 {
            digit += 256;
        }
        out[S_AT + i] = u8::try_from(digit).unwrap();
    }
    assert_eq!(borrow, 0, "s < n");
    assert_ne!(out, signature);
    out
}

pub(super) fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

// ---------------------------------------------------------------------------
// The workstation's steps

/// An issued challenge and the flag of its new key, which `verify-challenge`
/// and `sign` are given.
pub(super) struct Flow {
    pub(super) issue: Issue,
    pub(super) new_key: Vec<OsString>,
}

/// The key file of `pair` (section 1), a new file of mode 0600.
pub(super) fn key_file(local: &Local, pair: &TestPair) -> PathBuf {
    let path = local.fresh("key");
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .unwrap();
    let text = format!(
        "skyoauth-recovery-key-v1 mldsa87+p384\n{}\n{}\n",
        pair.seed, pair.scalar
    );
    assert_eq!(text.len(), 200);
    file.write_all(text.as_bytes()).unwrap();
    path
}

/// The public key file of `key` (section 1).
pub(super) fn public_file(local: &Local, key: &PairPublicKey) -> PathBuf {
    local.file(
        format!(
            "skyoauth-recovery-public-key-v1 mldsa87+p384\n{}\n",
            key.to_hex()
        )
        .as_bytes(),
    )
}

/// The flag of `key` as a new recovery key.
pub(super) fn new_key_flags(stage: &Stage, key: Key<'_>) -> Vec<OsString> {
    match key {
        Key::Ed25519(seed) => vec![
            "--new-recovery-key".into(),
            recovery_key(seed).to_hex().into(),
        ],
        Key::Pair(key) => vec![
            "--new-recovery-key-file".into(),
            public_file(&stage.local, key).into(),
        ],
    }
}

/// The bootstrap of [`INSTANCE`] with [`super::binary_local_fixture::BOOT_LEAF`]'s
/// key and the recovery `key`, through the binary (`--recovery-key-file`
/// for a pair): exit 0, its IDs printed.
pub(super) async fn bootstrap(stage: &Stage, key: Key<'_>) -> (BootstrapRequest, Bootstrapped) {
    let request = BootstrapRequest {
        recovery_public_key: key.transported(),
        ..stage.first_bootstrap()
    };
    let mut flags = stage.local.bootstrap_flags(&request);
    if let Key::Pair(pair) = key {
        flags.truncate(flags.len() - 2);
        flags.extend([
            "--recovery-key-file".into(),
            public_file(&stage.local, pair).into(),
        ]);
    }
    let run = stage.local.online("bootstrap", stage.server.path(), flags);
    let ids = Bootstrapped::of(&run.stdout);
    assert_eq!(
        run,
        Run {
            code: 0,
            stdout: ids.printed(INSTANCE),
            stderr: String::new(),
        }
    );
    (request, ids)
}

/// The arguments of `issue-challenge` for the replacement `spki` under
/// `anchor` and the new recovery key `new_key`, to `out`.
pub(super) fn issue_arguments(
    stage: &Stage,
    spki: &[u8],
    anchor: &str,
    new_key: &[OsString],
    out: &Path,
) -> Vec<OsString> {
    let mut arguments: Vec<OsString> = vec![
        "--credential-spki".into(),
        stage.local.file(spki).into(),
        "--trust-anchor".into(),
        anchor.into(),
    ];
    arguments.extend(new_key.iter().cloned());
    arguments.extend(["--out".into(), out.into()]);
    arguments
}

/// Issues a challenge through the binary for `spki` under `anchor`,
/// rotating to `new_key`, and checks it with `verify-challenge` against the
/// instance at `epoch`, whose recovery key is `current`: exit 0, the
/// algorithms and identities of both keys printed, the replacement
/// confirmed.
pub(super) fn issue(
    stage: &Stage,
    spki: &[u8],
    anchor: &str,
    current: Key<'_>,
    new_key: Key<'_>,
    epoch: i64,
) -> Flow {
    let flags = new_key_flags(stage, new_key);
    let out = stage.local.fresh("challenge");
    let run = stage.local.online(
        "issue-challenge",
        stage.server.path(),
        issue_arguments(stage, spki, anchor, &flags, &out),
    );
    assert_eq!((run.code, run.stderr.as_str()), (0, ""), "{run:?}");
    let issued = match parse_reply(Op::IssueChallenge, &fs::read(&out).unwrap()) {
        Ok(Reply::Issued(issued)) => issued,
        other => panic!("--out is not an issue_challenge reply: {other:?}: {run:?}"),
    };
    let challenge = parse_challenge_v2(&issued.challenge).unwrap();
    let identity = public_identity_of_spki(spki).unwrap();
    let new_hex = new_key.transported().to_hex();
    let flow = Flow {
        issue: Issue {
            file: out,
            issued,
            challenge,
            expect: Expect {
                epoch,
                identity,
                anchor: anchor.into(),
                new_key: new_hex,
                now: stage.now_micros(),
            },
        },
        new_key: flags,
    };
    let mut arguments: Vec<OsString> = vec![
        "verify-challenge".into(),
        "--challenge".into(),
        flow.issue.file.clone().into(),
    ];
    arguments.extend(expectations(&flow));
    let run = stage.local.run(arguments);
    assert_eq!((run.code, run.stderr.as_str()), (0, ""), "{run:?}");
    for (member, key) in [("recovery_key", current), ("new_recovery_key", new_key)] {
        let key = key.transported();
        assert!(
            run.stdout.contains(&format!(
                "\n{member}_algorithm: {}\n{member}_identity: {}\n",
                key.algorithm().name(),
                key.identity()
            )),
            "{member}: {run:?}"
        );
    }
    assert!(
        run.stdout.ends_with(
            "replacement_confirmed: yes\nresult: ok; every check passed, the replacement is \
             confirmed\n"
        ),
        "{run:?}"
    );
    flow
}

/// The expectation flags of `flow`, `--new-recovery-key` or
/// `--new-recovery-key-file` as it was issued.
pub(super) fn expectations(flow: &Flow) -> Vec<OsString> {
    let expect = &flow.issue.expect;
    let mut flags: Vec<OsString> = vec![
        "--instance-id".into(),
        INSTANCE.into(),
        "--epoch".into(),
        expect.epoch.to_string().into(),
        "--replacement-identity".into(),
        expect.identity.clone().into(),
        "--trust-anchor".into(),
        expect.anchor.clone().into(),
    ];
    flags.extend(flow.new_key.iter().cloned());
    flags.extend(["--now".into(), expect.now.to_string().into()]);
    flags
}

/// `sign` of `flow` with `signer` through the binary, to `out`.
pub(super) fn sign_run(stage: &Stage, flow: &Flow, signer: Signer<'_>, out: &Path) -> Run {
    let signer: [OsString; 2] = match signer {
        Signer::Seed(seed) => ["--seed-file".into(), stage.local.seed_file(seed).into()],
        Signer::Pair(pair) => ["--key-file".into(), key_file(&stage.local, pair).into()],
    };
    let mut arguments: Vec<OsString> = vec![
        "sign".into(),
        "--challenge".into(),
        flow.issue.file.clone().into(),
    ];
    arguments.extend(signer);
    arguments.extend(["--out".into(), out.into()]);
    arguments.extend(expectations(flow));
    stage.local.run(arguments)
}

/// `sign` of `flow` with `signer` through the binary: exit 0, the response
/// file.
pub(super) fn sign(stage: &Stage, flow: &Flow, signer: Signer<'_>) -> PathBuf {
    let out = stage.local.fresh("response");
    assert_eq!(
        sign_run(stage, flow, signer, &out),
        Run {
            code: 0,
            stdout: format!(
                "clock: --now {}\noperation_id: \"{}\"\nreplacement_confirmed: yes\nresult: ok; \
                 the challenge is signed, the response artifact is written to --out\n",
                flow.issue.expect.now, flow.issue.issued.operation_id
            ),
            stderr: String::new(),
        }
    );
    out
}

/// The signature of the response file at `path`.
pub(super) fn signature_of(path: &Path) -> Vec<u8> {
    let artifact: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    unhex(artifact["signature"].as_str().unwrap())
}

/// A response file for `flow` carrying `signature`, in the artifact's form.
pub(super) fn response_with(stage: &Stage, flow: &Flow, signature: &[u8]) -> PathBuf {
    let path = stage.local.fresh("forged-response");
    fs::write(
        &path,
        format!(
            "{{\"operation_id\":\"{}\",\"signature\":\"{}\"}}\n",
            flow.issue.issued.operation_id,
            hex(signature)
        ),
    )
    .unwrap();
    path
}

/// `signature` for `flow` sent by the library's client: the preview and
/// the restore are each `not_restorable`, and neither writes anything.
pub(super) async fn assert_client_not_restorable(
    stage: &Stage,
    flow: &Flow,
    signature: &[u8],
    what: &str,
) {
    let before = ledger(&stage.pool).await;
    let request = ResponseRequest {
        operation_id: flow.issue.issued.operation_id.clone(),
        signature: signature.to_vec(),
    };
    let client = stage.server.client();
    let refused = Err(CallError::Refused(ErrorCode::NotRestorable));
    assert_eq!(
        call(|| client.preview(&request)).map(|_| ()),
        refused,
        "{what}: preview"
    );
    assert_eq!(
        call(|| client.restore(&request)).map(|_| ()),
        refused,
        "{what}: restore"
    );
    assert_unchanged(what, &before, &ledger(&stage.pool).await);
}

/// `preview` and `restore` of a response whose signature is `signature`
/// are each refused by the binary before anything is sent, `refused
/// (Length)` (section 5: it sends the lengths this build signs, 64 and 4729
/// bytes); the service refuses the same signature from the library's client.
pub(super) async fn assert_wrong_length(stage: &Stage, flow: &Flow, signature: &[u8], what: &str) {
    let path = response_with(stage, flow, signature);
    let before = ledger(&stage.pool).await;
    for command in ["preview", "restore"] {
        let run = stage.local.online(
            command,
            stage.server.path(),
            vec!["--response".into(), path.clone().into()],
        );
        assert_eq!(
            run,
            Run {
                code: 1,
                stdout: String::new(),
                stderr: "skyoauth-operator: refused (Length): the signature is not 64 bytes \
                         (Ed25519) or 4729 bytes (the pair)\n"
                    .into(),
            },
            "{what}: {command}"
        );
    }
    assert_unchanged(what, &before, &ledger(&stage.pool).await);
    assert_client_not_restorable(stage, flow, signature, what).await;
}

/// An `issue-challenge` of `spki` under `anchor` rotating to `new_key`
/// through the binary is refused with `code`: exit 1, the library's text
/// (with the retry hint of a `conflict`), `--out` left empty; nothing is
/// written.
pub(super) async fn assert_issue_refused(
    stage: &Stage,
    spki: &[u8],
    anchor: &str,
    new_key: Key<'_>,
    code: ErrorCode,
    what: &str,
) {
    let flags = new_key_flags(stage, new_key);
    let out = stage.local.fresh("challenge");
    let before = ledger(&stage.pool).await;
    let run = stage.local.online(
        "issue-challenge",
        stage.server.path(),
        issue_arguments(stage, spki, anchor, &flags, &out),
    );
    let hint = if code == ErrorCode::Conflict {
        "; if a restore of an earlier challenge for this replacement key may have committed, run \
         status --reconcile restore on the original response"
    } else {
        ""
    };
    assert_eq!(
        run,
        Run {
            code: 1,
            stdout: String::new(),
            stderr: format!(
                "skyoauth-operator: refused ({}): {}{hint}\n--out was created and is left \
                 empty: remove it\n",
                code.as_str(),
                CallError::Refused(code)
            ),
        },
        "{what}"
    );
    assert_eq!(fs::read(&out).unwrap(), b"", "{what}");
    assert_unchanged(what, &before, &ledger(&stage.pool).await);
}

/// The stored recovery state and history: the current key is `key` of
/// `identity` at `epoch`, and the history holds `history` (algorithm and
/// identity by epoch, from 1).
pub(super) async fn assert_recovery_key(
    stage: &Stage,
    key: Key<'_>,
    identity: &str,
    epoch: i64,
    history: &[(&str, &str)],
) {
    let key = key.transported();
    let state = skyoauth_service::persistence::registry::get_recovery_state(&stage.pool)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (
            state.recovery_key_algorithm.as_str(),
            &state.recovery_public_key[..],
            state.recovery_key_identity.as_str(),
            state.recovery_key_epoch,
        ),
        (key.algorithm().name(), key.as_bytes(), identity, epoch)
    );
    let status = stage.state();
    assert_eq!(
        (
            status.recovery_key_algorithm.as_deref(),
            status.recovery_key_identity.as_deref(),
            status.recovery_key_epoch,
        ),
        (Some(key.algorithm().name()), Some(identity), Some(epoch))
    );
    let rows: Vec<(i64, String, String)> = sqlx::query_as(
        "SELECT epoch, recovery_key_algorithm, recovery_key_identity \
         FROM recovery_key_history ORDER BY epoch",
    )
    .fetch_all(&stage.pool)
    .await
    .unwrap();
    let expected: Vec<(i64, String, String)> = (1..)
        .zip(history)
        .map(|(epoch, (algorithm, identity))| {
            (epoch, (*algorithm).to_owned(), (*identity).to_owned())
        })
        .collect();
    assert_eq!(rows, expected);
}

pub(super) const PAIR: &str = "mldsa87+p384";
pub(super) const ED25519: &str = "ed25519";
