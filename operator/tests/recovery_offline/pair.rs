//! The hybrid pair's chain (`pair/` of each artifact; A64: "the offline
//! chain with a pair made by `keygen` and signed with `--key-file`", "a key
//! file of another mode or owner"). The emit job ran the workstation's
//! `skyoauth-operator keygen`, removed its key file there and handed on its
//! public key file (`new-recovery.pub`) and what it printed (`keygen`); a
//! database bootstrapped with the TEST-ONLY pair `a` issued a challenge to
//! rotate to that pair; the sign job signed it with `a`'s key file
//! (`--key-file`), the generated public key file given unchanged
//! (`--new-recovery-key-file`).
//!
//! Expected: `keygen` printed exactly the algorithm and the identity of the
//! public key file it wrote; the challenge names `a` as its recovery key
//! and the generated pair as its new one; the response verifies with `a`'s
//! public key file and restores the plan's replacement at epoch 2 at the
//! carried clock, and a replay is refused (`Consumed`). A key file of `a`
//! of another mode than 0600, or of another owner than the effective user,
//! is refused by `sign` (exit 3, with its own message) before anything is
//! signed: no response is written; `a`'s key file of mode 0600 signs.
//! The generated pair's secret never left the emit job, so no test here
//! signs with it; its public half is what the chain carries.

use std::{
    ffi::OsString,
    fs,
    os::unix::fs::{MetadataExt as _, PermissionsExt as _},
    path::Path,
};

use skyoauth_operator::recovery::{PUBLIC_KEY_FILE_LENGTH, parse_public_key_file};

use super::{
    Chain, Database, PAIR, PAIR_SIGNER, TRUST_ANCHOR, TempDir,
    applied::{assert_refused, assert_restored},
    artifact, identity, operator, pair_files, pair_key,
};

/// The file `name` of the pair's chain in the artifact of `job`.
fn pair_artifact(job: &str, name: &str) -> std::path::PathBuf {
    artifact(job, &format!("{PAIR}{name}"))
}

/// The flags of the workstation's checks of the pair's challenge, with
/// `--now` at `now`: the replacement key is the generated public key file
/// as the chain carried it.
fn expectations(chain: &Chain, now: i64) -> Vec<OsString> {
    [
        "--challenge".into(),
        pair_artifact("emit", "challenge").into_os_string(),
        "--instance-id".into(),
        chain.instance_id.clone().into(),
        "--epoch".into(),
        chain.recovery_key_epoch.to_string().into(),
        "--replacement-identity".into(),
        identity("rfc8032_test1").into(),
        "--trust-anchor".into(),
        TRUST_ANCHOR.into(),
        "--new-recovery-key-file".into(),
        pair_artifact("emit", "new-recovery.pub").into_os_string(),
        "--now".into(),
        now.to_string().into(),
    ]
    .into()
}

/// The identity of the generated pair: the one `keygen` printed, which
/// must be its public key file's.
fn generated_identity() -> String {
    let printed = fs::read_to_string(pair_artifact("emit", "keygen")).unwrap();
    let public = fs::read(pair_artifact("emit", "new-recovery.pub")).unwrap();
    assert_eq!(public.len(), PUBLIC_KEY_FILE_LENGTH, "new-recovery.pub");
    let key = parse_public_key_file(&public).expect("new-recovery.pub is a public key file");
    assert_eq!(
        printed,
        format!(
            "recovery_key_algorithm: mldsa87+p384\nrecovery_key_identity: {}\n",
            key.identity()
        ),
        "keygen printed the algorithm and its public key file's identity, and nothing else"
    );
    key.identity()
}

/// `sign` of the pair's challenge with the key file `key_file` at the
/// sign job's clock, into `out`.
fn sign(chain: &Chain, key_file: &Path, out: &Path) -> super::Run {
    operator(
        &[
            &[
                "sign".into(),
                "--key-file".into(),
                key_file.as_os_str().to_owned(),
                "--out".into(),
                out.as_os_str().to_owned(),
            ],
            &expectations(chain, chain.signed_at)[..],
        ]
        .concat(),
    )
}

#[test]
fn a64_pos_the_offline_chain_with_a_keygen_pair_and_a_key_file_restores() {
    let chain = Chain::read_pair();
    let generated = generated_identity();
    let [_, _, _, signer_identity] = pair_key(PAIR_SIGNER);

    // The workstation's checks pass at the restore's clock too: the
    // challenge rotates from `a` to the pair keygen made.
    let checked = operator(
        &[
            &["verify-challenge".into()],
            &expectations(&chain, chain.applied_at())[..],
        ]
        .concat(),
    )
    .ok("verify-challenge");
    for (name, value) in [
        ("recovery_key_algorithm", "mldsa87+p384"),
        ("recovery_key_identity", signer_identity.as_str()),
        ("new_recovery_key_algorithm", "mldsa87+p384"),
        ("new_recovery_key_identity", generated.as_str()),
        ("replacement_confirmed", "yes"),
    ] {
        assert_eq!(checked.line(name).trim_matches('"'), value, "{checked:?}");
    }

    // The response verifies with `a`'s public key file.
    let dir = TempDir::new();
    let (_, public_file) = pair_files(&dir, PAIR_SIGNER, 0o600);
    let response = pair_artifact("sign", "response");
    let verified = operator(&[
        OsString::from("verify-response"),
        "--challenge".into(),
        pair_artifact("emit", "challenge").into_os_string(),
        "--response".into(),
        response.clone().into_os_string(),
        "--recovery-key-file".into(),
        public_file.into_os_string(),
    ])
    .ok("verify-response");
    assert_eq!(
        verified.line("operation_id"),
        format!("{:?}", chain.operation_id)
    );

    let database = Database::restored_pair("pairpos");
    assert_restored(&chain, &database.restore(&response, chain.applied_at()));
}

#[test]
fn a64_neg_a_replayed_pair_response_is_refused() {
    let chain = Chain::read_pair();
    let response = pair_artifact("sign", "response");
    let database = Database::restored_pair("pairreplay");
    assert_restored(&chain, &database.restore(&response, chain.applied_at()));
    for at in [chain.applied_at(), chain.expires_at - 1] {
        assert_refused(&database.restore(&response, at), "Consumed");
    }
}

#[test]
fn a64_neg_a_key_file_of_another_mode_or_owner_is_refused_before_signing() {
    let chain = Chain::read_pair();
    let dir = TempDir::new();
    let refused = |key_file: &Path, message: &str| {
        let out = dir.path("response");
        let run = sign(&chain, key_file, &out);
        assert_eq!(
            (run.code, run.stdout.as_str(), run.stderr.as_str()),
            (
                3,
                "",
                format!("skyoauth-operator: --key-file: {message}\n").as_str()
            ),
            "{}",
            key_file.display()
        );
        assert!(
            fs::symlink_metadata(&out).is_err(),
            "a refused sign writes no response"
        );
    };

    for mode in [0o644, 0o640, 0o604, 0o660, 0o400, 0o700, 0o000] {
        let mode_dir = TempDir::new();
        let (key_file, _) = pair_files(&mode_dir, PAIR_SIGNER, 0o600);
        // The mode at the creation is reduced by the umask: set it again.
        fs::set_permissions(&key_file, fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(
            fs::metadata(&key_file).unwrap().permissions().mode() & 0o7777,
            mode
        );
        refused(&key_file, "the file's mode is not exactly 0600");
    }

    // Another owner. As root, a copy of the key file is given UID 65534;
    // as another user, a file root owns stands for it (the owner is
    // checked from the file's metadata, before its mode and before it is
    // read).
    let (key_file, _) = pair_files(&dir, PAIR_SIGNER, 0o600);
    let root = fs::metadata(&key_file).unwrap().uid() == 0;
    let foreign = if root {
        let owned_dir = TempDir::new();
        let (owned, _) = pair_files(&owned_dir, PAIR_SIGNER, 0o600);
        std::os::unix::fs::lchown(&owned, Some(65_534), None)
            .unwrap_or_else(|err| panic!("lchown to UID 65534: {err}"));
        (owned, Some(owned_dir))
    } else {
        let passwd = Path::new("/etc/passwd").to_path_buf();
        let metadata = fs::symlink_metadata(&passwd).unwrap();
        assert!(
            metadata.is_file() && metadata.uid() == 0,
            "/etc/passwd: a regular file root owns"
        );
        (passwd, None)
    };
    refused(&foreign.0, "the file is not owned by the effective user");

    // The control: `a`'s key file of mode 0600, owned by the effective
    // user, signs the same challenge.
    let out = dir.path("response");
    let signed = sign(&chain, &key_file, &out).ok("sign");
    assert!(signed.stdout.ends_with("written to --out\n"), "{signed:?}");
    assert!(out.is_file(), "the control's response");
}
