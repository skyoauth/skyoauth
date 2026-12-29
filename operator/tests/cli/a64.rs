//! A64 on the `operator` job's leg (ubuntu; macOS and Windows deferred):
//! the workstation's software key file and the bytes the operator sends.
//! **Evidence for A64's M1a stage**, which is `implemented`; the chain's own
//! tests are the `recovery_offline` target's.
//!
//! Expected (A64: "offline recovery", "key export into the pod",
//! "wrong-instance challenge"; layout §5 Q6: "per-OS transport and
//! keystore tests"):
//!
//! - a challenge is signed with the recovery key of a seed file of mode
//!   0600 (`sign`), and the response verifies with that key's public half
//!   (`verify-response`, the service's check), not with another key's;
//! - a seed file others may read, or a symbolic link to a good one, is
//!   refused before anything is signed (exit 3), and no response is
//!   written: this leg's keystore is the file and its mode;
//! - a challenge for another instance is refused by `verify-challenge` and
//!   by `sign` (exit 1), and no response is written;
//! - what the operator sends carries public key material only: the
//!   deployment-local requests (`bootstrap`, `issue-challenge`, `restore`,
//!   to a fake service on a Unix socket) and a remote enrollment (`remote
//!   operators enroll`, to an in-process TLS server of `remote::exchange`)
//!   hold each key they send in its public form, and no private seed of
//!   the TEST-ONLY recovery keys nor the TLS client's private key (its
//!   PKCS #8 DER and its Ed25519 seed), raw, in hexadecimal or in base64
//!   (`support::secret_scan`). A control shows the scan finds those secrets
//!   in the files that hold them;
//! - a private key is never taken as `--public-key` (the key export the row
//!   denies): its PEM, its DER and that DER in a `PUBLIC KEY` section are
//!   each refused (exit 3) before any connection;
//! - a key source other than the file and the PKCS#11 token is refused
//!   with no fallback to `--key`, and `--key` beside the token is refused
//!   (the token itself, on SoftHSM2, is the `pkcs11` target's).
//!
//! The challenge is built here with the library's canonical writer and the
//! committed test keys (`recovery` signs; the plan rotates to `other`; the
//! replacement is the Ed25519 SPKI of `rfc8032_test1`); every time is
//! injected with `--now`. Unix only, like this job's leg.

use std::{
    ffi::OsString,
    fs,
    io::ErrorKind,
    net::TcpListener,
    os::unix::fs::{PermissionsExt as _, symlink},
    path::{Path, PathBuf},
};

use skyoauth_operator::{
    identity::public_identity_of_spki,
    recovery::{RecoveryKey, RecoveryPublicKey, RestorationPlanV2, challenge_message_v2},
};

use super::{
    Run, TempDir,
    online::unix::Fake,
    remote::{
        INSTANCE as REMOTE_INSTANCE, parsed, remote, remote_command,
        unix::{Files, shared, tls_fixture},
        unread, usage,
    },
    run_up_to,
};
use crate::{
    remote::exchange::{Reply, Script, Server, good_server, kept_identity, response},
    signature::TEST_KEY_FIXTURE,
    support::{
        list, recovery_fixture,
        secret_scan::{decode_base64, found, holds, seed_and_pkcs8},
        text, unhex,
    },
};

const INSTANCE: &str = "019a9f3c-5b2e-7c41-9d8e-0000000a6401";
const OTHER_INSTANCE: &str = "019a9f3c-5b2e-7c41-9d8e-0000000a6402";
const OPERATION_ID: &str = "op_a64_operator";
const TRUST_ANCHOR: &str = "deployment/operator-ca";
/// The operator's time, and the challenge's expiry 300 seconds later.
const NOW: i64 = 1_790_000_000_000_000;
const EXPIRES_AT: i64 = NOW + 300_000_000;
/// The DER prefix of an Ed25519 `SubjectPublicKeyInfo` (RFC 8410).
const ED25519_SPKI_PREFIX: &str = "302a300506032b6570032100";
/// The trust anchor reference of the shared `enrolled` body
/// (`tests/fixtures/admin_bodies.v1.json`).
const ENROLLED_ANCHOR: &str = "deployment/operator-c\u{e9}a?a=\"b\"&c=\\d";

/// The test key `name`: (seed, public key), as lowercase hexadecimal.
fn test_key(name: &str) -> (String, String) {
    let keys = recovery_fixture(TEST_KEY_FIXTURE);
    let key = (list(&keys, "keys").iter())
        .find(|key| text(key, "name") == name)
        .unwrap_or_else(|| panic!("no test key {name}"));
    (
        text(key, "seed").to_owned(),
        text(key, "public_key").to_owned(),
    )
}

/// Every test key's seed, as the scan's secrets.
fn seeds() -> Vec<(String, Vec<u8>)> {
    ["recovery", "other", "rfc8032_test1"]
        .iter()
        .flat_map(|name| seed_and_pkcs8(name, &unhex(&test_key(name).0)))
        .collect()
}

/// The Ed25519 SPKI DER of the test key `name`.
fn spki(name: &str) -> Vec<u8> {
    unhex(&format!("{ED25519_SPKI_PREFIX}{}", test_key(name).1))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A challenge for [`INSTANCE`], epoch 1, its seed file of the key
/// `recovery` (mode 0600) and the flags that confirm it, in a fresh
/// directory.
struct Offline {
    dir: TempDir,
    challenge: PathBuf,
    seed: PathBuf,
}

impl Offline {
    fn new() -> Self {
        let ed25519 =
            |name| RecoveryKey::Ed25519(RecoveryPublicKey::from_hex(&test_key(name).1).unwrap());
        let plan = RestorationPlanV2 {
            instance_id: INSTANCE.into(),
            recovery_key_epoch: 1,
            admin_id: "adm_a64_restored".into(),
            credential_id: "crd_a64_restored".into(),
            binding_id: "rb_a64_restored".into(),
            public_identity: public_identity_of_spki(&spki("rfc8032_test1")).unwrap(),
            trust_anchor_ref: TRUST_ANCHOR.into(),
            recovery_public_key: ed25519("recovery"),
            new_recovery_public_key: ed25519("other"),
        };
        let message = challenge_message_v2(OPERATION_ID, 1, EXPIRES_AT, &plan);
        let line = format!(
            "{{\"operation_id\":\"{OPERATION_ID}\",\"expires_at\":{EXPIRES_AT},\"expected_revision\":1,\"challenge\":\"{}\"}}\n",
            hex(&message)
        );
        let dir = TempDir::new();
        let challenge = dir.file("challenge", line.as_bytes());
        let seed = dir.file("seed", format!("{}\n", test_key("recovery").0).as_bytes());
        fs::set_permissions(&seed, fs::Permissions::from_mode(0o600)).unwrap();
        Self {
            dir,
            challenge,
            seed,
        }
    }

    /// The flags of `verify-challenge` and `sign` for `instance`, every
    /// expectation given, at [`NOW`].
    fn flags(&self, instance: &str) -> Vec<OsString> {
        vec![
            "--challenge".into(),
            self.challenge.clone().into(),
            "--instance-id".into(),
            instance.into(),
            "--epoch".into(),
            "1".into(),
            "--replacement-identity".into(),
            public_identity_of_spki(&spki("rfc8032_test1"))
                .unwrap()
                .into(),
            "--trust-anchor".into(),
            TRUST_ANCHOR.into(),
            "--new-recovery-key".into(),
            test_key("other").1.into(),
            "--now".into(),
            NOW.to_string().into(),
        ]
    }

    /// `sign` with the seed file `seed` for `instance`, to the new file
    /// `out` of the directory.
    fn sign(&self, seed: &Path, instance: &str, out: &str) -> (Run, PathBuf) {
        let out = self.dir.0.join(out);
        let mut arguments: Vec<OsString> = vec![
            "sign".into(),
            "--seed-file".into(),
            seed.into(),
            "--out".into(),
            out.clone().into(),
        ];
        arguments.extend(self.flags(instance));
        (run_up_to(None, &arguments, 4), out)
    }

    fn verify_response(&self, response: &Path, key: &str) -> Run {
        let arguments: Vec<OsString> = vec![
            "verify-response".into(),
            "--challenge".into(),
            self.challenge.clone().into(),
            "--response".into(),
            response.into(),
            "--key".into(),
            key.into(),
        ];
        run_up_to(None, &arguments, 4)
    }
}

#[test]
fn a64_neg_an_unsupported_key_source_is_refused_with_no_fallback_to_the_key_file() {
    let source = |value| remote(&unread("tenants", "list", &["--key-source", value]), &[]);
    // `--key` is given and is not read in an unsupported source's place.
    for value in ["macos-keychain", "windows-cng", "softhsm", "PKCS11"] {
        assert_eq!(
            source(value),
            usage("--key-source is not file or pkcs11"),
            "{value}"
        );
    }
    // Nor in the token's place: `--key` beside `pkcs11` is refused before
    // any file is read, never taken as a fallback.
    assert_eq!(
        source("pkcs11"),
        usage("--key is not taken with --key-source pkcs11: the key stays on the token")
    );
    // The control: the file source goes on to read its files.
    assert_eq!(source("file"), parsed("tenants", "list"));
}

#[test]
fn a64_pos_a_software_key_file_signs_a_challenge_offline() {
    let offline = Offline::new();
    let (signed, response) = offline.sign(&offline.seed, INSTANCE, "response");
    assert_eq!((signed.code, signed.stderr.as_str()), (0, ""), "{signed:?}");
    assert!(
        signed.stdout.contains("replacement_confirmed: yes"),
        "{signed:?}"
    );
    let verified = offline.verify_response(&response, &test_key("recovery").1);
    assert_eq!(
        (verified.code, verified.stderr.as_str()),
        (0, ""),
        "{verified:?}"
    );
    // The service's check, not a formality: another key's half refuses it.
    let other = offline.verify_response(&response, &test_key("rfc8032_test1").1);
    assert_eq!(other.code, 1, "{other:?}");
}

#[test]
fn a64_neg_a_seed_file_others_can_read_or_a_link_is_refused_before_signing() {
    let offline = Offline::new();
    let readable = offline
        .dir
        .file("readable", &fs::read(&offline.seed).unwrap());
    fs::set_permissions(&readable, fs::Permissions::from_mode(0o644)).unwrap();
    let link = offline.dir.0.join("link");
    symlink(&offline.seed, &link).unwrap();
    for (seed, message) in [
        (&readable, "the file's mode is not exactly 0600"),
        (&link, "a symbolic link, not the file itself"),
    ] {
        let (refused, out) = offline.sign(seed, INSTANCE, "response");
        assert_eq!(
            (
                refused.code,
                refused.stdout.as_str(),
                refused.stderr.as_str()
            ),
            (
                3,
                "",
                format!("skyoauth-operator: --seed-file: {message}\n").as_str()
            ),
        );
        assert!(fs::symlink_metadata(&out).is_err(), "nothing is written");
    }
}

#[test]
fn a64_neg_a_challenge_for_another_instance_is_refused_offline() {
    let offline = Offline::new();
    let mut arguments: Vec<OsString> = vec!["verify-challenge".into()];
    arguments.extend(offline.flags(OTHER_INSTANCE));
    let checked = run_up_to(None, &arguments, 4);
    assert_eq!(checked.code, 1, "{checked:?}");
    assert!(
        checked
            .stdout
            .ends_with("result: refused (OtherInstance)\n"),
        "{checked:?}"
    );
    let (signed, out) = offline.sign(&offline.seed, OTHER_INSTANCE, "response");
    assert_eq!(signed.code, 1, "{signed:?}");
    assert!(signed.stderr.contains("(OtherInstance)"), "{signed:?}");
    assert!(fs::symlink_metadata(&out).is_err(), "nothing is written");
}

#[test]
fn a64_neg_the_local_requests_carry_no_private_key_material() {
    let offline = Offline::new();
    let (signed, response) = offline.sign(&offline.seed, INSTANCE, "response");
    assert_eq!(signed.code, 0, "{signed:?}");
    let first = offline.dir.file("first.der", &spki("other"));
    let replacement = offline.dir.file("replacement.der", &spki("rfc8032_test1"));
    let out = offline.dir.0.join("issued");
    let fake = Fake::lines(&[
        b"{\"error\":\"conflict\"}\n".to_vec(),
        b"{\"error\":\"conflict\"}\n".to_vec(),
        b"{\"error\":\"not_restorable\"}\n".to_vec(),
    ]);
    let (_, recovery_key) = test_key("recovery");
    let (_, new_key) = test_key("other");
    let runs = [
        fake.run(
            "bootstrap",
            &[
                "--instance-id".into(),
                INSTANCE.into(),
                "--credential-spki".into(),
                first.into(),
                "--trust-anchor".into(),
                TRUST_ANCHOR.into(),
                "--recovery-key".into(),
                recovery_key.clone().into(),
            ],
        ),
        fake.run(
            "issue-challenge",
            &[
                "--credential-spki".into(),
                replacement.into(),
                "--trust-anchor".into(),
                TRUST_ANCHOR.into(),
                "--new-recovery-key".into(),
                new_key.clone().into(),
                "--out".into(),
                out.into(),
            ],
        ),
        fake.run("restore", &["--response".into(), response.clone().into()]),
    ];
    for run in &runs {
        assert_eq!(run.code, 1, "each refused by the fake service: {run:?}");
    }
    // Bounded: a command that never connected fails the count here.
    let requests = fake.finish();
    assert_eq!(requests.len(), 3);
    let signature = text(
        &serde_json::from_slice(&fs::read(&response).unwrap()).unwrap(),
        "signature",
    )
    .to_owned();
    // Each request holds what it sends in its public form.
    for (request, public) in requests.iter().zip([
        vec![hex(&spki("other")), recovery_key],
        vec![hex(&spki("rfc8032_test1")), new_key],
        vec![signature],
    ]) {
        for value in public {
            assert!(holds(request, value.as_bytes()), "{value}: {request:?}");
        }
        assert_eq!(
            found(request, &seeds()),
            Vec::<String>::new(),
            "{request:?}"
        );
    }
    // The control: the seed file holds the seed, and the scan finds it.
    let seed_file = fs::read(&offline.seed).unwrap();
    assert!(found(&seed_file, &seeds()).contains(&"recovery as lowercase hex".to_owned()));
}

/// A private key given as `--public-key`, as itself or disguised as a
/// public one, is refused before any connection: the workstation's own TLS
/// client key as its PKCS #8 PEM file, as that key's DER, and as the same
/// DER in a `PUBLIC KEY` section, for both writes that send a key.
#[test]
fn a64_neg_a_private_key_given_as_the_public_key_is_refused_before_any_connection() {
    let fixture = tls_fixture();
    let files = Files::new(&fixture, "client_ed25519");
    let key_pem = fs::read_to_string(&files.key).unwrap();
    let body: String = (key_pem.lines())
        .filter(|l| !l.starts_with("-----"))
        .collect();
    let disguised = format!("-----BEGIN PUBLIC KEY-----\n{body}\n-----END PUBLIC KEY-----\n");
    let not_spki = "not a DER SubjectPublicKeyInfo (nor one PUBLIC KEY PEM section)";
    let cases: [(&str, Vec<u8>, &str); 3] = [
        (
            "pem",
            key_pem.clone().into_bytes(),
            "a private key's PEM section: only a public key is ever sent",
        ),
        ("der", decode_base64(&body), not_spki),
        ("disguised", disguised.into_bytes(), not_spki),
    ];
    // Nothing may reach it: a connection would wait in its backlog.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let endpoint = listener.local_addr().unwrap().to_string();
    let paths = [&files.ca, &files.cert, &files.key].map(OsString::from);
    for (name, bytes, message) in cases {
        let path = files.ca.with_file_name(format!("private-{name}"));
        fs::write(&path, bytes).unwrap();
        for (family, command, more) in [
            ("operators", "enroll", &[][..]),
            ("credentials", "add", &["--operator", "adm_1"][..]),
        ] {
            let mut flags: Vec<OsString> = vec!["--public-key".into(), path.clone().into()];
            flags.extend(more.iter().map(OsString::from));
            flags.extend(
                ["--trust-anchor-ref", TRUST_ANCHOR, "--acknowledge-widening"].map(OsString::from),
            );
            let arguments = remote_command(
                family,
                command,
                &endpoint,
                [&paths[0], &paths[1], &paths[2]],
                &flags,
            );
            let refused = remote(&arguments, &files.hidden);
            assert_eq!(
                refused,
                Run {
                    code: 3,
                    stdout: String::new(),
                    stderr: format!("skyoauth-operator: --public-key: {message}\n"),
                },
                "{command} {name}"
            );
            assert_eq!(
                listener.accept().map(|_| ()).map_err(|e| e.kind()),
                Err(ErrorKind::WouldBlock),
                "{command} {name}: a connection was made"
            );
        }
    }
}

#[test]
fn a64_neg_the_remote_enrollment_carries_only_the_public_key() {
    let fixture = tls_fixture();
    let files = Files::new(&fixture, "client_ed25519");
    let key_pem = fs::read_to_string(&files.key).unwrap();
    // The client's private key: its PKCS #8 DER, whose last 32 bytes are
    // the Ed25519 seed (RFC 8410 section 7).
    let der = decode_base64(
        &(key_pem.lines())
            .filter(|l| !l.starts_with("-----"))
            .collect::<String>(),
    );
    assert_eq!(der.len(), 48);
    let mut secrets = seeds();
    secrets.push(("the TLS client key".to_owned(), der.clone()));
    secrets.push(("the TLS client seed".to_owned(), der[16..].to_vec()));
    let public = files.ca.with_file_name("operator-public-key");
    fs::write(&public, spki("rfc8032_test1")).unwrap();

    let server = Server::start(Script::Tls(
        good_server(&fixture),
        Reply::Exchanges(vec![
            kept_identity(REMOTE_INSTANCE),
            response(
                "201 Created",
                &format!(r#"{{"result":"applied","object":{}}}"#, shared("enrolled")),
            ),
        ]),
    ));
    let paths = [&files.ca, &files.cert, &files.key].map(OsString::from);
    let arguments = remote_command(
        "operators",
        "enroll",
        &server.endpoint(),
        [&paths[0], &paths[1], &paths[2]],
        &[
            OsString::from("--public-key"),
            public.into(),
            "--trust-anchor-ref".into(),
            ENROLLED_ANCHOR.into(),
            "--acknowledge-widening".into(),
        ],
    );
    let enrolled = remote(&arguments, &files.hidden);
    assert_eq!(enrolled.code, 0, "{enrolled:?}");
    assert!(
        enrolled.stdout.ends_with("result: applied\n"),
        "{enrolled:?}"
    );
    let seen = server.seen();
    assert_eq!(
        seen.requests.len(),
        2,
        "the instance read and the enrollment"
    );
    // The enrollment's body holds the key's DER as unpadded base64url.
    let body =
        r#"{"public_key_der":"MCowBQYDK2VwAyEA11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","#;
    assert!(
        holds(&seen.requests[1], body.as_bytes()),
        "{:?}",
        seen.requests[1]
    );
    for request in &seen.requests {
        assert_eq!(
            found(request, &secrets),
            Vec::<String>::new(),
            "{request:?}"
        );
    }
    // The control: the key file holds the client key, and the scan finds it.
    assert!(
        found(key_pem.as_bytes(), &secrets).contains(&"the TLS client key as base64".to_owned()),
        "{key_pem}"
    );
}
