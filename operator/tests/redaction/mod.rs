//! No key material, signature or challenge value in what the crate shows:
//! a sentinel test over the `Debug` and `Display` of every type that holds
//! one and of every error; the traits `SoftwareSigner` and `SigningRequest`
//! must not have; and source checks that every top-level module is
//! classified, that nothing under `operator/src` but the deployment-local
//! client, the remote module and the binary writes a file or prints, that
//! the signer's key and request have no way out, that the deployment-local
//! client, once it exists, never names the signer, that the remote module
//! reads its credential files and does nothing else with a file, and that
//! the binary signs and writes a file only where `sign` does, never
//! overwriting one. The remote module's configuration shows none of its
//! values (its credential types are checked by its unit tests, which own
//! the key files they read). And the wiping of
//! the seed: compile-time checks that its holders are wiped on drop, the
//! wipe observed on values still alive, and source checks of each wipe
//! where nothing can be observed.

use std::{
    collections::BTreeSet,
    fmt::Debug,
    marker::PhantomData,
    path::{Path, PathBuf},
};

use ed25519_dalek::SigningKey;
use skyoauth_operator::{
    identity::IdentityError,
    recovery::{
        ChallengeError, Expectations, ExpectationsV2, KeyError, PairKeyError, RecoveryKey,
        RecoveryPublicKey, RecoverySigner, Refusal, RestorationPlan, RestorationPlanV2, SignError,
        SignerError, SigningRequest, SigningRequestV2, SoftwareSigner, VerifyError,
        challenge_message, challenge_message_v2, check_challenge, check_challenge_v2,
        parse_challenge, parse_challenge_v2, sign_challenge, sign_challenge_v2,
    },
};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::{
    signature::TEST_KEY_FIXTURE,
    support::{list, recovery_fixture, text, unhex},
};

/// 32 distinctive bytes: the signer's seed.
const SEED: [u8; 32] = *b"SENTINEL-seed-0123456789-abcdef!";

/// 32 distinctive bytes: the seed of the plan's new key.
const NEW_KEY_SEED: [u8; 32] = *b"SENTINEL-newkey-0123456789abcdef";

const INSTANCE: &str = "SENTINEL-instance-7f3a";
const OPERATION: &str = "op_SENTINEL_id_7f3a";
const IDENTITY: &str = "spki-sha256:SENTINELidentity7f3a";
const ANCHOR: &str = "SENTINEL/anchor/7f3a";
const EXPIRES_AT: i64 = 1_790_000_300_000_000;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The ways `bytes` could be shown: lowercase and uppercase hexadecimal
/// (whole, and the first 8 bytes), the bytes as text when they are, and
/// the start of the `Debug` of the byte array (decimal and hexadecimal).
fn needles_of(bytes: &[u8]) -> Vec<String> {
    let whole = hex(bytes);
    let mut needles = vec![
        whole.clone(),
        whole.to_ascii_uppercase(),
        whole[..16].to_owned(),
        whole[..16].to_ascii_uppercase(),
        format!("{:?}", &bytes[..4])
            .trim_end_matches(']')
            .to_owned(),
        format!("{:x?}", &bytes[..4])
            .trim_end_matches(']')
            .to_owned(),
    ];
    if let Ok(text) = std::str::from_utf8(bytes) {
        needles.push(text.to_owned());
    }
    needles
}

/// The `Debug` (plain and alternate) of `value`.
fn debugs(value: &dyn Debug) -> Vec<String> {
    vec![format!("{value:?}"), format!("{value:#?}")]
}

/// The `Debug` and `Display` of `error`.
fn shown_error<E: std::error::Error>(error: &E) -> Vec<String> {
    let mut shown = debugs(error);
    shown.push(error.to_string());
    shown
}

/// Every `Debug` and `Display` of the crate's types, built from sentinel
/// values, contains none of them in any form.
#[test]
fn no_sentinel_value_is_shown() {
    let (mut seed, mut new_key_seed) = (SEED, NEW_KEY_SEED);
    let signer = SoftwareSigner::from_seed(&mut seed).unwrap();
    let new_key_signer = SoftwareSigner::from_seed(&mut new_key_seed).unwrap();
    let new_key = new_key_signer.public_key();
    let plan = RestorationPlan {
        instance_id: INSTANCE.into(),
        recovery_key_epoch: 7_310_411,
        admin_id: "adm_SENTINEL_admin".into(),
        credential_id: "crd_SENTINEL_credential".into(),
        binding_id: "rb_SENTINEL_binding".into(),
        public_identity: IDENTITY.into(),
        trust_anchor_ref: ANCHOR.into(),
        new_recovery_public_key: new_key,
    };
    let message = challenge_message(OPERATION, 7_310_412, EXPIRES_AT, &plan);
    let challenge = parse_challenge(&message).unwrap();
    let expectations = Expectations {
        instance_id: INSTANCE,
        now_micros: EXPIRES_AT - 1,
        recovery_key_epoch: Some(7_310_411),
        replacement_public_identity: Some(IDENTITY),
        trust_anchor_ref: Some(ANCHOR),
        new_recovery_public_key: Some(&new_key),
    };
    let verified = check_challenge(&challenge, &expectations).unwrap();
    let response = sign_challenge(&verified, &signer).unwrap();

    let mut needles: Vec<String> = Vec::new();
    for bytes in [
        &SEED[..],
        &NEW_KEY_SEED[..],
        signer.public_key().as_bytes(),
        new_key.as_bytes(),
        response.signature(),
    ] {
        needles.extend(needles_of(bytes));
    }
    needles.extend(
        [
            "SENTINEL",
            "7f3a",
            "7310411",
            "7310412",
            "1790000300000000",
            INSTANCE,
            OPERATION,
            IDENTITY,
            ANCHOR,
        ]
        .map(String::from),
    );

    let mut shown: Vec<(&str, String)> = Vec::new();
    let mut add = |what: &'static str, texts: Vec<String>| {
        shown.extend(texts.into_iter().map(|text| (what, text)));
    };
    add("SoftwareSigner", debugs(&signer));
    add("RecoveryPublicKey", debugs(&signer.public_key()));
    add("new key", debugs(&new_key));
    add("SignedResponse", debugs(&response));
    add("Challenge", debugs(&challenge));
    add("RestorationPlan", debugs(&plan));
    add("RestorationPlan of the challenge", debugs(challenge.plan()));
    add("VerifiedChallenge", debugs(&verified));
    add("Expectations", debugs(&expectations));

    // The same plan in the format v2, from the signer's key to the new one.
    let current_v2 = RecoveryKey::Ed25519(signer.public_key());
    let new_v2 = RecoveryKey::Ed25519(new_key);
    let plan_v2 = RestorationPlanV2 {
        instance_id: INSTANCE.into(),
        recovery_key_epoch: 7_310_411,
        admin_id: "adm_SENTINEL_admin".into(),
        credential_id: "crd_SENTINEL_credential".into(),
        binding_id: "rb_SENTINEL_binding".into(),
        public_identity: IDENTITY.into(),
        trust_anchor_ref: ANCHOR.into(),
        recovery_public_key: current_v2.clone(),
        new_recovery_public_key: new_v2.clone(),
    };
    let message_v2 = challenge_message_v2(OPERATION, 7_310_412, EXPIRES_AT, &plan_v2);
    let challenge_v2 = parse_challenge_v2(&message_v2).unwrap();
    let expectations_v2 = ExpectationsV2 {
        instance_id: INSTANCE,
        now_micros: EXPIRES_AT - 1,
        recovery_key_epoch: Some(7_310_411),
        replacement_public_identity: Some(IDENTITY),
        trust_anchor_ref: Some(ANCHOR),
        new_recovery_public_key: Some(&new_v2),
    };
    let verified_v2 = check_challenge_v2(&challenge_v2, &expectations_v2).unwrap();
    let response_v2 = sign_challenge_v2(&verified_v2, &signer).unwrap();
    needles.extend(needles_of(response_v2.signature()));
    add("RecoveryKey", debugs(&current_v2));
    add("new RecoveryKey", debugs(&new_v2));
    add("RestorationPlanV2", debugs(&plan_v2));
    add("ChallengeV2", debugs(&challenge_v2));
    add(
        "RestorationPlanV2 of the challenge",
        debugs(challenge_v2.plan()),
    );
    add("ExpectationsV2", debugs(&expectations_v2));
    add("VerifiedChallengeV2", debugs(&verified_v2));
    add("SignedResponse v2", debugs(&response_v2));
    add(
        "Result<SignedResponse>",
        debugs(&sign_challenge(&verified, &signer)),
    );
    for error in [
        SignError::ReplacementNotConfirmed,
        SignError::RecoveryKeyUnchanged,
        SignError::Signer(SignerError::Failed),
        SignError::NotVerified,
        SignError::OtherSigningKey,
    ] {
        add("SignError", shown_error(&error));
    }
    add("SignerError", shown_error(&SignerError::Failed));
    for error in [
        VerifyError::Length,
        VerifyError::NotVerified,
        VerifyError::OtherKey,
    ] {
        add("VerifyError", shown_error(&error));
    }
    for error in [
        KeyError::NotHex,
        KeyError::Length,
        KeyError::Undecodable,
        KeyError::NotCanonical,
        KeyError::SmallOrder,
    ] {
        add("KeyError", shown_error(&error));
    }
    for error in [
        ChallengeError::TooLarge,
        ChallengeError::Prefix,
        ChallengeError::NotUtf8,
        ChallengeError::Syntax,
        ChallengeError::Number,
        ChallengeError::WrongType,
        ChallengeError::DuplicateMember,
        ChallengeError::UnsortedMembers,
        ChallengeError::UnknownMember,
        ChallengeError::MissingMember,
        ChallengeError::FixedValue,
        ChallengeError::TextBounds,
        ChallengeError::NewRecoveryKey(KeyError::SmallOrder),
        ChallengeError::Algorithm,
        ChallengeError::RecoveryKey(KeyError::SmallOrder),
        ChallengeError::RecoveryKeyPair(PairKeyError::WeakKey),
        ChallengeError::NewRecoveryKeyPair(PairKeyError::WeakKey),
        ChallengeError::NotCanonical,
    ] {
        add("ChallengeError", shown_error(&error));
    }
    for refusal in [
        Refusal::OtherInstance,
        Refusal::Expired,
        Refusal::ExpiresTooLate,
        Refusal::OtherEpoch,
        Refusal::OtherReplacementIdentity,
        Refusal::OtherTrustAnchor,
        Refusal::OtherNewRecoveryKey,
    ] {
        add("Refusal", shown_error(&refusal));
    }
    for error in [IdentityError::Empty, IdentityError::TooLarge] {
        add("IdentityError", shown_error(&error));
    }

    for (what, text) in &shown {
        for needle in &needles {
            assert!(
                !text.contains(needle.as_str()),
                "{what} shows {needle:?}: {text}"
            );
        }
    }
    // The values themselves: `Debug` is the kind only.
    let kinds: Vec<&str> = [
        "SoftwareSigner",
        "RecoveryPublicKey",
        "SignedResponse",
        "Challenge",
        "RestorationPlan",
        "VerifiedChallenge",
        "Expectations",
    ]
    .to_vec();
    for kind in kinds {
        let expected = format!("{kind}(..)");
        assert!(
            shown
                .iter()
                .any(|(what, text)| what == &kind && *text == expected),
            "{kind}"
        );
    }
}

/// A probe for a trait, by method resolution: the inherent method of
/// `Probe<T>` exists only when `T` has the trait, and takes precedence over
/// the fallback trait's, which answers `false`.
macro_rules! probe {
    ($name:ident, $($bound:tt)+) => {
        mod $name {
            use super::*;
            pub struct Probe<T>(pub PhantomData<T>);
            impl<T: $($bound)+> Probe<T> {
                pub fn has(&self) -> bool {
                    true
                }
            }
            pub trait Fallback {
                fn has(&self) -> bool {
                    false
                }
            }
            impl<T> Fallback for Probe<T> {}
        }
    };
}

probe!(clone, Clone);
probe!(copy, Copy);
probe!(display, std::fmt::Display);
probe!(default, Default);
probe!(deref, std::ops::Deref);
probe!(as_bytes, AsRef<[u8]>);
probe!(as_array, AsRef<[u8; 32]>);
probe!(into_array, Into<[u8; 32]>);
probe!(partial_eq, PartialEq);

// The fallbacks, for the probes of a type without the trait.
use as_array::Fallback as _;
use as_bytes::Fallback as _;
use clone::Fallback as _;
use copy::Fallback as _;
use default::Fallback as _;
use deref::Fallback as _;
use display::Fallback as _;
use into_array::Fallback as _;
use partial_eq::Fallback as _;

/// The traits that could copy or show a seed, by probe.
macro_rules! traits_of {
    ($type:ty) => {{
        [
            ("Clone", clone::Probe::<$type>(PhantomData).has()),
            ("Copy", copy::Probe::<$type>(PhantomData).has()),
            ("Display", display::Probe::<$type>(PhantomData).has()),
            ("Default", default::Probe::<$type>(PhantomData).has()),
            ("Deref", deref::Probe::<$type>(PhantomData).has()),
            ("AsRef<[u8]>", as_bytes::Probe::<$type>(PhantomData).has()),
            (
                "AsRef<[u8; 32]>",
                as_array::Probe::<$type>(PhantomData).has(),
            ),
            (
                "Into<[u8; 32]>",
                into_array::Probe::<$type>(PhantomData).has(),
            ),
            ("PartialEq", partial_eq::Probe::<$type>(PhantomData).has()),
        ]
    }};
}

/// `SoftwareSigner` has none of the traits that copy, compare or show its
/// seed. The probe itself is checked on types that have them.
#[test]
fn software_signer_has_no_trait_that_copies_or_shows_the_seed() {
    for (name, has) in traits_of!(SoftwareSigner) {
        assert!(!has, "SoftwareSigner implements {name}");
    }
    let key: Vec<(&str, bool)> = traits_of!(RecoveryPublicKey).to_vec();
    for name in ["Clone", "Copy", "PartialEq"] {
        assert!(key.contains(&(name, true)), "the probe misses {name}");
    }
    assert!(key.contains(&("Display", false)));
    let array: Vec<(&str, bool)> = traits_of!([u8; 32]).to_vec();
    for name in ["Default", "AsRef<[u8]>", "Into<[u8; 32]>"] {
        assert!(array.contains(&(name, true)), "the probe misses {name}");
    }
    let boxed: Vec<(&str, bool)> = traits_of!(Box<[u8; 32]>).to_vec();
    assert!(boxed.contains(&("Deref", true)), "the probe misses Deref");
    assert!(boxed.contains(&("AsRef<[u8; 32]>", true)));
    let text: Vec<(&str, bool)> = traits_of!(String).to_vec();
    assert!(
        text.contains(&("Display", true)),
        "the probe misses Display"
    );
}

/// The crate's source directory.
fn source_dir() -> PathBuf {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    assert!(dir.is_dir(), "no source directory at {}", dir.display());
    dir
}

/// Every `.rs` file under `dir`, recursively, with its text.
fn sources(dir: &Path) -> Vec<(PathBuf, String)> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            found.extend(sources(&path));
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            let text = std::fs::read_to_string(&path).unwrap();
            found.push((path, text));
        }
    }
    found
}

/// Whether `path` is the deployment-local client: `src/local.rs` or a file
/// under `src/local/`.
fn is_local(path: &Path) -> bool {
    let src = source_dir();
    path == src.join("local.rs") || path.starts_with(src.join("local"))
}

/// The directory of the package's binaries, `src/bin/`.
const BIN_DIR: &str = "bin";

/// The one binary, `skyoauth-operator`: a directory under [`BIN_DIR`].
const BINARY: &str = "skyoauth-operator";

/// Whether `path` is a source of a binary: a file under `src/bin/`.
fn is_bin(path: &Path) -> bool {
    path.starts_with(source_dir().join(BIN_DIR))
}

/// The code of `text`: every line but comment lines.
fn code_lines(text: &str) -> impl Iterator<Item = (usize, &str)> {
    text.lines()
        .enumerate()
        .filter(|(_, line)| !line.trim_start().starts_with("//"))
        .map(|(index, line)| (index + 1, line))
}

/// The code of `text` with no comment line and no whitespace, so that a
/// pattern cannot hide behind a line break.
fn joined_code(text: &str) -> String {
    code_lines(text)
        .flat_map(|(_, line)| line.chars())
        .filter(|c| !c.is_whitespace())
        .collect()
}

/// The top-level modules of the crate other than the deployment-local
/// client, all held to [`no_source_writes_a_file`].
const FORMAT_MODULES: [&str; 3] = ["identity", "recovery", "text"];

/// The deployment-local client's module (a later part of the crate), held
/// to [`the_local_client_never_names_the_signer`] instead.
const LOCAL_MODULE: &str = "local";

/// The remote client's module (docs/proposals/operator-cli-remote.md),
/// which reads its credential files, held to
/// [`the_remote_module_reads_its_credential_files_only`] instead.
const REMOTE_MODULE: &str = "remote";

/// The remote module's one file that reads a file.
const REMOTE_READING_FILE: &str = "remote/credential.rs";

/// The remote module's one file that talks to the network: a socket and
/// `std::io`'s traits and error kinds, no file.
const REMOTE_NETWORK_FILE: &str = "remote/client.rs";

/// The remote module's file of the signer seam (S9c), which may name
/// `rustls`'s trait `SigningKey` in the forms of [`SIGNER_SEAM_FORMS`]
/// alone, and implements it nowhere.
const REMOTE_SEAM_FILE: &str = "remote/tls.rs";

/// The forms in which [`REMOTE_SEAM_FILE`] may name the trait.
const SIGNER_SEAM_FORMS: [&str; 3] = [
    "dyn SigningKey",
    "sign::{CertifiedKey, SigningKey}",
    "[`SigningKey`]",
];

/// The remote module's PKCS#11 adapter (`--key-source pkcs11`,
/// docs/proposals/operator-cli-pkcs11.md): the one file that implements
/// `rustls`'s trait `SigningKey`, once, naming it in the two forms of
/// [`SIGNER_ADAPTER_FORMS`] alone, each exactly once (the lead's ruling of
/// 2026-12-29).
const REMOTE_SIGNER_FILE: &str = "remote/pkcs11.rs";

/// The forms in which [`REMOTE_SIGNER_FILE`] names the trait: its import
/// and its one implementation.
const SIGNER_ADAPTER_FORMS: [&str; 2] = [
    "use rustls::sign::{Signer, SigningKey};",
    "impl SigningKey for Pkcs11Key {",
];

/// The names no remote source may hold (outside the forms its file is
/// allowed): the signer's trait, the recovery signer, its request, its
/// key, and the recovery key's library under any alias of its path.
const REMOTE_SIGNER_NAMES: [&str; 7] = [
    "SigningKey",
    "SoftwareSigner",
    "RecoverySigner",
    "SigningRequest",
    "signing_key",
    "sign_challenge",
    "dalek",
];

/// The one member of the admin API whose name holds a signer name: an
/// issuer key's reference to its key file on the service's host
/// (`service/src/admin_http/issuer_keys.rs`), which a remote source may
/// name as these exact characters, both quotes included (the lead's ruling
/// of 2026-12-31). The scan matches the source text, so the quoted name
/// passes wherever it stands, a comment or a raw string included; without
/// its quotes, with an escaped quote (`\"`) or as the start of a longer
/// name it is refused. The binary's scan
/// ([`the_binary_signs_and_writes_only_in_sign`]) has no such exemption.
const REMOTE_REFERENCE_MEMBER: &str = "\"signing_key_reference\"";

/// The refusal, if any, of the remote source at `relative` (its path under
/// `src/`, with `/`) of text `text` by its signer names: none of
/// [`REMOTE_SIGNER_NAMES`] anywhere in it, comments included, but in the
/// seam file's forms ([`SIGNER_SEAM_FORMS`], with no `impl SigningKey`),
/// the adapter's ([`SIGNER_ADAPTER_FORMS`], each exactly once: a second
/// implementation or import, or none, is refused too) and, in a file of
/// the remote module only, [`REMOTE_REFERENCE_MEMBER`].
fn remote_signer_refusal(relative: &str, text: &str) -> Option<String> {
    let mut named = text.to_owned();
    if relative.starts_with(&format!("{REMOTE_MODULE}/")) {
        named = named.replace(REMOTE_REFERENCE_MEMBER, " ");
    }
    if relative == REMOTE_SEAM_FILE {
        if text.contains("impl SigningKey") {
            return Some(format!("impl SigningKey in {relative}"));
        }
        for form in SIGNER_SEAM_FORMS {
            named = named.replace(form, "");
        }
    }
    if relative == REMOTE_SIGNER_FILE {
        for form in SIGNER_ADAPTER_FORMS {
            let count = text.matches(form).count();
            if count != 1 {
                return Some(format!("{form} {count} times in {relative}"));
            }
            named = named.replace(form, "");
        }
    }
    REMOTE_SIGNER_NAMES
        .into_iter()
        .find(|name| named.contains(name))
        .map(|name| format!("{name} in {relative}"))
}

/// The steps of [`REMOTE_SIGNER_FILE`]'s open that must come before the
/// module is loaded, in their order: the module file's check, then the
/// PIN file's read (whitespace removed, as [`joined_code`] gives them).
const ADAPTER_CHECKS: [&str; 2] = [
    "credential::check_module(module)?;",
    "letpin=credential::read_pin(pin_file)?;",
];

/// The load of the module in [`REMOTE_SIGNER_FILE`]: the one place the
/// adapter names `Pkcs11::new` (any other constructor of the context, such
/// as `Pkcs11::new_from_self`, names it too).
const ADAPTER_LOAD: &str = "Pkcs11::new(module)";

/// The login in [`REMOTE_SIGNER_FILE`]: the one call that sends the PIN.
const ADAPTER_LOGIN: &str = ".login(";

/// The other login of `cryptoki`'s session, with the PIN's raw bytes: never
/// named in [`REMOTE_SIGNER_FILE`], so that [`ADAPTER_LOGIN`]'s count is
/// every login's.
const ADAPTER_RAW_LOGIN: &str = "login_with_raw";

/// The refusal, if any, of the PKCS#11 adapter's code `text` by the order
/// of its open (the code with no comment line, [`joined_code`]): the
/// module loaded in exactly one place ([`ADAPTER_LOAD`], and `Pkcs11::new`
/// named nowhere else), after each of [`ADAPTER_CHECKS`], each exactly
/// once and in that order; and exactly one login ([`ADAPTER_LOGIN`], and
/// [`ADAPTER_RAW_LOGIN`] named nowhere), so that a refused PIN is never
/// tried again. The SoftHSM2 target cannot see a retry (a second try of
/// the same wrong PIN ends the same way): this scan is what refuses it.
fn adapter_order_refusal(text: &str) -> Option<String> {
    let code = joined_code(text);
    if code.contains(ADAPTER_RAW_LOGIN) {
        return Some(format!("{ADAPTER_RAW_LOGIN} in {REMOTE_SIGNER_FILE}"));
    }
    let once = |token: &str| {
        let count = code.matches(token).count();
        (count != 1).then(|| format!("{token} {count} times in {REMOTE_SIGNER_FILE}"))
    };
    if let Some(refusal) = ["Pkcs11::new", ADAPTER_LOAD, ADAPTER_LOGIN]
        .into_iter()
        .chain(ADAPTER_CHECKS)
        .find_map(once)
    {
        return Some(refusal);
    }
    let at = |token: &str| code.find(token).unwrap_or(usize::MAX);
    if let Some(check) = ADAPTER_CHECKS
        .into_iter()
        .find(|check| at(check) > at(ADAPTER_LOAD))
    {
        return Some(format!(
            "{ADAPTER_LOAD} before {check} in {REMOTE_SIGNER_FILE}"
        ));
    }
    let [module, pin] = ADAPTER_CHECKS;
    (at(module) > at(pin)).then(|| format!("{pin} before {module} in {REMOTE_SIGNER_FILE}"))
}

/// The path of a source under `src/`, with `/`.
fn relative_source(path: &Path) -> String {
    let relative = path.strip_prefix(source_dir()).unwrap();
    relative
        .components()
        .map(|component| component.as_os_str().to_str().unwrap())
        .collect::<Vec<_>>()
        .join("/")
}

/// The remote module's unit tests, which write the files they read, read
/// the shared fixture or stand in for a socket.
const REMOTE_TEST_DIRS: [&str; 4] = [
    "remote/client",
    "remote/credential",
    "remote/http",
    "remote/tls",
];

/// Whether `path` is a source of the remote module: `src/remote.rs` or a
/// file under `src/remote/`.
fn is_remote(path: &Path) -> bool {
    let src = source_dir();
    path == src.join("remote.rs") || path.starts_with(src.join(REMOTE_MODULE))
}

/// The modules `lib.rs` declares (`mod x;`, with or without a visibility
/// or an attribute on the line).
fn declared_modules() -> BTreeSet<String> {
    let lib = std::fs::read_to_string(source_dir().join("lib.rs")).unwrap();
    code_lines(&lib)
        .filter_map(|(_, line)| {
            let line = line.trim();
            let at = line.find("mod ")?;
            let rest = line[at + 4..].trim();
            let name = rest.strip_suffix(';')?;
            let before = line[..at].trim();
            let prefix_ok = before.is_empty()
                || before.starts_with("pub")
                || (before.starts_with("#[") && before.contains(']'));
            (prefix_ok && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
                .then(|| name.to_owned())
        })
        .collect()
}

/// Every top-level module is classified: each is a format module, the
/// local client or the remote module, every format module is declared and
/// so is the remote module, and every file or
/// directory in `src/` is `lib.rs`, `bin/` or names a declared module (a
/// `local.rs` or `local/` is checked as the local client whether declared
/// or not). `bin/` holds the one binary's directory and nothing else. So a
/// new module, the local client in either layout, or a new binary, cannot
/// escape the source checks below.
#[test]
fn every_top_level_module_is_classified() {
    let declared = declared_modules();
    for module in FORMAT_MODULES.into_iter().chain([REMOTE_MODULE]) {
        assert!(
            declared.contains(module),
            "lib.rs does not declare {module}"
        );
    }
    for module in &declared {
        assert!(
            FORMAT_MODULES.contains(&module.as_str())
                || module == LOCAL_MODULE
                || module == REMOTE_MODULE,
            "module {module} is not classified"
        );
    }
    for entry in std::fs::read_dir(source_dir()).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_str().unwrap().to_owned();
        if name == "lib.rs" {
            continue;
        }
        if name == BIN_DIR {
            let binaries: Vec<String> = std::fs::read_dir(&path)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .collect();
            assert_eq!(binaries, [BINARY], "src/bin/ holds the one binary");
            assert!(
                path.join(BINARY).is_dir(),
                "src/bin/{BINARY} is a directory"
            );
            continue;
        }
        let module = name.strip_suffix(".rs").unwrap_or(&name);
        assert!(
            declared.contains(module),
            "src/{name} is not a module lib.rs declares"
        );
    }
}

/// Nothing under `operator/src` but the deployment-local client
/// (`src/local.rs` or `src/local/`, which talks to a socket and is held to
/// its own check below), the remote module (`src/remote/`, which reads its
/// credential files and is held to
/// [`the_remote_module_reads_its_credential_files_only`]) and the binary
/// (`src/bin/`, which reads files and
/// prints, and writes and signs in `sign` only, held to
/// [`the_binary_signs_and_writes_only_in_sign`])
/// touches a file, a writer, the console, the process or its environment,
/// or the secret scalar: no `std::fs`, `File`, `OpenOptions`, `std::io`,
/// `print!`, `println!`, `eprint`, `dbg!`, `std::process`, `std::env` or
/// `to_scalar`, and every `write` is a formatter's `f.write_str(`. So no
/// function of the formats or the signer writes or prints a private key
/// anywhere.
#[test]
fn no_source_writes_a_file() {
    let src = source_dir();
    let sources: Vec<(PathBuf, String)> = sources(&src)
        .into_iter()
        .filter(|(path, _)| !is_local(path) && !is_bin(path) && !is_remote(path))
        .collect();
    for read in [
        "lib.rs",
        "identity.rs",
        "text.rs",
        "recovery/mod.rs",
        "recovery/sign.rs",
    ] {
        assert!(
            sources.iter().any(|(path, _)| *path == src.join(read)),
            "{read} is read"
        );
    }
    for (path, text) in &sources {
        for (number, line) in code_lines(text) {
            let place = format!("{}:{number}: {line}", path.display());
            for token in [
                "std::fs",
                "fs::",
                "File",
                "OpenOptions",
                "std::io",
                "io::",
                "print!",
                "println!",
                "eprint",
                "dbg!",
                "std::process",
                "process::",
                "std::env",
                "env::",
                "to_scalar",
            ] {
                assert!(!line.contains(token), "{token} at {place}");
            }
            let writes = line.matches("write").count();
            let formatter_writes = line.matches("f.write_str(").count();
            assert_eq!(writes, formatter_writes, "a write at {place}");
        }
    }
}

/// The deployment-local client (`src/local.rs` or `src/local/`, a later
/// part of the crate) carries a signed response only: no source there may
/// name the signer, its request, its key or its seed. Without a local
/// client the check has nothing to read and passes; with one, in either
/// layout, it checks every file.
#[test]
fn the_local_client_never_names_the_signer() {
    for (path, text) in sources(&source_dir())
        .into_iter()
        .filter(|(path, _)| is_local(path))
    {
        for name in [
            "SigningKey",
            "SoftwareSigner",
            "RecoverySigner",
            "SigningRequest",
            "signing_key",
            "seed",
            "sign_challenge",
            "to_scalar",
        ] {
            assert!(!text.contains(name), "{name} in {}", path.display());
        }
    }
}

/// The remote module (`src/remote/`, docs/proposals/operator-cli-remote.md)
/// reads its credential files and nothing else:
///
/// - only [`REMOTE_READING_FILE`] names a file, a reader or `std::io`, but
///   [`REMOTE_NETWORK_FILE`], which may name `std::io` (a socket's reads,
///   writes and error kinds) and no file; the reading file checks the path
///   without following a link, then the opened file again, as the same
///   file by device and inode, with the key file's mode compared to 0600
///   whole (a swap between the checks cannot be tested without a race);
/// - no source writes, creates, removes or renames a file, changes a
///   permission, prints, reads the environment, touches the process, uses
///   `unsafe` or names the signer, its request, its key or a seed in code,
///   nor `ed25519-dalek`;
/// - three exemptions ([`remote_signer_refusal`]): [`REMOTE_SEAM_FILE`]
///   names `rustls`'s trait `SigningKey` (the signer seam, S9c), in the
///   forms of [`SIGNER_SEAM_FORMS`] alone, and implements it nowhere;
///   [`REMOTE_SIGNER_FILE`], the PKCS#11 adapter, names it in its import and
///   its one implementation ([`SIGNER_ADAPTER_FORMS`]), each exactly once,
///   and nowhere else; it is held to every other rule here (no file, no
///   `std::io`); and any of its files may name an issuer key's reference
///   member as its exact JSON string ([`REMOTE_REFERENCE_MEMBER`]);
/// - [`REMOTE_READING_FILE`] also checks the PKCS#11 module before it is
///   loaded (a link refused, the path and the opened file checked, owner
///   root or the effective user, no write bit for group or others) and
///   reads the PIN file as the key file, its owner and mode included; and
///   [`REMOTE_SIGNER_FILE`] calls both before it loads the module, in one
///   place, and logs in once ([`adapter_order_refusal`]);
/// - its unit tests ([`REMOTE_TEST_DIRS`]), which write the files they
///   read, read the shared fixture or stand in for a socket, are held to
///   none of this.
///
/// The check fails if it does not read the module's `mod.rs`, its
/// configuration, [`REMOTE_READING_FILE`], [`REMOTE_NETWORK_FILE`], its
/// TLS configuration, its HTTP parser, its routes, its JSON parser, its
/// reads' shapes, its decisions, its `--body` scanner and its trust source
/// writes (their unit tests too: they write no file and stand in for no
/// socket).
#[test]
fn the_remote_module_reads_its_credential_files_only() {
    let src = source_dir();
    let sources: Vec<(PathBuf, String)> = sources(&src)
        .into_iter()
        .filter(|(path, _)| {
            is_remote(path)
                && !REMOTE_TEST_DIRS
                    .iter()
                    .any(|dir| path.starts_with(src.join(dir)))
        })
        .collect();
    for read in [
        "remote/mod.rs",
        "remote/config.rs",
        REMOTE_READING_FILE,
        REMOTE_NETWORK_FILE,
        REMOTE_SEAM_FILE,
        REMOTE_SIGNER_FILE,
        "remote/http.rs",
        "remote/route.rs",
        "remote/json.rs",
        "remote/reads.rs",
        "remote/decide.rs",
        "remote/decide/tests.rs",
        "remote/body.rs",
        "remote/body/tests.rs",
        "remote/source_write.rs",
        "remote/source_write/tests.rs",
    ] {
        assert!(
            sources.iter().any(|(path, _)| *path == src.join(read)),
            "{read} is read"
        );
    }
    for (path, text) in &sources {
        let reads = *path == src.join(REMOTE_READING_FILE);
        if let Some(refusal) = remote_signer_refusal(&relative_source(path), text) {
            panic!("{refusal}");
        }
        if *path == src.join(REMOTE_SIGNER_FILE)
            && let Some(refusal) = adapter_order_refusal(text)
        {
            panic!("{refusal}");
        }
        for (number, line) in code_lines(text) {
            let place = format!("{}:{number}: {line}", path.display());
            let mut tokens = vec![
                "seed",
                "fs::write",
                "File::create",
                "OpenOptions",
                "create_dir",
                "remove_",
                "rename",
                "set_permissions",
                "std::env",
                "env::",
                "std::process",
                "process::",
                "unsafe ",
                "unsafe{",
                "print!",
                "println!",
                "eprint",
                "dbg!",
                "to_scalar",
            ];
            if !reads {
                tokens.extend(["std::fs", "fs::", "File::"]);
            }
            if !reads && *path != src.join(REMOTE_NETWORK_FILE) {
                tokens.extend(["std::io", "io::"]);
            }
            for token in tokens {
                assert!(!line.contains(token), "{token} at {place}");
            }
        }
        if reads {
            let code = joined_code(text);
            for token in [
                "fs::symlink_metadata(path)",
                "check(&checked,owner,cap)",
                "check(&opened,owner,cap)",
                "same_file(&checked,&opened)",
                "checked.dev()==opened.dev()&&checked.ino()==opened.ino()",
                "metadata.mode()&0o7777!=KEY_FILE_MODE",
                // The PKCS#11 module: checked on its path, without
                // following a link, and once opened, as the same file;
                // owned by root or the effective user; no group or other
                // write bit.
                "constROOT_UID:u32=0;",
                "constGROUP_OTHER_WRITE:u32=0o022;",
                "check_module_metadata(&checked,owner).map_err(failure)?;",
                "check_module_metadata(&opened,owner).map_err(failure)?;",
                "ifuid!=ROOT_UID&&uid!=owner{",
                "ifmode&GROUP_OTHER_WRITE!=0{",
                // The PIN file: read as the key file, its owner and mode
                // checked.
                "letflag=CredentialFlag::Pkcs11PinFile;\
                 letmutbuffer=PinFileBuffer::new([0_u8;MAX_PIN_FILE_BYTES+1]);\
                 letlength=read_file(path,flag,true,&mutbuffer[..])?;",
            ] {
                assert!(code.contains(token), "{token} not in {}", path.display());
            }
            // The link check of the files read and of the module.
            assert_eq!(code.matches("fs::symlink_metadata(path)").count(), 2);
            assert_eq!(code.matches("same_file(&checked,&opened)").count(), 2);
        }
    }
}

/// The scan's signer-name rule ([`remote_signer_refusal`]) passes the
/// module as it is and refuses, in a copy of a source: a second
/// implementation or import of `SigningKey` in the PKCS#11 adapter, or
/// neither; the trait named there in any other form (a comment, a `dyn`, a
/// path, an alias); the adapter's forms in any other remote file, the seam
/// file and the adapter's unit tests included; and an implementation in
/// the seam file.
// Mutants, in `remote_signer_refusal`: the adapter's two forms counted as
// "at least once" (a second implementation or import taken) or not
// counted (neither taken); the adapter's exemption keyed on the file's
// name alone (`remote/tls/pkcs11.rs`, `remote/other/pkcs11.rs`) or given
// to every remote file; the seam's forms removed in the adapter too (a
// `dyn SigningKey` there taken); the seam file's `impl` check dropped; any
// of the seven names dropped from `REMOTE_SIGNER_NAMES`. The order of the
// adapter's open is the next test's.
#[test]
fn the_signer_trait_is_named_in_the_seam_and_the_adapter_only() {
    let src = source_dir();
    let read = |relative: &str| std::fs::read_to_string(src.join(relative)).unwrap();
    let adapter = read(REMOTE_SIGNER_FILE);
    let seam = read(REMOTE_SEAM_FILE);
    assert_eq!(remote_signer_refusal(REMOTE_SIGNER_FILE, &adapter), None);
    assert_eq!(remote_signer_refusal(REMOTE_SEAM_FILE, &seam), None);
    assert_eq!(
        relative_source(&src.join("remote").join("pkcs11.rs")),
        REMOTE_SIGNER_FILE
    );

    let [import, implementation] = SIGNER_ADAPTER_FORMS;
    for (copy, refusal) in [
        (
            format!("{adapter}\n{implementation}}}\n"),
            format!("{implementation} 2 times in {REMOTE_SIGNER_FILE}"),
        ),
        (
            format!("{import}\n{adapter}"),
            format!("{import} 2 times in {REMOTE_SIGNER_FILE}"),
        ),
        (
            adapter.replace(implementation, "impl Other for Pkcs11Key {"),
            format!("{implementation} 0 times in {REMOTE_SIGNER_FILE}"),
        ),
        (
            adapter.replace(import, "use rustls::sign::Signer;"),
            format!("{import} 0 times in {REMOTE_SIGNER_FILE}"),
        ),
    ] {
        assert_eq!(
            remote_signer_refusal(REMOTE_SIGNER_FILE, &copy),
            Some(refusal)
        );
    }
    for extra in [
        "// SigningKey",
        "fn seam(_: &dyn SigningKey) {}",
        "impl rustls::sign::SigningKey for Other {}",
        "impl SigningKey for Other {}",
        "use rustls::sign::SigningKey as Seam;",
        "fn key() -> SoftwareSigner {}",
        "fn key() -> RecoverySigner {}",
        "fn request() -> SigningRequest {}",
        "let signing_key = 0;",
        "sign_challenge();",
        "use ed25519_dalek as curve;",
    ] {
        assert!(
            remote_signer_refusal(REMOTE_SIGNER_FILE, &format!("{adapter}\n{extra}\n")).is_some(),
            "{extra}"
        );
    }
    let forms = format!("{import}\n{implementation}}}\n");
    for relative in [
        "remote/client.rs",
        "remote/credential.rs",
        "remote/mod.rs",
        "remote/pkcs11/tests.rs",
        "remote/tls/pkcs11.rs",
        "remote/other/pkcs11.rs",
        REMOTE_SEAM_FILE,
    ] {
        assert!(
            remote_signer_refusal(relative, &forms).is_some(),
            "{relative}"
        );
        assert!(
            remote_signer_refusal(relative, implementation).is_some(),
            "{relative}"
        );
    }
    assert_eq!(
        remote_signer_refusal(REMOTE_SEAM_FILE, &format!("{seam}\n{implementation}}}\n")),
        Some(format!("impl SigningKey in {REMOTE_SEAM_FILE}"))
    );
}

/// The issuer key's reference member ([`REMOTE_REFERENCE_MEMBER`]) passes
/// the scan's signer-name rule as that exact JSON string in a file of the
/// remote module, once or more, alone or within a raw JSON text; every
/// other spelling of a signer name there is refused, and the string itself
/// outside the remote module.
// Mutants, in `remote_signer_refusal`: the exemption dropped (the module's
// own writes refused); keyed on a looser form (the bare name, the name
// without its closing quote, `signing_key` itself), so that a comment, an
// identifier, a longer name or an escaped string passes; given to every
// file, not to the remote module's only.
#[test]
fn the_issuer_key_reference_is_named_as_its_member_only() {
    let module = "remote/issuer_key_write.rs";
    let member = REMOTE_REFERENCE_MEMBER;
    for taken in [
        format!("const MEMBER: &str = {member};\n"),
        format!("let body = r#\"{{{member}:\"issuer.pem\"}}\"#;\n"),
        format!("/// Its {member} member.\nfn f() -> &'static str {{ {member} }}\n"),
    ] {
        assert_eq!(remote_signer_refusal(module, &taken), None, "{taken}");
        assert_eq!(remote_signer_refusal("remote/reads.rs", &taken), None);
    }
    let bare = member.trim_matches('"');
    for refused in [
        format!("// the {bare} of a key\n"),
        format!("let {bare} = 0;\n"),
        format!("fn {bare}() {{}}\n"),
        format!("let name = \"{bare}s\";\n"),
        format!("let body = \"{{\\\"{bare}\\\":1}}\";\n"),
        format!("let name = '{bare}';\n"),
        "let signing_key = 0;\n".to_owned(),
        "let name = \"signing_key\";\n".to_owned(),
        "fn key() -> SigningKey {}\n".to_owned(),
        format!("let name = {member};\nlet signing_key = 0;\n"),
        format!("let name = {member};\n// SigningKey\n"),
    ] {
        assert!(
            remote_signer_refusal(module, &refused).is_some(),
            "{refused}"
        );
    }
    for relative in ["lib.rs", "recovery/mod.rs", "bin/skyoauth-operator/args.rs"] {
        assert!(
            remote_signer_refusal(relative, &format!("const MEMBER: &str = {member};\n")).is_some(),
            "{relative}"
        );
    }
}

/// The scan's rule of the adapter's open ([`adapter_order_refusal`])
/// passes the adapter as it is and refuses, in a copy of it: the module
/// file's check or the PIN file's read removed, kept only in a comment,
/// made twice, moved after the module's load, or the two swapped; a second
/// load, or another constructor of the context; no login, or a second.
// Mutants: in the adapter, `credential::check_module(module)?;` deleted
// (which the library's unit tests and the rest of the scan let pass), or
// moved after `Pkcs11::new`; the PIN read moved after the load; a second
// `Pkcs11::new` or `.login(` added. In `adapter_order_refusal`: a count
// taken as "at least once"; the order of the checks or of the load not
// compared; the rule not applied to the adapter.
#[test]
fn the_adapter_checks_its_files_before_it_loads_the_module_and_logs_in_once() {
    let src = source_dir();
    let adapter = std::fs::read_to_string(src.join(REMOTE_SIGNER_FILE)).unwrap();
    assert_eq!(adapter_order_refusal(&adapter), None);
    let [module, pin] = ADAPTER_CHECKS;
    // The two lines as the adapter writes them, with their whitespace.
    let module_line = "credential::check_module(module)?;";
    let pin_line = "let pin = credential::read_pin(pin_file)?;";
    // A place after the load and the module's initialization.
    let later = "let mut started = Started {";
    for line in [module_line, pin_line, later] {
        assert_eq!(adapter.matches(line).count(), 1, "{line}");
    }
    // The adapter with `line` moved after the load.
    let after = |line: &str| {
        adapter
            .replace(line, "")
            .replace(later, &format!("{line}\n{later}"))
    };
    let pin_count = |count: usize| format!("{pin} {count} times in {REMOTE_SIGNER_FILE}");
    let module_count = |count: usize| format!("{module} {count} times in {REMOTE_SIGNER_FILE}");
    let load_count = |count: usize| format!("{ADAPTER_LOAD} {count} times in {REMOTE_SIGNER_FILE}");
    let login_count =
        |count: usize| format!("{ADAPTER_LOGIN} {count} times in {REMOTE_SIGNER_FILE}");
    let new_count = |count: usize| format!("Pkcs11::new {count} times in {REMOTE_SIGNER_FILE}");
    for (copy, refusal) in [
        // The mutant that the rest of the scan and the unit tests let pass.
        (adapter.replace(module_line, ""), module_count(0)),
        (
            adapter.replace(module_line, &format!("// {module_line}")),
            module_count(0),
        ),
        (
            adapter.replace(module_line, &format!("{module_line}\n{module_line}")),
            module_count(2),
        ),
        (adapter.replace(pin_line, ""), pin_count(0)),
        (
            adapter.replace(pin_line, &format!("{pin_line}\n{pin_line}")),
            pin_count(2),
        ),
        (
            after(module_line),
            format!("{ADAPTER_LOAD} before {module} in {REMOTE_SIGNER_FILE}"),
        ),
        (
            after(pin_line),
            format!("{ADAPTER_LOAD} before {pin} in {REMOTE_SIGNER_FILE}"),
        ),
        (
            adapter
                .replace(module_line, "MODULE")
                .replace(pin_line, module_line)
                .replace("MODULE", pin_line),
            format!("{pin} before {module} in {REMOTE_SIGNER_FILE}"),
        ),
        (
            format!("{adapter}\nfn again(module: &Path) {{ Pkcs11::new(module); }}\n"),
            new_count(2),
        ),
        (
            format!("{adapter}\nfn again() {{ Pkcs11::new_from_self(); }}\n"),
            new_count(2),
        ),
        (
            adapter.replace("Pkcs11::new(module)", "Pkcs11::new(&module)"),
            load_count(0),
        ),
        (
            format!("{adapter}\nfn again(session: &Session) {{ session.login(user, None); }}\n"),
            login_count(2),
        ),
        (
            adapter.replace("session.login(", "session.log_in("),
            login_count(0),
        ),
        // A second try through the raw login, which `.login(` does not
        // match; or the one login made through it.
        (
            format!(
                "{adapter}\nfn again(session: &Session) {{ session.login_with_raw(user, &pin); \
                 }}\n"
            ),
            format!("{ADAPTER_RAW_LOGIN} in {REMOTE_SIGNER_FILE}"),
        ),
        (
            adapter.replace("session.login(", "session.login_with_raw("),
            format!("{ADAPTER_RAW_LOGIN} in {REMOTE_SIGNER_FILE}"),
        ),
    ] {
        assert_eq!(adapter_order_refusal(&copy), Some(refusal));
    }
}

/// The remote module's configuration values show nothing of what they
/// hold in their `Debug` (they have no `Display`), and its value errors
/// none of the value refused.
// Mutant: a derived `Debug` on `Endpoint`, `Host`, `ServerName`,
// `InstanceId`, `PathValue`, `RequestDigest` or `ExpectedRevision`; a
// `ValueError` message that repeats the value.
#[test]
fn no_remote_configuration_value_is_shown() {
    use skyoauth_operator::remote::{
        Endpoint, ExpectedRevision, InstanceId, PathValue, RequestDigest, ServerName,
    };
    let endpoint = Endpoint::parse("sentinel-7f3a.example:8443").unwrap();
    let v6 = Endpoint::parse("[fd00::7f3a]:8443").unwrap();
    let v4 = Endpoint::parse("192.0.2.173:8443").unwrap();
    let name = ServerName::parse("name-sentinel.example").unwrap();
    let instance = InstanceId::parse("019a9f3c-5b2e-7c41-9d8e-00000007f3a1").unwrap();
    let tenant = PathValue::parse("ten_sentinel-7f3a").unwrap();
    let digest = RequestDigest::parse("sentinel-7f3aAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").unwrap();
    let revision = ExpectedRevision::parse("8443").unwrap();
    let mut shown = Vec::new();
    for value in [
        &tenant as &dyn Debug,
        &digest,
        &revision,
        &endpoint,
        &v6,
        &v4,
        endpoint.host(),
        v6.host(),
        &ServerName::of_host(v4.host()),
        &name,
        &instance,
    ] {
        shown.extend(debugs(value));
    }
    for refused in [
        Endpoint::parse("sentinel-7f3a.example").unwrap_err(),
        Endpoint::parse("sentinel-7f3a.example:98443").unwrap_err(),
        ServerName::parse("sentinel_7f3a.example").unwrap_err(),
        InstanceId::parse("SENTINEL-7f3a").unwrap_err(),
        PathValue::parse("SENTINEL-7f3a").unwrap_err(),
        RequestDigest::parse("sentinel-7f3a").unwrap_err(),
        ExpectedRevision::parse("08443").unwrap_err(),
    ] {
        shown.extend(shown_error(&refused));
    }
    for text in &shown {
        for needle in [
            "sentinel", "SENTINEL", "7f3a", "8443", "173", "fd00", "019a9f3c",
        ] {
            assert!(!text.contains(needle), "{needle} in {text:?}");
        }
    }
}

/// The binary's file that signs (`sign`), the one place in it that may
/// name the signer or `sign_challenge`.
const BIN_SIGNING_FILE: &str = "cmd_sign.rs";

/// The binary's file that reads the seed file.
const BIN_SEED_FILE: &str = "seed_file.rs";

/// The binary's file that writes `sign`'s `--out` and `keygen`'s two
/// files, the one place in it that may open a file for writing.
const BIN_OUT_FILE: &str = "out_file.rs";

/// The binary's files that may name a seed: the flag and its help
/// (`args.rs`), the documentation of the exit codes (`main.rs`), the
/// signing and the reading of the seed file.
const BIN_SEED_NAMING_FILES: [&str; 4] = ["args.rs", "main.rs", BIN_SIGNING_FILE, BIN_SEED_FILE];

/// The binary (`src/bin/`) checks artifacts, and signs in one place only
/// (relaxed for `sign`, deliberately and narrowly):
///
/// - only [`BIN_SIGNING_FILE`] names `SoftwareSigner` or `sign_challenge`,
///   and only [`BIN_SEED_NAMING_FILES`] name a seed; no source names a
///   signing key, the `RecoverySigner` trait, its request or the secret
///   scalar;
/// - only [`BIN_OUT_FILE`] opens a file to write it (`OpenOptions`), and
///   only with `create_new(true)`: never `create(true)`, `truncate` or
///   `append`, so no existing file is overwritten, and synchronizes it
///   (`sync_all`, which no test can observe); no source writes a file
///   otherwise (`fs::write`, `File::create`), creates a directory or renames
///   anything; only [`BIN_OUT_FILE`] removes a file or changes a mode, each
///   in one place (`keygen`'s: the mode of a file it has just created, and
///   the removal of what a failed run created);
/// - [`BIN_SEED_FILE`] derives nothing and formats nothing with `Debug`,
///   so the seed's bytes have no way into a message, and it checks the
///   path without following a link and the opened file again, as the same
///   file (a swap between the two cannot be tested without a race);
/// - none reads the environment (its only input from the process is its
///   arguments), none uses `unsafe`, which its `main.rs` forbids, and none
///   prints with a macro that panics when the output is closed (`print!`,
///   `println!`, `eprint!`, `eprintln!`, `dbg!`).
///
/// The check fails if it does not read the binary's `main.rs` and each of
/// the files named above.
#[test]
fn the_binary_signs_and_writes_only_in_sign() {
    let sources: Vec<(PathBuf, String)> = sources(&source_dir())
        .into_iter()
        .filter(|(path, _)| is_bin(path))
        .collect();
    let file_name = |path: &Path| path.file_name().unwrap().to_str().unwrap().to_owned();
    for read in [
        "main.rs",
        "args.rs",
        BIN_SIGNING_FILE,
        BIN_SEED_FILE,
        BIN_OUT_FILE,
    ] {
        assert!(
            sources
                .iter()
                .any(|(path, _)| path.ends_with(Path::new(BINARY).join(read))),
            "the binary's {read} is read"
        );
    }
    assert!(
        sources.iter().any(|(path, text)| path.ends_with("main.rs")
            && text.lines().any(|line| line == "#![forbid(unsafe_code)]")),
        "the binary forbids unsafe code"
    );
    for (path, text) in &sources {
        let name = file_name(path);
        let mut forbidden = vec![
            "SigningKey",
            "RecoverySigner",
            "SigningRequest",
            "signing_key",
            "to_scalar",
        ];
        if name != BIN_SIGNING_FILE {
            forbidden.extend(["SoftwareSigner", "sign_challenge"]);
        }
        if !BIN_SEED_NAMING_FILES.contains(&name.as_str()) {
            forbidden.push("seed");
        }
        // The library's refusal `SignError::OtherSigningKey`, which the
        // signing file maps to `refused (KeyMismatch)`, names no key type:
        // it is the one name with `SigningKey` in it allowed there.
        let checked = if name == BIN_SIGNING_FILE {
            text.replace("SignError::OtherSigningKey", "")
        } else {
            text.clone()
        };
        for word in forbidden {
            assert!(!checked.contains(word), "{word} in {}", path.display());
        }
        for (number, line) in code_lines(text) {
            let place = format!("{}:{number}: {line}", path.display());
            let mut tokens = vec![
                "fs::write",
                "File::create",
                "create_dir",
                "remove_dir",
                "rename",
                "env::var",
                "env::set",
                "env::current",
                "unsafe ",
                "unsafe{",
                "print!",
                "println!",
                "eprint",
                "dbg!",
            ];
            if name != BIN_OUT_FILE {
                tokens.extend(["OpenOptions", "remove_", "set_permissions"]);
            }
            if name == BIN_SEED_FILE {
                tokens.extend(["derive", ":?"]);
            }
            for token in tokens {
                assert!(!line.contains(token), "{token} at {place}");
            }
        }
        if name == BIN_SEED_FILE {
            // The link check, the recheck of the opened file and its Unix
            // comparison by device and inode, which no test can reach
            // without a race.
            let code = joined_code(text);
            for token in [
                "fs::symlink_metadata(path)",
                "check(flag,max,&opened,&owner)?;",
                "same_file(&checked,&opened)",
                "checked.dev()==opened.dev()&&checked.ino()==opened.ino()",
            ] {
                assert!(code.contains(token), "{token} not in {}", path.display());
            }
        }
        if name == BIN_OUT_FILE {
            let code = joined_code(text);
            assert!(
                code.contains(".create_new(true)"),
                "{} creates its file new",
                path.display()
            );
            assert!(
                code.contains(".and_then(|()|file.sync_all())"),
                "{} synchronizes its file before success",
                path.display()
            );
            for token in [".create(true)", "truncate", "append"] {
                assert!(!code.contains(token), "{token} in {}", path.display());
            }
            // The one mode change is on the file just created, the one
            // removal is of a `keygen` output.
            for token in [
                "file.set_permissions(Permissions::from_mode(output.mode))",
                "std::fs::remove_file(output.path)",
            ] {
                assert_eq!(code.matches(token).count(), 1, "{token}");
            }
            for token in ["set_permissions", "remove_"] {
                assert_eq!(code.matches(token).count(), 1, "{token}");
            }
        }
    }
}

/// The attributes right above the line of `item` in `lines`.
fn attributes_above<'a>(lines: &[&'a str], item: &str) -> Vec<&'a str> {
    let at = lines
        .iter()
        .position(|line| line.starts_with(item))
        .unwrap_or_else(|| panic!("no {item}"));
    lines[..at]
        .iter()
        .rev()
        .take_while(|line| line.starts_with("///") || line.starts_with("#["))
        .copied()
        .filter(|line| line.starts_with("#["))
        .collect()
}

/// The `impl` lines of `sign.rs` that name `name`, sorted.
fn impls_of<'a>(lines: &[&'a str], name: &str) -> Vec<&'a str> {
    let mut impls: Vec<&str> = lines
        .iter()
        .filter(|line| line.starts_with("impl") && line.contains(name))
        .map(|line| line.trim_end_matches(" {"))
        .collect();
    impls.sort_unstable();
    impls
}

/// `SoftwareSigner` derives nothing, implements only `Debug` (by hand) and
/// `RecoverySigner` and `RecoverySignerV2`, and its fields have no
/// visibility; its signing key is named only where it is declared, made,
/// stored, signs (once per request format) and gives its public key; no
/// function in `sign.rs` returns a seed or a signing key. A
/// `SigningRequest` is made in one place, `sign_challenge`, and a
/// `SigningRequestV2` in one, `sign_challenge_v2`; each has a private
/// field, derives nothing and has only `Debug` and its `message` accessor.
#[test]
fn software_signer_source_has_no_way_out_for_the_seed() {
    let path = source_dir().join("recovery").join("sign.rs");
    let text = std::fs::read_to_string(&path).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    let code = joined_code(&text);

    assert_eq!(
        attributes_above(&lines, "pub struct SoftwareSigner"),
        Vec::<&str>::new()
    );
    assert_eq!(
        impls_of(&lines, "SoftwareSigner"),
        [
            "impl RecoverySigner for SoftwareSigner",
            "impl RecoverySignerV2 for SoftwareSigner",
            "impl SoftwareSigner",
            "impl fmt::Debug for SoftwareSigner",
        ]
    );
    // The fields, with no visibility at all.
    assert!(
        code.contains(
            "pubstructSoftwareSigner{signing_key:SigningKey,public_key:RecoveryPublicKey,}"
        ),
        "SoftwareSigner's fields changed or gained a visibility"
    );
    // Every use of the signing key, each exactly as often as listed: it
    // signs twice, a request of each format.
    let uses = [
        ("pubstructSoftwareSigner{signing_key:SigningKey,", 1),
        ("letsigning_key=SigningKey::from_bytes(seed);", 1),
        (
            "RecoveryPublicKey::from_bytes(signing_key.verifying_key().as_bytes())?;",
            1,
        ),
        ("Ok(Self{signing_key,public_key,})", 1),
        ("self.signing_key.try_sign(request.message())", 2),
    ];
    for (allowed, times) in uses {
        assert_eq!(code.matches(allowed).count(), times, "{allowed}");
    }
    assert_eq!(
        code.matches("signing_key").count(),
        uses.iter().map(|(_, times)| times).sum::<usize>(),
        "the signing key is used other than to be made, stored, sign and give its public key"
    );
    // It signs a request of the format v2 only in `sign_v2`, a v1 request
    // only in `sign`.
    assert!(code.contains(
        "fnsign(&self,request:&SigningRequest<'_>)->Result<[u8;SIGNATURE_LENGTH],SignerError>{self.signing_key.try_sign(request.message())"
    ));
    assert!(code.contains(
        "fnsign_v2(&self,request:&SigningRequestV2<'_>,)->Result<[u8;SIGNATURE_LENGTH],SignerError>{self.signing_key.try_sign(request.message())"
    ));

    assert_eq!(
        attributes_above(&lines, "pub struct SigningRequest"),
        Vec::<&str>::new()
    );
    assert_eq!(
        impls_of(&lines, "SigningRequest"),
        [
            "impl fmt::Debug for SigningRequest<'_>",
            "impl fmt::Debug for SigningRequestV2<'_>",
            "impl<'a> SigningRequest<'a>",
            "impl<'a> SigningRequestV2<'a>",
        ]
    );
    assert!(
        code.contains("pubstructSigningRequest<'a>{message:&'a[u8],}"),
        "SigningRequest's field changed or gained a visibility"
    );
    assert!(
        code.contains(
            "impl<'a>SigningRequest<'a>{pubconstfnmessage(&self)->&'a[u8]{self.message}}"
        )
    );
    assert_eq!(
        code.matches("SigningRequest{").count(),
        1,
        "a SigningRequest is made elsewhere than in sign_challenge"
    );
    assert!(code.contains(
        "letrequest=SigningRequest{message:checked.message(),};letsignature=signer.sign(&request)"
    ));
    assert!(!code.contains("->SigningRequest"));

    // The same for `SigningRequestV2`, made only in `sign_challenge_v2`
    // and in the pair's own entry point, `sign_challenge_pair`.
    assert_eq!(
        attributes_above(&lines, "pub struct SigningRequestV2"),
        Vec::<&str>::new()
    );
    assert!(
        code.contains("pubstructSigningRequestV2<'a>{message:&'a[u8],}"),
        "SigningRequestV2's field changed or gained a visibility"
    );
    assert!(
        code.contains(
            "impl<'a>SigningRequestV2<'a>{pubconstfnmessage(&self)->&'a[u8]{self.message}}"
        )
    );
    assert_eq!(
        code.matches("SigningRequestV2{").count(),
        2,
        "a SigningRequestV2 is made elsewhere than in sign_challenge_v2 and sign_challenge_pair"
    );
    assert!(code.contains(
        "letrequest=SigningRequestV2{message:checked.message(),};letsignature=signer.sign_v2(&request)"
    ));
    assert!(code.contains(
        "letrequest=SigningRequestV2{message:checked.message(),};letsignature=signer.sign(&request)"
    ));

    for (number, line) in code_lines(&text) {
        for token in [
            "-> [u8; 32]",
            "-> &[u8; 32]",
            "-> SigningKey",
            "-> &SigningKey",
            "SecretKey",
            "to_bytes()",
            "as_bytes()",
            "to_scalar",
            "to_keypair",
            "unsafe",
        ] {
            // A signature's `to_bytes()` is the one allowed.
            if token == "to_bytes()" && line.contains("signature.to_bytes()") {
                continue;
            }
            // Public key bytes: the verifying key's, and a recovery public
            // key's when it is decoded (as an Ed25519 key's 32 bytes, its
            // encoding a slice since a pair's is longer).
            if token == "as_bytes()"
                && (line.contains("verifying_key().as_bytes()")
                    || line.contains("VerifyingKey::from_bytes(key.as_bytes())")
                    || line
                        .contains("<&[u8; RECOVERY_PUBLIC_KEY_LENGTH]>::try_from(key.as_bytes())"))
            {
                continue;
            }
            assert!(!line.contains(token), "{token} at sign.rs:{number}: {line}");
        }
    }
    // A signer is usable as a trait object.
    let mut seed = SEED;
    let signer = SoftwareSigner::from_seed(&mut seed).unwrap();
    let object: &dyn RecoverySigner = &signer;
    assert_eq!(object.public_key(), signer.public_key());
}

/// `SigningRequest` has none of the traits that would let a caller copy,
/// make or show one.
#[test]
fn signing_request_has_no_trait_to_copy_or_make_it() {
    for (name, has) in traits_of!(SigningRequest<'static>) {
        assert!(!has, "SigningRequest implements {name}");
    }
    for (name, has) in traits_of!(SigningRequestV2<'static>) {
        assert!(!has, "SigningRequestV2 implements {name}");
    }
}

/// Compiles only for a type that is wiped on drop.
const fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

/// The types that hold the seed are wiped on drop, checked at compile time
/// (this target does not build otherwise): `ed25519-dalek`'s `SigningKey`,
/// which a `SoftwareSigner` holds, only with the crate's `zeroize` feature,
/// and the `Zeroizing` arrays of the binary's seed file buffer (129 bytes)
/// and seed (32 bytes). The library checks `SigningKey` and the binary its
/// own types the same way at compile time, so neither builds otherwise;
/// [`the_seed_is_wiped_in_the_source`] pins those checks.
#[test]
fn the_seed_holders_are_wiped_on_drop() {
    const {
        assert_zeroize_on_drop::<SigningKey>();
        assert_zeroize_on_drop::<Zeroizing<[u8; SEED_FILE_BUFFER_BYTES]>>();
        assert_zeroize_on_drop::<Zeroizing<[u8; 32]>>();
    }
}

/// The size of the binary's seed file buffer: the 128-byte cap and one
/// byte to detect a larger file.
const SEED_FILE_BUFFER_BYTES: usize = 129;

/// `SoftwareSigner::from_seed` wipes the caller's seed, in place, once its
/// signing key is made, observed through the caller's array, still alive:
/// for each test key, the signer has that key's public key (so the key was
/// made before the wipe, not from the zero seed) and the array lent to it
/// is all zeros after. (A freed memory cannot be read without `unsafe`, so
/// the wipes on drop are held by the compile-time and source checks.)
#[test]
fn from_seed_wipes_the_seed_it_is_lent() {
    let zero_key = SoftwareSigner::from_seed(&mut [0_u8; 32])
        .unwrap()
        .public_key();
    let keys = recovery_fixture(TEST_KEY_FIXTURE);
    for key in list(&keys, "keys") {
        let name = text(key, "name");
        let mut seed: [u8; 32] = unhex(text(key, "seed")).try_into().expect("32 bytes");
        assert_ne!(seed, [0_u8; 32], "{name}");
        let signer = SoftwareSigner::from_seed(&mut seed).unwrap();
        assert_eq!(seed, [0_u8; 32], "{name}: the seed lent is not wiped");
        assert_eq!(
            signer.public_key().to_hex(),
            text(key, "public_key"),
            "{name}"
        );
        assert_ne!(signer.public_key(), zero_key, "{name}");
    }
}

/// The text of the binary's source file `name`.
fn bin_source(name: &str) -> String {
    let path = source_dir().join(BIN_DIR).join(BINARY).join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

/// The text of `code` (see [`joined_code`]) from the end of `header`,
/// which must end with `{` and occur once, to its matching `}`, both
/// excluded.
fn body_of<'a>(code: &'a str, header: &str) -> &'a str {
    assert!(header.ends_with('{'), "{header}");
    assert_eq!(code.matches(header).count(), 1, "{header}");
    let start = code.find(header).unwrap() + header.len();
    let mut depth = 1_usize;
    for (at, character) in code[start..].char_indices() {
        match character {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return &code[start..start + at];
                }
            }
            _ => {}
        }
    }
    panic!("no end of {header}");
}

/// Where nothing can be observed, the source holds each wipe of the seed:
///
/// - the manifest builds `ed25519-dalek` with `zeroize`, and `zeroize`
///   without its default `alloc` and without `derive`;
/// - `sign.rs` requires `SigningKey` to be wiped on drop at compile time,
///   and `SoftwareSigner::from_seed` (its body pinned) borrows the seed and
///   wipes it right after its signing key is made, before the public key
///   is checked, so on every return;
/// - the binary's seed file reader reads into a `Buffer`, a `Zeroizing`
///   checked at compile time to be wiped on drop, and decodes the seed in
///   place (its body pinned) into the caller's `Seed`, likewise checked;
///   it declares no other array type, returns no array, and makes no copy
///   of the bytes or the seed: no dereference of either, no `String`,
///   `Vec`, `Box`, `to_vec`, `to_owned`, `into_owned`, `from_utf8`,
///   `collect`, `copied`, `cloned`, `clone`, `Copy` or `mem::`;
/// - `sign_ed25519`, which holds the seed and the signer, is pinned: the seed
///   is a `Seed`, read in place and lent to `from_seed`, never dereferenced,
///   dropped by hand or copied; the signer is borrowed from its `Result`,
///   never moved out of it.
#[test]
fn the_seed_is_wiped_in_the_source() {
    let manifest =
        std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml")).unwrap();
    let manifest_lines: Vec<&str> = manifest.lines().collect();
    for line in [
        r#"ed25519-dalek = { version = "3.0.0", default-features = false, features = ["zeroize"] }"#,
        r#"zeroize = { version = "1.9.2", default-features = false }"#,
    ] {
        assert!(manifest_lines.contains(&line), "the manifest lacks {line}");
    }
    assert_eq!(
        manifest_lines
            .iter()
            .filter(|line| line.starts_with("zeroize") || line.starts_with("ed25519-dalek"))
            .count(),
        2,
        "zeroize or ed25519-dalek is declared more than once"
    );

    let sign = joined_code(
        &std::fs::read_to_string(source_dir().join("recovery").join("sign.rs")).unwrap(),
    );
    for token in [
        "usezeroize::{Zeroizeas_,ZeroizeOnDrop};",
        "constfnassert_wiped_on_drop<T:ZeroizeOnDrop>(){}",
        "const_:()=assert_wiped_on_drop::<SigningKey>();",
    ] {
        assert!(sign.contains(token), "sign.rs lacks {token}");
    }
    assert_eq!(
        body_of(
            &sign,
            "pubfnfrom_seed(seed:&mut[u8;32])->Result<Self,KeyError>{"
        ),
        "letsigning_key=SigningKey::from_bytes(seed);\
         seed.zeroize();\
         letpublic_key=RecoveryPublicKey::from_bytes(signing_key.verifying_key().as_bytes())?;\
         Ok(Self{signing_key,public_key,})",
        "from_seed changed"
    );
    assert_eq!(sign.matches("zeroize()").count(), 1);

    let seed_file = joined_code(&bin_source(BIN_SEED_FILE));
    for token in [
        "usezeroize::{ZeroizeOnDrop,Zeroizing};",
        "pubtypeSeed=Zeroizing<[u8;SEED_BYTES]>;",
        "typeBuffer=Zeroizing<[u8;MAX_SEED_FILE_BYTES+1]>;",
        "constfnassert_wiped_on_drop<T:ZeroizeOnDrop>(){}",
        "const_:()={assert_wiped_on_drop::<Seed>();assert_wiped_on_drop::<Buffer>();\
         assert_wiped_on_drop::<KeyFileBuffer>();};",
        "pubtypeKeyFileBuffer=Zeroizing<[u8;MAX_KEY_FILE_BYTES+1]>;",
        "letmutbuffer=Buffer::new([0_u8;MAX_SEED_FILE_BYTES+1]);",
        "file.read(&mutbuffer[length..])",
        "decode(&buffer[..length],seed)",
    ] {
        assert!(seed_file.contains(token), "{BIN_SEED_FILE} lacks {token}");
    }
    let read = body_of(
        &seed_file,
        "pubfnread(path:&Path,seed:&mutSeed)->Result<(),Failure>{",
    );
    // The seed is named twice: lent to `decode`, and in the refusal's
    // fixed text ("not a seed").
    assert_eq!(
        (read.matches("seed").count(), read.matches(",seed)").count()),
        (2, 1),
        "read uses its seed other than to decode into it"
    );
    // The buffer is named three times: made, lent to `read_protected` (the
    // file checks and the bounded read, shared with the pair's key file)
    // and lent to `decode`.
    assert_eq!(
        read.matches("buffer").count(),
        3,
        "read uses its buffer otherwise"
    );
    assert!(read.contains("read_protected(FLAG,path,&mutbuffer[..])"));
    assert_eq!(
        body_of(
            &seed_file,
            "fndecode(bytes:&[u8],seed:&mut[u8;SEED_BYTES])->Option<()>{"
        ),
        "letdigits=bytes.strip_suffix(b\"\\n\").unwrap_or(bytes);\
         let(pairs,rest)=digits.as_chunks::<2>();\
         ifpairs.len()!=SEED_BYTES||!rest.is_empty(){returnNone;}\
         for(byte,[high,low])inseed.iter_mut().zip(pairs){\
         *byte=(hex_digit(*high)?<<4)|hex_digit(*low)?;}\
         Some(())",
        "decode changed"
    );
    assert_eq!(
        seed_file.matches("[0_u8;").count(),
        1,
        "{BIN_SEED_FILE} declares an array other than its buffer"
    );
    // The seed's, the seed buffer's and the pair key file buffer's types,
    // and decode's seed parameter.
    assert_eq!(
        seed_file.matches("[u8;").count(),
        4,
        "{BIN_SEED_FILE} names an array type other than its seed's and its buffers'"
    );
    for token in [
        "*seed",
        "*buffer",
        "->[u8",
        "Option<[u8",
        "String",
        "Vec",
        "Box",
        "to_vec",
        "to_owned",
        "into_owned",
        "from_utf8",
        "collect",
        "copied",
        "cloned",
        "clone",
        "Copy",
        "mem::",
    ] {
        assert!(!seed_file.contains(token), "{token} in {BIN_SEED_FILE}");
    }

    let cmd_sign = joined_code(&bin_source(BIN_SIGNING_FILE));
    assert_eq!(
        body_of(
            &cmd_sign,
            "fnsign_ed25519(path:&Path,verified:&VerifiedChallengeV2<'_>)->Result<Signed,Failure>{"
        ),
        "letmutseed=seed_file::Seed::default();\
         seed_file::read(path,&mutseed)?;\
         letsigner=SoftwareSigner::from_seed(&mutseed);\
         letsigner=match&signer{\
         Ok(signer)=>signer,\
         Err(err)=>{returnErr(Failure::Refused(format!(\
         \"--seed-file:theseed'spublickeyisrefused({err:?}):{err}\"\
         )));}};\
         letsigned=sign_challenge_v2(verified,signer).map_err(sign_refusal)?;\
         Ok(Signed{\
         operation_id:signed.operation_id().to_owned(),\
         signature:signed.signature().to_vec(),\
         })",
        "{BIN_SIGNING_FILE}'s signing block changed"
    );
    assert_eq!(cmd_sign.matches("seed_file::Seed").count(), 1);
    for token in ["*seed", "drop(", "[0_u8;", "[u8;", "clone", "Copy", "mem::"] {
        assert!(!cmd_sign.contains(token), "{token} in {BIN_SIGNING_FILE}");
    }
}
