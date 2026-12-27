//! The vendored known-answer vectors (section 8) under
//! `tests/conformance/fixtures/_recovery/vendor/`, for both halves of the
//! pair: Wycheproof's `mldsa_87_verify_test.json`,
//! `mldsa_87_sign_seed_test.json` and `ecdsa_secp384r1_sha384_p1363_test.json`,
//! and NIST ACVP's ML-DSA-87 key generation and signature verification.
//!
//! Each half is checked through the pair: the other half is made here
//! over the same message by a test pair's key with the provider, and the
//! two are encoded and given to [`verify_pair_signature`]; the key is the
//! vector's half in a test pair's public encoding, given to
//! [`PairPublicKey::from_bytes`]. A key from a seed is [`PairSigner::from_seeds`]'s.
//! The Wycheproof ML-DSA keys the weak-key guard refuses (their `t1` has no
//! coefficient outside {0, 1, 1022, 1023}) are run against the provider
//! alone. Out of scope, and counted: a test with a non-empty context
//! (empty context only, ruled), and a sign-seed test given only `mu`,
//! which the public interface does not take.

use std::collections::BTreeSet;

use aws_lc_rs::{
    rand::SystemRandom,
    signature::{
        ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair, ML_DSA_87, ML_DSA_87_SIGNING,
        ParsedPublicKey, PqdsaKeyPair,
    },
};
use serde_json::Value;
use skyoauth_operator::recovery::{
    MLDSA87_PUBLIC_KEY_LENGTH, MLDSA87_SIGNATURE_LENGTH, P384_POINT_LENGTH, PAIR_PUBLIC_KEY_LENGTH,
    PairKeyError, PairPublicKey, PairSigner, verify_pair_signature,
};

use super::{MINIMUM_STRONG_COEFFICIENTS, TestPair, strong_coefficients, test_pair};
use crate::support::{fixtures_dir, list, text, unhex};

pub const VENDOR_DIR: &str = "vendor";

/// Every file of the vendored tree, as `<directory>/<name>`: the vectors,
/// and their READMEs and licences, which no test reads.
const VENDORED_FILES: [&str; 9] = [
    "nist-acvp/LICENSE.md",
    "nist-acvp/README.md",
    "nist-acvp/mldsa87_keygen.json",
    "nist-acvp/mldsa87_sigver.json",
    "wycheproof/LICENSE",
    "wycheproof/README.md",
    "wycheproof/ecdsa_secp384r1_sha384_p1363_test.json",
    "wycheproof/mldsa_87_sign_seed_test.json",
    "wycheproof/mldsa_87_verify_test.json",
];

/// The vendored file `path`, parsed.
fn vendored(path: &str) -> Value {
    let path = fixtures_dir().join("_recovery").join(VENDOR_DIR).join(path);
    let text =
        std::fs::read_to_string(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

/// The integer member `name` of `value`.
fn number(value: &Value, name: &str) -> u64 {
    value[name]
        .as_u64()
        .unwrap_or_else(|| panic!("{name} is not an integer in {value}"))
}

/// The tests of a vendored file: which were run and which were skipped,
/// by `tcId`.
#[derive(Default)]
struct Ledger {
    run: BTreeSet<u64>,
    skipped: BTreeSet<u64>,
}

impl Ledger {
    fn run(&mut self, id: u64) {
        assert!(self.run.insert(id) && !self.skipped.contains(&id), "{id}");
    }

    fn skip(&mut self, id: u64) {
        assert!(self.skipped.insert(id) && !self.run.contains(&id), "{id}");
    }

    /// Fails unless every test of `groups` was run or skipped, once.
    fn covers(&self, groups: &[Value]) {
        let all: BTreeSet<u64> = groups
            .iter()
            .flat_map(|group| list(group, "tests"))
            .map(|test| number(test, "tcId"))
            .collect();
        let read: BTreeSet<u64> = self.run.union(&self.skipped).copied().collect();
        assert_eq!(read, all);
    }
}

/// A test pair's halves, made with the provider, to sign the half a
/// vector does not give.
struct Halves {
    mldsa: PqdsaKeyPair,
    p384: EcdsaKeyPair,
    public_key: Vec<u8>,
}

impl Halves {
    fn of(pair: &TestPair) -> Self {
        Self {
            mldsa: PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, &pair.seed).unwrap(),
            p384: EcdsaKeyPair::from_private_key_and_public_key(
                &ECDSA_P384_SHA384_FIXED_SIGNING,
                &pair.scalar,
                &pair.public_key[PAIR_PUBLIC_KEY_LENGTH - P384_POINT_LENGTH..],
            )
            .unwrap(),
            public_key: pair.public_key.clone(),
        }
    }

    fn mldsa_signature(&self, message: &[u8]) -> Vec<u8> {
        let mut signature = vec![0; MLDSA87_SIGNATURE_LENGTH];
        let length = self.mldsa.sign(message, &mut signature).unwrap();
        assert_eq!(length, MLDSA87_SIGNATURE_LENGTH);
        signature
    }

    fn p384_signature(&self, message: &[u8]) -> Vec<u8> {
        self.p384
            .sign(&SystemRandom::new(), message)
            .unwrap()
            .as_ref()
            .to_vec()
    }

    /// The public encoding with `mldsa` in place of the ML-DSA-87 half,
    /// the length field left as it is.
    fn with_mldsa(&self, mldsa: &[u8]) -> Vec<u8> {
        [
            &self.public_key[..4],
            mldsa,
            &self.public_key[4 + MLDSA87_PUBLIC_KEY_LENGTH..],
        ]
        .concat()
    }

    /// The public encoding with `point` in place of the P-384 half.
    fn with_point(&self, point: &[u8]) -> Vec<u8> {
        [
            &self.public_key[..PAIR_PUBLIC_KEY_LENGTH - P384_POINT_LENGTH],
            point,
        ]
        .concat()
    }
}

/// The pair signature encoding of two halves, with the fixed header and
/// length fields of section 4, whatever the halves' lengths.
fn pair_signature(mldsa: &[u8], p384: &[u8]) -> Vec<u8> {
    [&[0x01, 0x01, 0x12, 0x13][..], mldsa, &[0x00, 0x60], p384].concat()
}

/// The `result` of a Wycheproof test, as a verdict.
fn wycheproof_valid(test: &Value) -> bool {
    match text(test, "result") {
        "valid" => true,
        "invalid" => false,
        other => panic!("result {other} in {test}"),
    }
}

/// Whether a Wycheproof test has a non-empty context.
fn has_context(test: &Value) -> bool {
    test.get("ctx")
        .is_some_and(|ctx| !ctx.as_str().expect("ctx is a string").is_empty())
}

/// Wycheproof's ML-DSA-87 verification tests: each key in the pair, each
/// signature through the pair; the weak keys refused by the guard and run
/// against the provider alone; the keys of a wrong length refused as a
/// pair's length and by the provider. Returns the ledger.
fn run_wycheproof_mldsa_verify(file: &Value, halves: &Halves) -> Ledger {
    let mut ledger = Ledger::default();
    let mut weak_groups = 0;
    for group in list(file, "testGroups") {
        assert_eq!(text(group, "type"), "MlDsaVerify");
        let mldsa = unhex(text(group, "publicKey"));
        let encoding = halves.with_mldsa(&mldsa);
        let provider = ParsedPublicKey::new(&ML_DSA_87, &mldsa);
        if mldsa.len() != MLDSA87_PUBLIC_KEY_LENGTH {
            assert_eq!(
                PairPublicKey::from_bytes(&encoding).err(),
                Some(PairKeyError::Length)
            );
            assert!(provider.is_err());
            for test in list(group, "tests") {
                assert!(!wycheproof_valid(test), "{test}");
                ledger.run(number(test, "tcId"));
            }
            continue;
        }
        let strong = strong_coefficients(&mldsa);
        if strong < MINIMUM_STRONG_COEFFICIENTS {
            weak_groups += 1;
            assert_eq!(strong, 0);
            assert_eq!(
                PairPublicKey::from_bytes(&encoding).err(),
                Some(PairKeyError::WeakKey)
            );
            let provider = provider.unwrap();
            for test in list(group, "tests") {
                let id = number(test, "tcId");
                if has_context(test) {
                    ledger.skip(id);
                    continue;
                }
                let message = unhex(text(test, "msg"));
                let signature = unhex(text(test, "sig"));
                assert_eq!(
                    provider.verify_sig(&message, &signature).is_ok(),
                    wycheproof_valid(test),
                    "{id}"
                );
                ledger.run(id);
            }
            continue;
        }
        assert!(provider.is_ok());
        let key = PairPublicKey::from_bytes(&encoding).unwrap();
        for test in list(group, "tests") {
            let id = number(test, "tcId");
            if has_context(test) {
                ledger.skip(id);
                continue;
            }
            let message = unhex(text(test, "msg"));
            let signature =
                pair_signature(&unhex(text(test, "sig")), &halves.p384_signature(&message));
            assert_eq!(
                verify_pair_signature(&key, &message, &signature).is_ok(),
                wycheproof_valid(test),
                "{id}"
            );
            ledger.run(id);
        }
    }
    assert_eq!(weak_groups, 3, "the three zero-t1 groups");
    ledger
}

/// Wycheproof's ML-DSA-87 sign-from-seed tests: the key from each 32-byte
/// seed (a seed of another length has no array to go in), and each
/// signature, verified through the pair. Returns the ledger.
fn run_wycheproof_mldsa_sign_seed(file: &Value, halves: &Halves) -> Ledger {
    let mut ledger = Ledger::default();
    let scalar = test_pair("a").scalar;
    for group in list(file, "testGroups") {
        assert_eq!(text(group, "type"), "MlDsaSign");
        let seed = unhex(text(group, "privateSeed"));
        let Ok(mut seed) = <[u8; 32]>::try_from(seed.as_slice()) else {
            for test in list(group, "tests") {
                assert!(!wycheproof_valid(test), "{test}");
                assert!(
                    list(test, "flags").contains(&Value::from("IncorrectPrivateKeyLength")),
                    "{test}"
                );
                ledger.run(number(test, "tcId"));
            }
            continue;
        };
        let mut p384_scalar = scalar;
        let signer = PairSigner::from_seeds(&mut seed, &mut p384_scalar).unwrap();
        let key = signer.public_key();
        assert_eq!(
            key.as_bytes()[4..4 + MLDSA87_PUBLIC_KEY_LENGTH].to_vec(),
            unhex(text(group, "publicKey"))
        );
        for test in list(group, "tests") {
            let id = number(test, "tcId");
            let Some(message) = test.get("msg") else {
                // `mu` alone: the internal interface.
                assert!(test.get("mu").is_some(), "{id}");
                ledger.skip(id);
                continue;
            };
            if has_context(test) {
                ledger.skip(id);
                continue;
            }
            let message = unhex(message.as_str().unwrap());
            let signature =
                pair_signature(&unhex(text(test, "sig")), &halves.p384_signature(&message));
            assert_eq!(
                verify_pair_signature(key, &message, &signature).is_ok(),
                wycheproof_valid(test),
                "{id}"
            );
            ledger.run(id);
        }
    }
    ledger
}

/// Wycheproof's ECDSA P-384 SHA-384 P1363 tests: each point in the pair,
/// each signature through the pair. Returns the ledger.
fn run_wycheproof_ecdsa(file: &Value, halves: &Halves) -> Ledger {
    let mut ledger = Ledger::default();
    for group in list(file, "testGroups") {
        assert_eq!(text(group, "type"), "EcdsaP1363Verify");
        assert_eq!(text(group, "sha"), "SHA-384");
        assert_eq!(text(&group["publicKey"], "curve"), "secp384r1");
        let point = unhex(text(&group["publicKey"], "uncompressed"));
        let key = PairPublicKey::from_bytes(&halves.with_point(&point)).unwrap();
        for test in list(group, "tests") {
            let id = number(test, "tcId");
            let message = unhex(text(test, "msg"));
            let signature =
                pair_signature(&halves.mldsa_signature(&message), &unhex(text(test, "sig")));
            assert_eq!(
                verify_pair_signature(&key, &message, &signature).is_ok(),
                wycheproof_valid(test),
                "{id}"
            );
            ledger.run(id);
        }
    }
    ledger
}

/// NIST ACVP's ML-DSA-87 key generation: each seed's key. Returns the
/// ledger.
fn run_acvp_keygen(file: &Value) -> Ledger {
    let mut ledger = Ledger::default();
    let scalar = test_pair("a").scalar;
    for group in list(file, "testGroups") {
        assert_eq!(text(group, "parameterSet"), "ML-DSA-87");
        for test in list(group, "tests") {
            let id = number(test, "tcId");
            let mut seed: [u8; 32] = unhex(&text(test, "seed").to_ascii_lowercase())
                .try_into()
                .unwrap();
            let mut p384_scalar = scalar;
            let signer = PairSigner::from_seeds(&mut seed, &mut p384_scalar).unwrap();
            assert_eq!(
                signer.public_key().as_bytes()[4..4 + MLDSA87_PUBLIC_KEY_LENGTH].to_vec(),
                unhex(&text(test, "pk").to_ascii_lowercase()),
                "{id}"
            );
            ledger.run(id);
        }
    }
    ledger
}

/// NIST ACVP's ML-DSA-87 signature verification, external interface,
/// pure: the empty-context test through the pair. Returns the ledger.
fn run_acvp_sigver(file: &Value, halves: &Halves) -> Ledger {
    let mut ledger = Ledger::default();
    for group in list(file, "testGroups") {
        assert_eq!(text(group, "parameterSet"), "ML-DSA-87");
        assert_eq!(text(group, "signatureInterface"), "external");
        assert_eq!(text(group, "preHash"), "pure");
        for test in list(group, "tests") {
            let id = number(test, "tcId");
            if !text(test, "context").is_empty() {
                ledger.skip(id);
                continue;
            }
            let lower = |name: &str| unhex(&text(test, name).to_ascii_lowercase());
            let key = PairPublicKey::from_bytes(&halves.with_mldsa(&lower("pk"))).unwrap();
            let message = lower("message");
            let signature = pair_signature(&lower("signature"), &halves.p384_signature(&message));
            assert_eq!(
                verify_pair_signature(&key, &message, &signature).is_ok(),
                test["testPassed"].as_bool().unwrap(),
                "{id}"
            );
            ledger.run(id);
        }
    }
    ledger
}

/// Runs every vendored vector file and fails for a vendored file no test
/// reads or lists, or a test neither run nor skipped for a stated reason.
/// The counts are those of the vendored revisions (the READMEs beside
/// them).
pub fn every_vendored_test_is_covered() {
    let root = fixtures_dir().join("_recovery").join(VENDOR_DIR);
    let mut files = BTreeSet::new();
    for directory in std::fs::read_dir(&root).unwrap() {
        let directory = directory.unwrap();
        assert!(directory.path().is_dir(), "{}", directory.path().display());
        for file in std::fs::read_dir(directory.path()).unwrap() {
            files.insert(format!(
                "{}/{}",
                directory.file_name().into_string().unwrap(),
                file.unwrap().file_name().into_string().unwrap()
            ));
        }
    }
    assert_eq!(
        files,
        VENDORED_FILES
            .map(String::from)
            .into_iter()
            .collect::<BTreeSet<_>>()
    );

    let halves = Halves::of(&test_pair("a"));
    let wycheproof = |name: &str, algorithm: &str, tests: u64| {
        let file = vendored(&format!("wycheproof/{name}"));
        assert_eq!(text(&file, "algorithm"), algorithm, "{name}");
        assert_eq!(number(&file, "numberOfTests"), tests, "{name}");
        file
    };

    let verify = wycheproof("mldsa_87_verify_test.json", "ML-DSA-87", 241);
    let ledger = run_wycheproof_mldsa_verify(&verify, &halves);
    ledger.covers(list(&verify, "testGroups"));
    // tcId 2's context is empty, so it runs.
    assert_eq!((ledger.run.len(), ledger.skipped.len()), (234, 7));

    let sign_seed = wycheproof("mldsa_87_sign_seed_test.json", "ML-DSA-87", 96);
    let ledger = run_wycheproof_mldsa_sign_seed(&sign_seed, &halves);
    ledger.covers(list(&sign_seed, "testGroups"));
    // Skipped: four non-empty contexts and 17 tests of `mu` alone.
    assert_eq!((ledger.run.len(), ledger.skipped.len()), (75, 21));

    let ecdsa = wycheproof("ecdsa_secp384r1_sha384_p1363_test.json", "ECDSA", 280);
    let ledger = run_wycheproof_ecdsa(&ecdsa, &halves);
    ledger.covers(list(&ecdsa, "testGroups"));
    assert_eq!((ledger.run.len(), ledger.skipped.len()), (280, 0));

    let keygen = vendored("nist-acvp/mldsa87_keygen.json");
    assert_eq!(text(&keygen, "mode"), "keyGen");
    let ledger = run_acvp_keygen(&keygen);
    ledger.covers(list(&keygen, "testGroups"));
    assert_eq!((ledger.run.len(), ledger.skipped.len()), (25, 0));

    let sigver = vendored("nist-acvp/mldsa87_sigver.json");
    assert_eq!(text(&sigver, "mode"), "sigVer");
    let ledger = run_acvp_sigver(&sigver, &halves);
    ledger.covers(list(&sigver, "testGroups"));
    assert_eq!((ledger.run.len(), ledger.skipped.len()), (1, 14));
}
