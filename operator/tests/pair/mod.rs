//! The hybrid recovery pair's primitives (docs/proposals/recovery-hybrid-key.md,
//! sections 1 to 4 and 8; PR 1a) against the shared fixture files under
//! `tests/conformance/fixtures/_recovery/`: `pair_key.v1.json` (the public
//! encoding, its hexadecimal and the signature encoding), `p384_point.v1.json`
//! (the P-384 half), `weak_key.v1.json` (the weak-key guard, with the
//! forged signatures of its generator `gen_weak_key.py`, which is not run
//! here), `recovery_identity.v1.json`, `recovery_pair.test-key.json`, and
//! (in `key_file`) `key_file.v1.json`; and (in `vendor`) the vendored
//! Wycheproof and NIST ACVP vectors, for both halves. The service reads the
//! same files (`service/tests/recovery_pair/`).
//!
//! [`every_pair_case_is_covered`], called by the target's
//! `every_fixture_file_and_case_is_covered`, runs every reader and fails
//! when a member, a case or a vendored file or test is not read.
//!
//! Also pinned here: the crate's format constants, which the service
//! duplicates, and the manifest line of the `aws-lc-rs` dependency.

mod key_file;
mod vendor;

use std::collections::BTreeSet;

use aws_lc_rs::signature::{ECDSA_P384_SHA384_FIXED, ML_DSA_87, ParsedPublicKey};
use serde_json::Value;
use sha2::{Digest as _, Sha384};
use skyoauth_operator::recovery::{
    ED25519_ALGORITHM, MLDSA87_PUBLIC_KEY_LENGTH, MLDSA87_SEED_LENGTH, MLDSA87_SIGNATURE_LENGTH,
    P384_POINT_LENGTH, P384_SCALAR_LENGTH, P384_SIGNATURE_LENGTH, PAIR_ALGORITHM,
    PAIR_ENCODING_VERSION, PAIR_PUBLIC_KEY_LENGTH, PAIR_SIGNATURE_LENGTH, PAIR_SUITE, PairKeyError,
    PairPublicKey, PairSigner, PairVerifyError, RECOVERY_IDENTITY_LENGTH, RECOVERY_IDENTITY_PREFIX,
    RecoveryKeyAlgorithm, RecoveryPublicKey, recovery_key_identity, verify_pair_signature,
};

use crate::{
    case_names, members,
    support::{fixtures_dir, list, recovery_fixture, text, unhex},
};

pub const PAIR_KEY_FIXTURE: &str = "pair_key.v1.json";
pub const P384_POINT_FIXTURE: &str = "p384_point.v1.json";
pub const WEAK_KEY_FIXTURE: &str = "weak_key.v1.json";
pub const RECOVERY_IDENTITY_FIXTURE: &str = "recovery_identity.v1.json";
pub const PAIR_TEST_KEY_FIXTURE: &str = "recovery_pair.test-key.json";
pub const KEY_FILE_FIXTURE: &str = key_file::KEY_FILE_FIXTURE;
/// The offline generator of `weak_key.v1.json`'s forged signatures,
/// recorded beside it (section 8): not run by any test.
pub const WEAK_KEY_GENERATOR: &str = "gen_weak_key.py";
/// The directory of the vendored vectors.
pub const VENDOR_DIR: &str = vendor::VENDOR_DIR;

/// Every pair key error, with its class in `pair_key.v1.json`, in the order
/// of the checks.
pub const PAIR_KEY_ERRORS: [(PairKeyError, &str); 9] = [
    (PairKeyError::NotHex, "not_hex"),
    (PairKeyError::Length, "length"),
    (PairKeyError::Version, "version"),
    (PairKeyError::Suite, "suite"),
    (PairKeyError::LengthField, "length_field"),
    (PairKeyError::P384Encoding, "p384_encoding"),
    (PairKeyError::P384Point, "p384_point"),
    (PairKeyError::MlDsaKey, "mldsa_key"),
    (PairKeyError::WeakKey, "weak_key"),
];

/// The P-384 field prime `p`, big-endian.
const P384_P: &str = "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff";

/// The P-384 group order `n`, big-endian.
pub const P384_N: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973";

/// The cases of `p384_point.v1.json` the pair refuses but the provider
/// alone (`ParsedPublicKey` of `ECDSA_P384_SHA384_FIXED`) accepts: the
/// compressed point, the hybrid form whose prefix matches `y`'s parity,
/// and the SubjectPublicKeyInfo of the point. Only the pair's own checks
/// (the first byte `0x04`, 97 bytes) refuse them.
const P384_FORMS_THE_PROVIDER_TAKES: [&str; 3] = ["compressed", "hybrid_06", "spki_of_the_point"];

/// The fewest `t1` coefficients outside {0, 1, 1022, 1023} a key may have
/// (section 2).
const MINIMUM_STRONG_COEFFICIENTS: usize = 1024;

/// Lowercase hexadecimal of `bytes`, independent of the crate's codec.
pub fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The class of a pair key result: `valid` or the error's.
pub fn pair_class(result: &Result<PairPublicKey, PairKeyError>) -> &'static str {
    match result {
        Ok(_) => "valid",
        Err(err) => {
            PAIR_KEY_ERRORS
                .iter()
                .find(|(error, _)| error == err)
                .expect("every error has a class")
                .1
        }
    }
}

/// The bytes of `base` after `edits`, in order (`pair_key.v1.json`'s
/// description): `{"at", "hex"}` overwrites from `at`, `{"truncate_to"}`
/// keeps the first bytes, `{"append"}` adds bytes at the end.
pub fn edited(base: &[u8], edits: &[Value]) -> Vec<u8> {
    let mut bytes = base.to_vec();
    for edit in edits {
        let names = members(edit);
        if names == BTreeSet::from(["at", "hex"]) {
            let at = usize::try_from(edit["at"].as_u64().expect("at is an integer")).unwrap();
            let hex = unhex(text(edit, "hex"));
            assert!(at + hex.len() <= bytes.len(), "edit beyond the end: {edit}");
            bytes[at..at + hex.len()].copy_from_slice(&hex);
        } else if names == BTreeSet::from(["truncate_to"]) {
            let to = usize::try_from(edit["truncate_to"].as_u64().expect("an integer")).unwrap();
            assert!(to <= bytes.len(), "truncation beyond the end: {edit}");
            bytes.truncate(to);
        } else if names == BTreeSet::from(["append"]) {
            bytes.extend(unhex(text(edit, "append")));
        } else {
            panic!("unknown edit {edit}");
        }
    }
    bytes
}

/// The number of `t1` coefficients of an ML-DSA-87 key outside {0, 1,
/// 1022, 1023}: `t1` follows the 32 bytes of `rho`, four 10-bit
/// coefficients little-endian in each 5 bytes. Written here, apart from
/// the crate's guard.
pub fn strong_coefficients(mldsa_key: &[u8]) -> usize {
    assert_eq!(mldsa_key.len(), MLDSA87_PUBLIC_KEY_LENGTH);
    let mut count = 0;
    for group in mldsa_key[32..].chunks(5) {
        let packed = group
            .iter()
            .rev()
            .fold(0_u64, |acc, byte| (acc << 8) | u64::from(*byte));
        for at in 0..4 {
            let coefficient = (packed >> (10 * at)) & 0x3ff;
            count += usize::from(!matches!(coefficient, 0 | 1 | 1022 | 1023));
        }
    }
    count
}

/// The identity of `encoding` under `algorithm`, computed here with
/// `sha2` (section 3), apart from the crate's `aws-lc-rs` digest.
pub fn independent_identity(algorithm: &str, encoding: &[u8]) -> String {
    let mut digest = Sha384::new();
    digest.update(b"skyoauth.recovery_key_identity.v1\n");
    digest.update(algorithm.as_bytes());
    digest.update(b"\n");
    digest.update(encoding);
    format!("recovery-sha384:{}", to_hex(&digest.finalize()))
}

/// A pair of `recovery_pair.test-key.json`. TEST-ONLY secrets.
pub struct TestPair {
    pub name: String,
    pub seed: [u8; MLDSA87_SEED_LENGTH],
    pub scalar: [u8; P384_SCALAR_LENGTH],
    pub public_key: Vec<u8>,
    pub identity: String,
}

impl TestPair {
    /// The pair's signer, from copies of its secrets.
    pub fn signer(&self) -> PairSigner {
        let (mut seed, mut scalar) = (self.seed, self.scalar);
        PairSigner::from_seeds(&mut seed, &mut scalar).unwrap()
    }
}

/// The pairs of `recovery_pair.test-key.json`, in order.
pub fn test_pairs() -> Vec<TestPair> {
    let fixture = recovery_fixture(PAIR_TEST_KEY_FIXTURE);
    list(&fixture, "keys")
        .iter()
        .map(|key| TestPair {
            name: text(key, "name").to_owned(),
            seed: unhex(text(key, "seed")).try_into().unwrap(),
            scalar: unhex(text(key, "private_key")).try_into().unwrap(),
            public_key: unhex(text(key, "public_key")),
            identity: text(key, "identity").to_owned(),
        })
        .collect()
}

/// The test pair `name`.
pub fn test_pair(name: &str) -> TestPair {
    test_pairs()
        .into_iter()
        .find(|pair| pair.name == name)
        .unwrap_or_else(|| panic!("no test pair {name}"))
}

/// Checks every pair of `recovery_pair.test-key.json`: the signer from its
/// seed and scalar has its public key and identity, which the identity's
/// own computation and the provider's halves agree with; `a` and `b` are
/// derived as the description says, `c` and `d` are its edge values.
/// Returns the names.
fn run_pair_test_keys(fixture: &Value) -> Vec<String> {
    let mut names = Vec::new();
    for (key, pair) in list(fixture, "keys").iter().zip(test_pairs()) {
        let name = pair.name.clone();
        assert_eq!(
            members(key),
            BTreeSet::from(["name", "seed", "private_key", "public_key", "identity"]),
            "{name}"
        );
        let signer = pair.signer();
        assert_eq!(
            signer.public_key().as_bytes().to_vec(),
            pair.public_key,
            "{name}"
        );
        assert_eq!(signer.public_key().identity(), pair.identity, "{name}");
        let parsed = PairPublicKey::from_hex(text(key, "public_key")).unwrap();
        assert_eq!(&parsed, signer.public_key(), "{name}");
        assert_eq!(
            recovery_key_identity(RecoveryKeyAlgorithm::MlDsa87P384, &pair.public_key),
            pair.identity,
            "{name}"
        );
        assert_eq!(
            independent_identity(PAIR_ALGORITHM, &pair.public_key),
            pair.identity,
            "{name}"
        );
        let (expected_seed, expected_scalar) = match name.as_str() {
            "a" | "b" => {
                let derived = |what: &str| {
                    Sha384::digest(
                        format!("skyoauth recovery_pair.test-key.json {name} {what}").as_bytes(),
                    )
                    .to_vec()
                };
                (derived("seed")[..32].to_vec(), derived("scalar"))
            }
            "c" => {
                let mut n_minus_1 = unhex(P384_N);
                n_minus_1[47] -= 1;
                (vec![0; 32], n_minus_1)
            }
            "d" => {
                let mut one = vec![0; 48];
                one[47] = 1;
                (vec![0xff; 32], one)
            }
            other => panic!("no derivation of test pair {other}"),
        };
        assert_eq!(pair.seed.to_vec(), expected_seed, "{name}");
        assert_eq!(pair.scalar.to_vec(), expected_scalar, "{name}");
        names.push(name);
    }
    names
}

/// Checks the messages of `pair_key.v1.json` against the crate's `Display`
/// texts. Returns nothing; panics on a difference.
fn check_pair_messages(fixture: &Value) {
    let messages = &fixture["messages"];
    let mut expected: BTreeSet<&str> = PAIR_KEY_ERRORS.iter().map(|(_, class)| *class).collect();
    expected.insert("bad_signature");
    assert_eq!(members(messages), expected);
    for (error, class) in PAIR_KEY_ERRORS {
        assert_eq!(error.to_string(), text(messages, class), "{class}");
    }
    assert_eq!(
        PairVerifyError::BadSignature.to_string(),
        text(messages, "bad_signature")
    );
}

/// Checks one pair key result against a case's `expected` class: a valid
/// key keeps its bytes and has their identity, an error gives the
/// fixture's message.
fn check_pair_key(
    fixture: &Value,
    case: &Value,
    bytes: Option<&[u8]>,
    result: &Result<PairPublicKey, PairKeyError>,
) {
    let name = text(case, "case");
    let expected = text(case, "expected");
    assert_eq!(pair_class(result), expected, "{name}");
    match result {
        Ok(key) => {
            if let Some(bytes) = bytes {
                assert_eq!(key.as_bytes().to_vec(), bytes, "{name}");
            }
            assert_eq!(key.to_hex(), to_hex(key.as_bytes()), "{name}");
            assert_eq!(PairPublicKey::from_hex(&key.to_hex()).as_ref(), Ok(key));
            assert_eq!(
                key.identity(),
                independent_identity(PAIR_ALGORITHM, key.as_bytes()),
                "{name}"
            );
        }
        Err(err) => assert_eq!(
            err.to_string(),
            text(&fixture["messages"], expected),
            "{name}"
        ),
    }
}

/// Runs every `key_cases` case of `pair_key.v1.json` through
/// [`PairPublicKey::from_bytes`] and, its hexadecimal, through
/// [`PairPublicKey::from_hex`], which must agree. Returns the names.
fn run_pair_key_cases(fixture: &Value) -> Vec<String> {
    let mut names = Vec::new();
    for case in list(fixture, "key_cases") {
        let name = text(case, "case");
        assert_eq!(
            members(case),
            BTreeSet::from(["case", "base", "edits", "expected"]),
            "{name}"
        );
        let base = unhex(text(&fixture["keys"], text(case, "base")));
        let bytes = edited(&base, list(case, "edits"));
        let result = PairPublicKey::from_bytes(&bytes);
        check_pair_key(fixture, case, Some(&bytes), &result);
        // As text, the digits are counted first.
        let as_text = PairPublicKey::from_hex(&to_hex(&bytes));
        if bytes.len() == PAIR_PUBLIC_KEY_LENGTH {
            assert_eq!(pair_class(&as_text), pair_class(&result), "{name}");
        } else {
            assert_eq!(as_text.err(), Some(PairKeyError::NotHex), "{name}");
        }
        names.push(name.to_owned());
    }
    names
}

/// Runs every `hex_cases` case of `pair_key.v1.json` through
/// [`PairPublicKey::from_hex`]; text of 5390 lowercase digits agrees with
/// [`PairPublicKey::from_bytes`] of its bytes. Returns the names.
fn run_pair_hex_cases(fixture: &Value) -> Vec<String> {
    let mut names = Vec::new();
    for case in list(fixture, "hex_cases") {
        let name = text(case, "case");
        assert_eq!(
            members(case),
            BTreeSet::from(["case", "text", "expected"]),
            "{name}"
        );
        let hex = text(case, "text");
        let result = PairPublicKey::from_hex(hex);
        check_pair_key(fixture, case, None, &result);
        let lowercase_digits = hex.len() == 2 * PAIR_PUBLIC_KEY_LENGTH
            && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        if lowercase_digits {
            let bytes = unhex(hex);
            let from_bytes = PairPublicKey::from_bytes(&bytes);
            assert_eq!(pair_class(&from_bytes), pair_class(&result), "{name}");
            if let Ok(key) = result {
                assert_eq!(key.to_hex(), hex, "{name}");
            }
        } else {
            assert_eq!(text(case, "expected"), "not_hex", "{name}");
        }
        names.push(name.to_owned());
    }
    names
}

/// Runs every `verify_cases` case of `pair_key.v1.json` through
/// [`verify_pair_signature`]. Returns the names.
fn run_pair_verify_cases(fixture: &Value) -> Vec<String> {
    let mut names = Vec::new();
    for case in list(fixture, "verify_cases") {
        let name = text(case, "case");
        assert_eq!(
            members(case),
            BTreeSet::from([
                "case",
                "key",
                "key_edits",
                "message",
                "base",
                "edits",
                "expected"
            ]),
            "{name}"
        );
        let key_bytes = edited(
            &unhex(text(&fixture["keys"], text(case, "key"))),
            list(case, "key_edits"),
        );
        let key = PairPublicKey::from_bytes(&key_bytes)
            .unwrap_or_else(|err| panic!("{name}: the key does not parse: {err:?}"));
        let signature = edited(
            &unhex(text(&fixture["signatures"], text(case, "base"))),
            list(case, "edits"),
        );
        let message = unhex(text(case, "message"));
        let result = verify_pair_signature(&key, &message, &signature);
        match text(case, "expected") {
            "valid" => assert_eq!(result, Ok(()), "{name}"),
            "bad_signature" => {
                assert_eq!(result, Err(PairVerifyError::BadSignature), "{name}");
            }
            other => panic!("{name}: expected {other}"),
        }
        names.push(name.to_owned());
    }
    names
}

/// The bytes of a P-384 coordinate, big-endian, plus `p`, if they still fit
/// 48 bytes.
fn plus_p(coordinate: &[u8]) -> Option<Vec<u8>> {
    let p = unhex(P384_P);
    let mut sum = vec![0_u8; 48];
    let mut carry = 0_u16;
    for at in (0..48).rev() {
        let total = u16::from(coordinate[at]) + u16::from(p[at]) + carry;
        sum[at] = total.to_le_bytes()[0];
        carry = total >> 8;
    }
    (carry == 0).then_some(sum)
}

/// Runs every case of `p384_point.v1.json` through
/// [`PairPublicKey::from_bytes`], with the class checked again by the
/// provider alone. Returns the names.
fn run_p384_point_cases(fixture: &Value) -> Vec<String> {
    let prefix = unhex(text(fixture, "encoding_prefix"));
    assert_eq!(
        prefix.len(),
        PAIR_PUBLIC_KEY_LENGTH - P384_POINT_LENGTH,
        "the prefix ends with the point's length field"
    );
    let mut names = Vec::new();
    let mut accepted_by_the_provider = BTreeSet::new();
    for case in list(fixture, "cases") {
        let name = text(case, "case");
        assert_eq!(
            members(case),
            BTreeSet::from(["case", "point", "expected"]),
            "{name}"
        );
        let point = unhex(text(case, "point"));
        let bytes = [&prefix[..], &point].concat();
        let result = PairPublicKey::from_bytes(&bytes);
        check_pair_key(fixture, case, Some(&bytes), &result);
        let provider = ParsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, &point).is_ok();
        match text(case, "expected") {
            "valid" => assert!(provider, "{name}"),
            "p384_point" => {
                assert_eq!((point.len(), point[0]), (P384_POINT_LENGTH, 0x04), "{name}");
                assert!(!provider, "{name}");
            }
            "p384_encoding" => {
                assert_eq!(point.len(), P384_POINT_LENGTH, "{name}");
                assert_ne!(point[0], 0x04, "{name}");
            }
            "length" => assert_ne!(point.len(), P384_POINT_LENGTH, "{name}"),
            other => panic!("{name}: expected {other}"),
        }
        if provider && text(case, "expected") != "valid" {
            accepted_by_the_provider.insert(name);
        }
        names.push(name.to_owned());
    }
    // The provider alone takes other forms of a valid point: the pair
    // refuses them by its own first-byte and length checks.
    assert_eq!(
        accepted_by_the_provider,
        P384_FORMS_THE_PROVIDER_TAKES.into()
    );
    names
}

/// The P-384 refusal points are what their names say, checked from the
/// field prime: `x = p`, `y = p`, a control's coordinate plus `p`, the
/// point at infinity, a compressed point, the hybrid forms and the SPKI
/// form of a valid point.
fn check_p384_refusal_points(fixture: &Value) {
    let point = |name: &str| {
        let case = list(fixture, "cases")
            .iter()
            .find(|case| text(case, "case") == name)
            .unwrap_or_else(|| panic!("no P-384 case {name}"));
        unhex(text(case, "point"))
    };
    let x = |p: &[u8]| p[1..49].to_vec();
    let y = |p: &[u8]| p[49..97].to_vec();
    let p = unhex(P384_P);
    assert_eq!(x(&point("x_equals_p")), p);
    assert_eq!(y(&point("y_equals_p")), p);
    assert_eq!(x(&point("x_all_ones")), vec![0xff; 48]);
    let small_x = point("valid_small_x");
    let small_y = point("valid_small_y");
    let x_plus = point("x_plus_p_of_a_valid_point");
    assert_eq!(Some(x(&x_plus)), plus_p(&x(&small_x)));
    assert_eq!(y(&x_plus), y(&small_x));
    let y_plus = point("y_plus_p_of_a_valid_point");
    assert_eq!(Some(y(&y_plus)), plus_p(&y(&small_y)));
    assert_eq!(x(&y_plus), x(&small_y));
    assert_eq!(point("infinity"), [0x00]);
    let compressed = point("compressed");
    assert!(matches!(compressed[0], 0x02 | 0x03));
    assert_eq!(compressed.len(), 49);
    for hybrid in ["hybrid_06", "hybrid_07"] {
        let point = point(hybrid);
        assert_eq!(point.len(), P384_POINT_LENGTH, "{hybrid}");
        assert!(matches!(point[0], 0x06 | 0x07), "{hybrid}");
    }
    let spki = point("spki_of_the_point");
    assert_eq!(spki[0], 0x30);
    let wrapped = &spki[spki.len() - P384_POINT_LENGTH..];
    assert_eq!(wrapped[0], 0x04);
    assert!(ParsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, wrapped).is_ok());
}

/// Runs every case of `weak_key.v1.json`: the guard's class, the strong
/// coefficients counted here, and each forged signature, which the
/// provider alone accepts under its own key and no other. Returns the
/// names.
fn run_weak_key_cases(fixture: &Value, base: &[u8]) -> Vec<String> {
    assert_eq!(
        fixture["minimum_strong_coefficients"],
        u64::try_from(MINIMUM_STRONG_COEFFICIENTS).unwrap()
    );
    let message = unhex(text(fixture, "message"));
    let cases = list(fixture, "cases");
    let mut names = Vec::new();
    let mut forged = Vec::new();
    for case in cases {
        let name = text(case, "case");
        let allowed = BTreeSet::from([
            "case",
            "description",
            "mldsa87_public_key",
            "strong_coefficients",
            "expected",
            "forged_signature",
        ]);
        assert!(members(case).is_subset(&allowed), "{name}");
        let key = unhex(text(case, "mldsa87_public_key"));
        let strong = strong_coefficients(&key);
        assert_eq!(
            case["strong_coefficients"],
            u64::try_from(strong).unwrap(),
            "{name}"
        );
        let expected = text(case, "expected");
        assert_eq!(
            expected,
            if strong < MINIMUM_STRONG_COEFFICIENTS {
                "weak_key"
            } else {
                "valid"
            },
            "{name}"
        );
        let bytes = [&base[..4], &key, &base[4 + MLDSA87_PUBLIC_KEY_LENGTH..]].concat();
        let result = PairPublicKey::from_bytes(&bytes);
        assert_eq!(pair_class(&result), expected, "{name}");
        if let Some(signature) = case.get("forged_signature") {
            let signature = unhex(signature.as_str().expect("a string"));
            assert_eq!(signature.len(), MLDSA87_SIGNATURE_LENGTH, "{name}");
            assert_eq!(expected, "weak_key", "{name}");
            forged.push((name, key.clone(), signature));
        }
        names.push(name.to_owned());
    }
    for (name, key, signature) in &forged {
        for (other, other_key, _) in &forged {
            let accepted = ParsedPublicKey::new(&ML_DSA_87, other_key)
                .unwrap()
                .verify_sig(&message, signature)
                .is_ok();
            assert_eq!(accepted, name == other, "{name}'s signature under {other}");
        }
        assert!(ParsedPublicKey::new(&ML_DSA_87, key).is_ok(), "{name}");
    }
    assert!(forged.len() >= 3);
    names
}

/// Runs every case of `recovery_identity.v1.json`. Returns the names.
fn run_identity_cases(fixture: &Value) -> Vec<String> {
    assert_eq!(text(fixture, "prefix"), RECOVERY_IDENTITY_PREFIX);
    assert_eq!(
        fixture["length_characters"],
        u64::try_from(RECOVERY_IDENTITY_LENGTH).unwrap()
    );
    assert_eq!(
        fixture["algorithms"],
        serde_json::json!([ED25519_ALGORITHM, PAIR_ALGORITHM])
    );
    for name in list(fixture, "algorithms") {
        let name = name.as_str().unwrap();
        assert_eq!(RecoveryKeyAlgorithm::from_name(name).unwrap().name(), name);
    }
    for name in list(fixture, "refused_algorithm_names") {
        let name = name.as_str().unwrap();
        assert_eq!(RecoveryKeyAlgorithm::from_name(name), None, "{name:?}");
    }
    let mut names = Vec::new();
    for case in list(fixture, "cases") {
        let name = text(case, "case");
        assert_eq!(
            members(case),
            BTreeSet::from(["case", "algorithm", "encoding", "identity"]),
            "{name}"
        );
        let algorithm_name = text(case, "algorithm");
        let algorithm = RecoveryKeyAlgorithm::from_name(algorithm_name).unwrap();
        let encoding = unhex(text(case, "encoding"));
        let identity = text(case, "identity");
        assert_eq!(
            recovery_key_identity(algorithm, &encoding),
            identity,
            "{name}"
        );
        assert_eq!(
            independent_identity(algorithm_name, &encoding),
            identity,
            "{name}"
        );
        assert_eq!(identity.len(), RECOVERY_IDENTITY_LENGTH, "{name}");
        match algorithm {
            RecoveryKeyAlgorithm::Ed25519 => {
                let key = RecoveryPublicKey::from_bytes(&encoding).unwrap();
                assert_eq!(key.identity(), identity, "{name}");
            }
            RecoveryKeyAlgorithm::MlDsa87P384 => {
                if let Ok(key) = PairPublicKey::from_bytes(&encoding) {
                    assert_eq!(key.identity(), identity, "{name}");
                }
            }
        }
        names.push(name.to_owned());
    }
    names
}

/// The format constants this crate shares with the service's copy
/// (`skyoauth_service::persistence::registry`), pinned to the values of
/// sections 1 to 4 and to the fixtures' bytes.
#[test]
fn the_pair_constants_are_the_formats() {
    assert_eq!(ED25519_ALGORITHM, "ed25519");
    assert_eq!(PAIR_ALGORITHM, "mldsa87+p384");
    assert_eq!((PAIR_ENCODING_VERSION, PAIR_SUITE), (0x01, 0x01));
    assert_eq!(MLDSA87_PUBLIC_KEY_LENGTH, 2592);
    assert_eq!(P384_POINT_LENGTH, 97);
    assert_eq!(PAIR_PUBLIC_KEY_LENGTH, 2695);
    assert_eq!(MLDSA87_SIGNATURE_LENGTH, 4627);
    assert_eq!(P384_SIGNATURE_LENGTH, 96);
    assert_eq!(PAIR_SIGNATURE_LENGTH, 4729);
    assert_eq!(MLDSA87_SEED_LENGTH, 32);
    assert_eq!(P384_SCALAR_LENGTH, 48);
    assert_eq!(RECOVERY_IDENTITY_PREFIX, "recovery-sha384:");
    assert_eq!(RECOVERY_IDENTITY_LENGTH, 112);
    assert_eq!(RecoveryKeyAlgorithm::Ed25519.name(), ED25519_ALGORITHM);
    assert_eq!(RecoveryKeyAlgorithm::MlDsa87P384.name(), PAIR_ALGORITHM);

    let fixture = recovery_fixture(PAIR_KEY_FIXTURE);
    for name in ["a", "b"] {
        let key = unhex(text(&fixture["keys"], name));
        assert_eq!(key.len(), PAIR_PUBLIC_KEY_LENGTH, "{name}");
        assert_eq!(key[..4], [PAIR_ENCODING_VERSION, PAIR_SUITE, 0x0a, 0x20]);
        assert_eq!(
            usize::from(u16::from_be_bytes([key[2], key[3]])),
            MLDSA87_PUBLIC_KEY_LENGTH
        );
        assert_eq!(key[2596..2598], [0x00, 0x61]);
        assert_eq!(
            usize::from(u16::from_be_bytes([key[2596], key[2597]])),
            P384_POINT_LENGTH
        );
        assert_eq!(key[2598], 0x04);
    }
    for name in ["first", "second", "by_b"] {
        let signature = unhex(text(&fixture["signatures"], name));
        assert_eq!(signature.len(), PAIR_SIGNATURE_LENGTH, "{name}");
        assert_eq!(
            signature[..4],
            [PAIR_ENCODING_VERSION, PAIR_SUITE, 0x12, 0x13]
        );
        assert_eq!(
            usize::from(u16::from_be_bytes([signature[2], signature[3]])),
            MLDSA87_SIGNATURE_LENGTH
        );
        assert_eq!(signature[4631..4633], [0x00, 0x60]);
        assert_eq!(
            usize::from(u16::from_be_bytes([signature[4631], signature[4632]])),
            P384_SIGNATURE_LENGTH
        );
    }
    let pair = test_pair("a");
    assert_eq!(pair.seed.len(), MLDSA87_SEED_LENGTH);
    assert_eq!(pair.scalar.len(), P384_SCALAR_LENGTH);
    assert_eq!(pair.identity.len(), RECOVERY_IDENTITY_LENGTH);
}

/// The operator's manifest names `aws-lc-rs` on exactly the approved line
/// (docs/proposals/recovery-hybrid-key.md, section 9, PR 1a): `=1.19.0`,
/// no default features, `aws-lc-sys` alone; and the lock file has one
/// `aws-lc-rs` package, at that version.
// Mutants: a feature added (`prebuilt-nasm`, `unstable`, `fips`), the
// defaults turned on, the version loosened, a second line.
#[test]
fn the_pair_dependency_is_pinned_in_the_operator_manifest() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let manifest = std::fs::read_to_string(root.join("operator/Cargo.toml")).unwrap();
    let lines: Vec<String> = manifest
        .lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .filter(|line| line.trim_start().starts_with("aws-lc"))
        .map(|line| line.split_whitespace().collect::<Vec<_>>().join(" "))
        .collect();
    assert_eq!(
        lines,
        [
            r#"aws-lc-rs = { version = "=1.19.0", default-features = false, features = ["aws-lc-sys"] }"#
        ],
    );
    let lock = std::fs::read_to_string(root.join("Cargo.lock")).unwrap();
    assert_eq!(lock.matches("name = \"aws-lc-rs\"\n").count(), 1);
    assert!(lock.contains("name = \"aws-lc-rs\"\nversion = \"1.19.0\"\n"));
}

/// Runs every reader of the pair's fixture files and the vendored vectors
/// and fails for a member, a case, a vendored file or a vendored test that
/// none reads. Called by `every_fixture_file_and_case_is_covered`.
pub fn every_pair_case_is_covered() {
    let test_key = recovery_fixture(PAIR_TEST_KEY_FIXTURE);
    assert_eq!(
        members(&test_key),
        BTreeSet::from(["fixture_version", "kind", "description", "keys"])
    );
    assert_eq!(test_key["fixture_version"], 1);
    assert_eq!(test_key["kind"], "recovery_pair_test_key");
    let pair_names: BTreeSet<String> = run_pair_test_keys(&test_key).into_iter().collect();
    assert_eq!(
        pair_names,
        BTreeSet::from(["a", "b", "c", "d"].map(String::from))
    );
    assert_eq!(pair_names.len(), list(&test_key, "keys").len());

    let pair_key = recovery_fixture(PAIR_KEY_FIXTURE);
    assert_eq!(
        members(&pair_key),
        BTreeSet::from([
            "fixture_version",
            "kind",
            "description",
            "messages",
            "keys",
            "key_cases",
            "hex_cases",
            "signatures",
            "verify_cases",
        ])
    );
    assert_eq!(pair_key["fixture_version"], 1);
    assert_eq!(pair_key["kind"], "recovery_pair_key");
    check_pair_messages(&pair_key);
    assert_eq!(members(&pair_key["keys"]), BTreeSet::from(["a", "b"]));
    for name in ["a", "b"] {
        assert_eq!(
            unhex(text(&pair_key["keys"], name)),
            test_pair(name).public_key,
            "{name}"
        );
    }
    let key_cases = list(&pair_key, "key_cases");
    assert_eq!(
        run_pair_key_cases(&pair_key)
            .into_iter()
            .collect::<BTreeSet<_>>(),
        case_names(key_cases)
    );
    let hex_cases = list(&pair_key, "hex_cases");
    assert_eq!(
        run_pair_hex_cases(&pair_key)
            .into_iter()
            .collect::<BTreeSet<_>>(),
        case_names(hex_cases)
    );
    let verify_cases = list(&pair_key, "verify_cases");
    assert_eq!(
        run_pair_verify_cases(&pair_key)
            .into_iter()
            .collect::<BTreeSet<_>>(),
        case_names(verify_cases)
    );
    // Every signature is some case's base.
    let bases: BTreeSet<&str> = verify_cases.iter().map(|c| text(c, "base")).collect();
    let signatures: BTreeSet<&str> = members(&pair_key["signatures"]);
    assert_eq!(bases, signatures);
    let classes = |cases: &[Value]| -> BTreeSet<String> {
        cases
            .iter()
            .map(|c| text(c, "expected").to_owned())
            .collect()
    };
    assert_eq!(
        classes(key_cases),
        BTreeSet::from(
            [
                "valid",
                "length",
                "version",
                "suite",
                "length_field",
                "p384_encoding",
                "p384_point",
                "weak_key"
            ]
            .map(String::from)
        )
    );
    assert!(classes(hex_cases).contains("not_hex"));
    assert_eq!(
        classes(verify_cases),
        BTreeSet::from(["valid", "bad_signature"].map(String::from))
    );
    // Section 8's list: tampering of each field and half, truncation and
    // extension, each half alone, wrong version or suite, halves of
    // another pair, randomized signing and malleability, the SPKI form.
    for case in [
        "length_field_mldsa_2591",
        "length_field_p384_98",
        "p384_bit_flipped_in_x",
        "p384_bit_flipped_in_y",
        "mldsa_t1_bit_flipped_is_another_key",
        "mldsa_half_in_spki_form",
        "version_02",
        "suite_02",
    ] {
        assert!(case_names(key_cases).contains(case), "no key case {case}");
    }
    for case in [
        "valid_second_signature_of_the_same_message",
        "valid_with_s_replaced_by_n_minus_s",
        "bit_flipped_in_version",
        "bit_flipped_in_suite",
        "bit_flipped_in_mldsa_length_field",
        "bit_flipped_in_mldsa_challenge",
        "bit_flipped_in_mldsa_z",
        "bit_flipped_in_p384_length_field",
        "bit_flipped_in_p384_r",
        "bit_flipped_in_p384_s",
        "version_02",
        "suite_02",
        "one_byte_short",
        "one_byte_long",
        "mldsa_half_one_byte_short",
        "mldsa_half_one_byte_long",
        "p384_half_one_byte_short",
        "p384_half_one_byte_long",
        "mldsa_signature_alone",
        "p384_signature_alone",
        "mldsa_half_of_b",
        "p384_half_of_b",
        "mldsa_signed_with_a_context",
        "key_p384_half_of_b",
        "key_mldsa_half_of_b",
    ] {
        assert!(
            case_names(verify_cases).contains(case),
            "no verify case {case}"
        );
    }

    let p384 = recovery_fixture(P384_POINT_FIXTURE);
    assert_eq!(
        members(&p384),
        BTreeSet::from([
            "fixture_version",
            "kind",
            "description",
            "messages",
            "encoding_prefix",
            "cases",
        ])
    );
    assert_eq!(p384["fixture_version"], 1);
    assert_eq!(p384["kind"], "recovery_p384_point");
    assert_eq!(
        members(&p384["messages"]),
        BTreeSet::from(["length", "p384_encoding", "p384_point"])
    );
    for (error, class) in PAIR_KEY_ERRORS {
        if let Some(message) = p384["messages"].get(class) {
            assert_eq!(error.to_string(), message.as_str().unwrap(), "{class}");
        }
    }
    assert_eq!(
        unhex(text(&p384, "encoding_prefix")),
        test_pair("a").public_key[..PAIR_PUBLIC_KEY_LENGTH - P384_POINT_LENGTH]
    );
    let p384_cases = list(&p384, "cases");
    assert_eq!(
        run_p384_point_cases(&p384)
            .into_iter()
            .collect::<BTreeSet<_>>(),
        case_names(p384_cases)
    );
    check_p384_refusal_points(&p384);
    assert_eq!(
        classes(p384_cases),
        BTreeSet::from(["valid", "length", "p384_encoding", "p384_point"].map(String::from))
    );

    let weak = recovery_fixture(WEAK_KEY_FIXTURE);
    assert_eq!(
        members(&weak),
        BTreeSet::from([
            "fixture_version",
            "kind",
            "description",
            "message",
            "minimum_strong_coefficients",
            "cases",
        ])
    );
    assert_eq!(weak["fixture_version"], 1);
    assert_eq!(weak["kind"], "recovery_weak_key");
    assert!(text(&weak, "description").contains(WEAK_KEY_GENERATOR));
    assert!(
        fixtures_dir()
            .join("_recovery")
            .join(WEAK_KEY_GENERATOR)
            .is_file()
    );
    let weak_cases = list(&weak, "cases");
    assert_eq!(
        run_weak_key_cases(&weak, &test_pair("a").public_key)
            .into_iter()
            .collect::<BTreeSet<_>>(),
        case_names(weak_cases)
    );
    for case in [
        "t1_all_zero",
        "t1_all_ones_bytes",
        "t1_mixed_0_1023",
        "strong_1024",
        "strong_1023",
    ] {
        assert!(case_names(weak_cases).contains(case), "no weak case {case}");
    }
    for case in ["t1_all_zero", "t1_all_ones_bytes", "t1_mixed_0_1023"] {
        let case = weak_cases.iter().find(|c| text(c, "case") == case).unwrap();
        assert!(case.get("forged_signature").is_some(), "{case}");
    }

    let identity = recovery_fixture(RECOVERY_IDENTITY_FIXTURE);
    assert_eq!(
        members(&identity),
        BTreeSet::from([
            "fixture_version",
            "kind",
            "description",
            "prefix",
            "length_characters",
            "algorithms",
            "refused_algorithm_names",
            "cases",
        ])
    );
    assert_eq!(identity["fixture_version"], 1);
    assert_eq!(identity["kind"], "recovery_identity");
    let identity_cases = list(&identity, "cases");
    assert_eq!(
        run_identity_cases(&identity)
            .into_iter()
            .collect::<BTreeSet<_>>(),
        case_names(identity_cases)
    );
    for (case, pair) in [("pair_a", "a"), ("pair_b", "b")] {
        let case = identity_cases
            .iter()
            .find(|c| text(c, "case") == case)
            .unwrap_or_else(|| panic!("no identity case {case}"));
        assert_eq!(text(case, "identity"), test_pair(pair).identity);
    }
    for case in ["ed25519_rfc8032_test1", "ed25519_bytes_under_the_pair_name"] {
        assert!(
            case_names(identity_cases).contains(case),
            "no identity case {case}"
        );
    }

    key_file::every_key_file_case_is_covered();
    vendor::every_vendored_test_is_covered();
}
