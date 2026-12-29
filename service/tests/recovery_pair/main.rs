//! The hybrid recovery pair's primitives in the service
//! (`skyoauth_service::persistence::registry`, `recovery_pair`;
//! docs/proposals/recovery-hybrid-key.md, sections 2 to 4 and 8; PR 1a)
//! against the shared fixture files under
//! `tests/conformance/fixtures/_recovery/`, which the workstation's
//! `operator` target also reads (`operator/tests/pair/`):
//! `pair_key.v1.json`, `p384_point.v1.json`, `weak_key.v1.json`,
//! `recovery_identity.v1.json`, `recovery_pair.test-key.json`, the public
//! keys of `key_file.v1.json`, and (in `vendor`) the vendored Wycheproof
//! and NIST ACVP vectors, for both halves. The service has no signer and no
//! file parser: a key from a seed is the provider's, and a key file's
//! layout cases are the workstation's alone.
//!
//! `every_pair_fixture_file_and_case_is_covered` runs every reader and
//! fails when a file under `_recovery/`, a member, a case or a vendored test
//! is read by neither this target nor, for the Ed25519 files, the `pg`
//! target of `skyoauth-scenarios`.
//!
//! `challenge_v2` reads `challenge.v2.json` and `signature.v2.json`, the
//! challenge format v2's, against the service's encoder, reader and
//! verifier.
//!
//! Also pinned here: the format constants the service duplicates from the
//! workstation, and the manifest line of the `aws-lc-rs` dependency.
//!
//! Pure: no database, no network. No test name here may match the scenario
//! pattern `(^|::)a[0-9]{2}(_[0-9]{2})?_(pos|neg)_`.

mod challenge_v2;
mod vendor;

use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};

use aws_lc_rs::{
    agreement::{self, ECDH_P384},
    signature::{
        ECDSA_P384_SHA384_FIXED, KeyPair as _, ML_DSA_87, ML_DSA_87_SIGNING, ParsedPublicKey,
        PqdsaKeyPair,
    },
};
use serde_json::Value;
use sha2::{Digest as _, Sha384};
use skyoauth_service::persistence::registry::{
    ED25519_ALGORITHM, MLDSA87_PUBLIC_KEY_LENGTH, MLDSA87_SIGNATURE_LENGTH, P384_POINT_LENGTH,
    P384_SIGNATURE_LENGTH, PAIR_ALGORITHM, PAIR_ENCODING_VERSION, PAIR_PUBLIC_KEY_LENGTH,
    PAIR_SIGNATURE_LENGTH, PAIR_SUITE, PairKeyError, PairPublicKey, PairVerifyError,
    RECOVERY_IDENTITY_LENGTH, RECOVERY_IDENTITY_PREFIX, RecoveryKeyAlgorithm,
    recovery_key_identity, verify_pair_signature,
};

const PAIR_KEY_FIXTURE: &str = "pair_key.v1.json";
const P384_POINT_FIXTURE: &str = "p384_point.v1.json";
const WEAK_KEY_FIXTURE: &str = "weak_key.v1.json";
const RECOVERY_IDENTITY_FIXTURE: &str = "recovery_identity.v1.json";
const PAIR_TEST_KEY_FIXTURE: &str = "recovery_pair.test-key.json";
const KEY_FILE_FIXTURE: &str = "key_file.v1.json";
/// The offline generator of `weak_key.v1.json`'s forged signatures: not
/// run by any test.
const WEAK_KEY_GENERATOR: &str = "gen_weak_key.py";

/// The Ed25519 recovery fixtures, which the `pg` target of
/// `skyoauth-scenarios` reads against the service (`tests/harness/`).
const READ_BY_THE_SCENARIOS: [&str; 5] = [
    "challenge.v1.json",
    "key.v1.json",
    "public_identity.v1.json",
    "recovery.test-key.json",
    "signature.v1.json",
];

/// Every pair key error the service has, with its class in
/// `pair_key.v1.json`, in the order of the checks. (`not_hex` is the
/// workstation's text form alone.)
const PAIR_KEY_ERRORS: [(PairKeyError, &str); 8] = [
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
const P384_N: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973";

/// The cases of `p384_point.v1.json` the pair refuses but the provider
/// alone (`ParsedPublicKey` of `ECDSA_P384_SHA384_FIXED`) accepts: only the
/// pair's own checks (the first byte `0x04`, 97 bytes, and `check_ec`)
/// refuse them.
const P384_FORMS_THE_PROVIDER_TAKES: [&str; 3] = ["compressed", "hybrid_06", "spki_of_the_point"];

/// The fewest `t1` coefficients outside {0, 1, 1022, 1023} a key may have
/// (section 2).
const MINIMUM_STRONG_COEFFICIENTS: usize = 1024;

/// The workspace root, above this package.
fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

/// The `_recovery` fixture directory. Panics when it does not exist, so a
/// moved directory fails every test instead of reading nothing.
fn recovery_dir() -> PathBuf {
    let dir = workspace_root()
        .join("tests")
        .join("conformance")
        .join("fixtures")
        .join("_recovery");
    assert!(dir.is_dir(), "no fixture directory at {}", dir.display());
    dir
}

/// The JSON file at `path`, parsed.
fn json_at(path: &Path) -> Value {
    let text =
        std::fs::read_to_string(path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

/// The fixture file `name` under `_recovery/`, parsed.
fn recovery_fixture(name: &str) -> Value {
    json_at(&recovery_dir().join(name))
}

/// The bytes of `text`, an even number of lowercase hexadecimal digits.
fn unhex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "odd hexadecimal: {text:?}");
    assert!(
        text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
        "not lowercase hexadecimal: {text:?}"
    );
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

/// Lowercase hexadecimal of `bytes`.
fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The string member `name` of `value`.
fn text<'a>(value: &'a Value, name: &str) -> &'a str {
    value[name]
        .as_str()
        .unwrap_or_else(|| panic!("{name} is not a string in {value}"))
}

/// The array member `name` of `value`.
fn list<'a>(value: &'a Value, name: &str) -> &'a [Value] {
    value[name]
        .as_array()
        .unwrap_or_else(|| panic!("{name} is not an array in {value}"))
}

/// The members of an object.
fn members(value: &Value) -> BTreeSet<&str> {
    value
        .as_object()
        .unwrap_or_else(|| panic!("not an object: {value}"))
        .keys()
        .map(String::as_str)
        .collect()
}

/// The `case` names of `cases`, which must be unique and match
/// `^[a-z0-9_]+$` (conformance layout §1.3).
fn case_names(cases: &[Value]) -> BTreeSet<String> {
    let names: BTreeSet<String> = cases.iter().map(|c| text(c, "case").to_owned()).collect();
    assert_eq!(names.len(), cases.len(), "case names are unique");
    for name in &names {
        assert!(
            !name.is_empty()
                && name
                    .bytes()
                    .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_')),
            "case name {name:?}"
        );
    }
    names
}

/// The `expected` classes of `cases`.
fn classes(cases: &[Value]) -> BTreeSet<String> {
    cases
        .iter()
        .map(|c| text(c, "expected").to_owned())
        .collect()
}

/// The class of a pair key result: `valid` or the error's.
fn pair_class(result: &Result<PairPublicKey, PairKeyError>) -> &'static str {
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
/// description).
fn edited(base: &[u8], edits: &[Value]) -> Vec<u8> {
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
/// 1022, 1023}, counted here apart from the service's guard.
fn strong_coefficients(mldsa_key: &[u8]) -> usize {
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
/// `sha2` (section 3), apart from the service's `aws-lc-rs` digest.
fn independent_identity(algorithm: &str, encoding: &[u8]) -> String {
    let mut digest = Sha384::new();
    digest.update(b"skyoauth.recovery_key_identity.v1\n");
    digest.update(algorithm.as_bytes());
    digest.update(b"\n");
    digest.update(encoding);
    format!("recovery-sha384:{}", to_hex(&digest.finalize()))
}

/// A pair of `recovery_pair.test-key.json`. TEST-ONLY secrets.
struct TestPair {
    name: String,
    seed: [u8; 32],
    scalar: [u8; 48],
    public_key: Vec<u8>,
    identity: String,
}

/// The pairs of `recovery_pair.test-key.json`, in order.
fn test_pairs() -> Vec<TestPair> {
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
fn test_pair(name: &str) -> TestPair {
    test_pairs()
        .into_iter()
        .find(|pair| pair.name == name)
        .unwrap_or_else(|| panic!("no test pair {name}"))
}

/// The public encoding of an ML-DSA-87 seed and a P-384 scalar, made with
/// the provider and laid out here (section 2).
fn provider_encoding(seed: &[u8; 32], scalar: &[u8; 48]) -> Vec<u8> {
    let mldsa = PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, seed).unwrap();
    let point = agreement::PrivateKey::from_private_key(&ECDH_P384, scalar)
        .unwrap()
        .compute_public_key()
        .unwrap();
    [
        &[0x01, 0x01, 0x0a, 0x20][..],
        mldsa.public_key().as_ref(),
        &[0x00, 0x61],
        point.as_ref(),
    ]
    .concat()
}

/// Checks every pair of `recovery_pair.test-key.json`: the provider's
/// halves of its seed and scalar make its public key, which the service
/// accepts with its identity; `a` and `b` are derived as the description
/// says, `c` and `d` are its edge values. Returns the names.
fn run_pair_test_keys(fixture: &Value) -> Vec<String> {
    let mut names = Vec::new();
    for (key, pair) in list(fixture, "keys").iter().zip(test_pairs()) {
        let name = pair.name.clone();
        assert_eq!(
            members(key),
            BTreeSet::from(["name", "seed", "private_key", "public_key", "identity"]),
            "{name}"
        );
        assert_eq!(
            provider_encoding(&pair.seed, &pair.scalar),
            pair.public_key,
            "{name}"
        );
        let parsed = PairPublicKey::from_bytes(&pair.public_key).unwrap();
        assert_eq!(parsed.identity(), pair.identity, "{name}");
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

/// Checks one pair key result against a case's `expected` class: a valid
/// key keeps its bytes and has their identity, an error gives the
/// fixture's message.
fn check_pair_key(
    fixture: &Value,
    case: &Value,
    bytes: &[u8],
    result: &Result<PairPublicKey, PairKeyError>,
) {
    let name = text(case, "case");
    let expected = text(case, "expected");
    assert_eq!(pair_class(result), expected, "{name}");
    match result {
        Ok(key) => {
            assert_eq!(key.as_bytes().to_vec(), bytes, "{name}");
            assert_eq!(
                key.identity(),
                independent_identity(PAIR_ALGORITHM, bytes),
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
/// [`PairPublicKey::from_bytes`]. Returns the names.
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
        check_pair_key(fixture, case, &bytes, &PairPublicKey::from_bytes(&bytes));
        names.push(name.to_owned());
    }
    names
}

/// Reads every `hex_cases` case of `pair_key.v1.json`, the workstation's
/// text form: the service takes bytes, so a text of 5390 lowercase digits
/// goes to [`PairPublicKey::from_bytes`] as its bytes, and any other text
/// must be the workstation's `not_hex`. Returns the names.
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
        let lowercase_digits = hex.len() == 2 * PAIR_PUBLIC_KEY_LENGTH
            && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        if lowercase_digits {
            let bytes = unhex(hex);
            check_pair_key(fixture, case, &bytes, &PairPublicKey::from_bytes(&bytes));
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

/// A P-384 coordinate, big-endian, plus `p`, if it still fits 48 bytes.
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
/// [`PairPublicKey::from_bytes`] (whose P-384 check is the service's
/// `check_ec`, then the provider's), with the class checked again by the
/// provider alone. Returns the names.
fn run_p384_point_cases(fixture: &Value) -> Vec<String> {
    let prefix = unhex(text(fixture, "encoding_prefix"));
    assert_eq!(prefix.len(), PAIR_PUBLIC_KEY_LENGTH - P384_POINT_LENGTH);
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
        check_pair_key(fixture, case, &bytes, &PairPublicKey::from_bytes(&bytes));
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
    assert_eq!(
        accepted_by_the_provider,
        P384_FORMS_THE_PROVIDER_TAKES.into()
    );
    names
}

/// The P-384 refusal points are what their names say, checked from the
/// field prime.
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
    let mut names = Vec::new();
    let mut forged = Vec::new();
    for case in list(fixture, "cases") {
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
        assert_eq!(
            pair_class(&PairPublicKey::from_bytes(&bytes)),
            expected,
            "{name}"
        );
        if let Some(signature) = case.get("forged_signature") {
            let signature = unhex(signature.as_str().expect("a string"));
            assert_eq!(signature.len(), MLDSA87_SIGNATURE_LENGTH, "{name}");
            assert_eq!(expected, "weak_key", "{name}");
            forged.push((name, key, signature));
        }
        names.push(name.to_owned());
    }
    for (name, _, signature) in &forged {
        for (other, other_key, _) in &forged {
            let accepted = ParsedPublicKey::new(&ML_DSA_87, other_key)
                .unwrap()
                .verify_sig(&message, signature)
                .is_ok();
            assert_eq!(accepted, name == other, "{name}'s signature under {other}");
        }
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
        if algorithm == RecoveryKeyAlgorithm::MlDsa87P384
            && let Ok(key) = PairPublicKey::from_bytes(&encoding)
        {
            assert_eq!(key.identity(), identity, "{name}");
        }
        names.push(name.to_owned());
    }
    names
}

/// The public key of a well-laid-out public key file: the digits between
/// its header line and its final newline.
fn public_key_file_digits(content: &[u8]) -> Option<&str> {
    let header = b"skyoauth-recovery-public-key-v1 mldsa87+p384\n";
    let digits = content.strip_prefix(&header[..])?.strip_suffix(b"\n")?;
    let digits = std::str::from_utf8(digits).ok()?;
    let lowercase_digits = digits.len() == 2 * PAIR_PUBLIC_KEY_LENGTH
        && digits
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    lowercase_digits.then_some(digits)
}

/// Reads `key_file.v1.json` as far as the service can: the public key and
/// identity of every valid key file and public key file, and the pair
/// refusal of every `key:<class>` public key file, through
/// [`PairPublicKey::from_bytes`]. The layout refusals (and `key_not_valid`,
/// a scalar the provider refuses) are the workstation's parsers' alone.
/// Returns the names, of both lists.
fn run_key_file_public_keys(fixture: &Value, pair_key: &Value) -> Vec<String> {
    let layout_classes = BTreeSet::from([
        "unknown_version",
        "not_recovery_key",
        "key_not_valid",
        "not_public_key",
    ]);
    let mut names = Vec::new();
    for cases in ["key_file_cases", "public_key_file_cases"] {
        for case in list(fixture, cases) {
            let name = text(case, "case");
            let expected = text(case, "expected");
            let mut allowed = BTreeSet::from(["case", "content", "expected"]);
            if expected == "valid" {
                allowed.extend(["public_key", "identity"]);
                let public_key = unhex(text(case, "public_key"));
                let key = PairPublicKey::from_bytes(&public_key).unwrap();
                assert_eq!(key.identity(), text(case, "identity"), "{name}");
                if cases == "public_key_file_cases" {
                    let content = unhex(text(case, "content"));
                    assert_eq!(
                        public_key_file_digits(&content),
                        Some(to_hex(&public_key).as_str()),
                        "{name}"
                    );
                }
            } else if let Some(class) = expected.strip_prefix("key:") {
                assert_eq!(cases, "public_key_file_cases", "{name}");
                let content = unhex(text(case, "content"));
                let digits = public_key_file_digits(&content)
                    .unwrap_or_else(|| panic!("{name}: not a well-laid-out file"));
                let result = PairPublicKey::from_bytes(&unhex(digits));
                assert_eq!(pair_class(&result), class, "{name}");
                assert_eq!(
                    result.err().unwrap().to_string(),
                    text(&pair_key["messages"], class),
                    "{name}"
                );
            } else {
                assert!(layout_classes.contains(expected), "{name}: {expected}");
            }
            assert_eq!(members(case), allowed, "{name}");
            names.push(format!("{cases}/{name}"));
        }
    }
    names
}

/// The format constants the service duplicates from the workstation
/// (`skyoauth_operator::recovery`), pinned to the values of sections 2 to
/// 4 and to the fixtures' bytes.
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
    assert_eq!(RECOVERY_IDENTITY_PREFIX, "recovery-sha384:");
    assert_eq!(RECOVERY_IDENTITY_LENGTH, 112);
    assert_eq!(RecoveryKeyAlgorithm::Ed25519.name(), ED25519_ALGORITHM);
    assert_eq!(RecoveryKeyAlgorithm::MlDsa87P384.name(), PAIR_ALGORITHM);

    let fixture = recovery_fixture(PAIR_KEY_FIXTURE);
    for name in ["a", "b"] {
        let key = unhex(text(&fixture["keys"], name));
        assert_eq!(key.len(), PAIR_PUBLIC_KEY_LENGTH, "{name}");
        assert_eq!(key[..2], [PAIR_ENCODING_VERSION, PAIR_SUITE]);
        assert_eq!(
            usize::from(u16::from_be_bytes([key[2], key[3]])),
            MLDSA87_PUBLIC_KEY_LENGTH
        );
        assert_eq!(
            usize::from(u16::from_be_bytes([key[2596], key[2597]])),
            P384_POINT_LENGTH
        );
    }
    for name in ["first", "second", "by_b"] {
        let signature = unhex(text(&fixture["signatures"], name));
        assert_eq!(signature.len(), PAIR_SIGNATURE_LENGTH, "{name}");
        assert_eq!(signature[..2], [PAIR_ENCODING_VERSION, PAIR_SUITE]);
        assert_eq!(
            usize::from(u16::from_be_bytes([signature[2], signature[3]])),
            MLDSA87_SIGNATURE_LENGTH
        );
        assert_eq!(
            usize::from(u16::from_be_bytes([signature[4631], signature[4632]])),
            P384_SIGNATURE_LENGTH
        );
    }
}

/// The service's manifest names `aws-lc-rs` on exactly the approved line
/// (docs/proposals/recovery-hybrid-key.md, section 9, PR 1a): `=1.19.0`,
/// no default features, `aws-lc-sys` alone; and the lock file has one
/// `aws-lc-rs` package, at that version, which the service's entry lists.
// Mutants: a feature added (`prebuilt-nasm`, `unstable`, `fips`), the
// defaults turned on, the version loosened, a second line.
#[test]
fn the_pair_dependency_is_pinned_in_the_service_manifest() {
    let root = workspace_root();
    let manifest = std::fs::read_to_string(root.join("service/Cargo.toml")).unwrap();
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
    let service_entry = lock
        .split("[[package]]")
        .find(|entry| entry.contains("name = \"skyoauth-service\"\n"))
        .unwrap();
    assert!(service_entry.contains("\n \"aws-lc-rs\",\n"));
}

/// Runs every reader and fails for a file under `_recovery/`, a member, a
/// case or a vendored test that neither this target nor the scenarios'
/// `pg` target reads.
#[test]
fn every_pair_fixture_file_and_case_is_covered() {
    let files: BTreeSet<String> = std::fs::read_dir(recovery_dir())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    let mut known: BTreeSet<String> = READ_BY_THE_SCENARIOS.map(String::from).into();
    known.extend(
        [
            PAIR_KEY_FIXTURE,
            P384_POINT_FIXTURE,
            WEAK_KEY_FIXTURE,
            WEAK_KEY_GENERATOR,
            RECOVERY_IDENTITY_FIXTURE,
            PAIR_TEST_KEY_FIXTURE,
            KEY_FILE_FIXTURE,
            vendor::VENDOR_DIR,
            challenge_v2::CHALLENGE_V2_FIXTURE,
            challenge_v2::SIGNATURE_V2_FIXTURE,
        ]
        .map(String::from),
    );
    assert_eq!(files, known);
    challenge_v2::every_v2_case_is_covered();

    let test_key = recovery_fixture(PAIR_TEST_KEY_FIXTURE);
    assert_eq!(
        members(&test_key),
        BTreeSet::from(["fixture_version", "kind", "description", "keys"])
    );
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
    let messages = &pair_key["messages"];
    let mut message_classes: BTreeSet<&str> =
        PAIR_KEY_ERRORS.iter().map(|(_, class)| *class).collect();
    message_classes.extend(["not_hex", "bad_signature"]);
    assert_eq!(members(messages), message_classes);
    for (error, class) in PAIR_KEY_ERRORS {
        assert_eq!(error.to_string(), text(messages, class), "{class}");
    }
    assert_eq!(
        PairVerifyError::BadSignature.to_string(),
        text(messages, "bad_signature")
    );
    assert_eq!(members(&pair_key["keys"]), BTreeSet::from(["a", "b"]));
    for name in ["a", "b"] {
        assert_eq!(
            unhex(text(&pair_key["keys"], name)),
            test_pair(name).public_key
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
    let bases: BTreeSet<&str> = verify_cases.iter().map(|c| text(c, "base")).collect();
    assert_eq!(bases, members(&pair_key["signatures"]));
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
    assert_eq!(
        classes(verify_cases),
        BTreeSet::from(["valid", "bad_signature"].map(String::from))
    );
    for case in [
        "valid_with_s_replaced_by_n_minus_s",
        "valid_second_signature_of_the_same_message",
        "bit_flipped_in_mldsa_z",
        "bit_flipped_in_p384_s",
        "mldsa_signature_alone",
        "p384_signature_alone",
        "mldsa_half_of_b",
        "p384_half_of_b",
        "mldsa_signed_with_a_context",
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
    assert_eq!(weak["kind"], "recovery_weak_key");
    assert!(text(&weak, "description").contains(WEAK_KEY_GENERATOR));
    let weak_cases = list(&weak, "cases");
    assert_eq!(
        run_weak_key_cases(&weak, &test_pair("a").public_key)
            .into_iter()
            .collect::<BTreeSet<_>>(),
        case_names(weak_cases)
    );
    for case in ["t1_all_zero", "t1_all_ones_bytes", "t1_mixed_0_1023"] {
        let case = weak_cases
            .iter()
            .find(|c| text(c, "case") == case)
            .unwrap_or_else(|| panic!("no weak case {case}"));
        assert!(case.get("forged_signature").is_some(), "{case}");
    }
    for case in ["strong_1024", "strong_1023"] {
        assert!(case_names(weak_cases).contains(case), "no weak case {case}");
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

    let key_file = recovery_fixture(KEY_FILE_FIXTURE);
    assert_eq!(
        members(&key_file),
        BTreeSet::from([
            "fixture_version",
            "kind",
            "description",
            "messages",
            "key_file_cases",
            "public_key_file_cases",
        ])
    );
    assert_eq!(key_file["kind"], "recovery_key_file");
    let mut all_key_file_cases = BTreeSet::new();
    for cases in ["key_file_cases", "public_key_file_cases"] {
        for name in case_names(list(&key_file, cases)) {
            all_key_file_cases.insert(format!("{cases}/{name}"));
        }
    }
    assert_eq!(
        run_key_file_public_keys(&key_file, &pair_key)
            .into_iter()
            .collect::<BTreeSet<_>>(),
        all_key_file_cases
    );

    vendor::every_vendored_test_is_covered();
}
