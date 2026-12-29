//! The pair's key file and public key file (section 1) against
//! `key_file.v1.json`: [`parse_key_file`] and [`parse_public_key_file`],
//! every case, with the refusal of a public key inside a well-laid-out
//! public key file checked against `pair_key.v1.json`'s classes.

use std::collections::BTreeSet;

use serde_json::Value;
use skyoauth_operator::recovery::{
    KEY_FILE_HEADER, KEY_FILE_LENGTH, KEY_FILE_VERSION_PREFIX, KeyTextError, MAX_KEY_FILE_BYTES,
    MAX_PUBLIC_KEY_FILE_BYTES, PUBLIC_KEY_FILE_HEADER, PUBLIC_KEY_FILE_LENGTH, PairKeyError,
    PublicKeyTextError, parse_key_file, parse_public_key_file,
};

use super::{P384_N, PAIR_KEY_ERRORS, PAIR_KEY_FIXTURE, test_pair, to_hex};
use crate::{
    case_names, members,
    support::{list, recovery_fixture, text, unhex},
};

pub const KEY_FILE_FIXTURE: &str = "key_file.v1.json";

/// Every key file error, with its class in the fixture.
const KEY_TEXT_ERRORS: [(KeyTextError, &str); 3] = [
    (KeyTextError::UnknownVersion, "unknown_version"),
    (KeyTextError::NotRecoveryKey, "not_recovery_key"),
    (KeyTextError::KeyNotValid, "key_not_valid"),
];

/// The class of a public key file refusal: `not_public_key`, or
/// `key:<class>` with the pair key refusal's class.
fn public_key_text_class(err: PublicKeyTextError) -> String {
    match err {
        PublicKeyTextError::NotPublicKey => "not_public_key".to_owned(),
        PublicKeyTextError::Key(inner) => {
            let class = PAIR_KEY_ERRORS
                .iter()
                .find(|(error, _)| *error == inner)
                .expect("every error has a class")
                .1;
            format!("key:{class}")
        }
    }
}

/// Checks the members of a case: `public_key` and `identity` exactly when
/// it is valid.
fn check_case_members(case: &Value) {
    let name = text(case, "case");
    let mut expected = BTreeSet::from(["case", "content", "expected"]);
    if text(case, "expected") == "valid" {
        expected.extend(["public_key", "identity"]);
    }
    assert_eq!(members(case), expected, "{name}");
}

/// Runs every `key_file_cases` case through [`parse_key_file`]. Returns
/// the names.
fn run_key_file_cases(fixture: &Value) -> Vec<String> {
    let messages = &fixture["messages"]["key_file"];
    let mut names = Vec::new();
    for case in list(fixture, "key_file_cases") {
        let name = text(case, "case");
        check_case_members(case);
        let content = unhex(text(case, "content"));
        let expected = text(case, "expected");
        match parse_key_file(&content) {
            Ok(signer) => {
                assert_eq!(expected, "valid", "{name}");
                assert_eq!(
                    signer.public_key().as_bytes().to_vec(),
                    unhex(text(case, "public_key")),
                    "{name}"
                );
                assert_eq!(
                    signer.public_key().identity(),
                    text(case, "identity"),
                    "{name}"
                );
            }
            Err(err) => {
                let class = KEY_TEXT_ERRORS
                    .iter()
                    .find(|(error, _)| *error == err)
                    .expect("every error has a class")
                    .1;
                assert_eq!(class, expected, "{name}");
                assert_eq!(err.to_string(), text(messages, class), "{name}");
            }
        }
        names.push(name.to_owned());
    }
    names
}

/// Runs every `public_key_file_cases` case through
/// [`parse_public_key_file`]. Returns the names.
fn run_public_key_file_cases(fixture: &Value, pair_key: &Value) -> Vec<String> {
    let messages = &fixture["messages"]["public_key"];
    let mut names = Vec::new();
    for case in list(fixture, "public_key_file_cases") {
        let name = text(case, "case");
        check_case_members(case);
        let content = unhex(text(case, "content"));
        let expected = text(case, "expected");
        match parse_public_key_file(&content) {
            Ok(key) => {
                assert_eq!(expected, "valid", "{name}");
                assert_eq!(
                    key.as_bytes().to_vec(),
                    unhex(text(case, "public_key")),
                    "{name}"
                );
                assert_eq!(key.identity(), text(case, "identity"), "{name}");
            }
            Err(err) => {
                assert_eq!(public_key_text_class(err), expected, "{name}");
                match err {
                    PublicKeyTextError::NotPublicKey => {
                        assert_eq!(err.to_string(), text(messages, "not_public_key"), "{name}");
                        assert!(std::error::Error::source(&err).is_none(), "{name}");
                    }
                    PublicKeyTextError::Key(inner) => {
                        assert_eq!(err.to_string(), text(messages, "key"), "{name}");
                        let class = expected.strip_prefix("key:").unwrap();
                        assert_eq!(
                            inner.to_string(),
                            text(&pair_key["messages"], class),
                            "{name}"
                        );
                        assert_eq!(
                            std::error::Error::source(&err).map(ToString::to_string),
                            Some(inner.to_string()),
                            "{name}"
                        );
                    }
                }
            }
        }
        names.push(name.to_owned());
    }
    names
}

/// The file constants, pinned to section 1 and to the fixture's valid
/// files.
#[test]
fn the_key_file_constants_are_the_layout() {
    assert_eq!(KEY_FILE_HEADER, "skyoauth-recovery-key-v1 mldsa87+p384");
    assert_eq!(KEY_FILE_VERSION_PREFIX, "skyoauth-recovery-key-v");
    assert!(KEY_FILE_HEADER.starts_with(KEY_FILE_VERSION_PREFIX));
    assert_eq!(KEY_FILE_LENGTH, 200);
    assert_eq!(MAX_KEY_FILE_BYTES, 256);
    assert_eq!(
        PUBLIC_KEY_FILE_HEADER,
        "skyoauth-recovery-public-key-v1 mldsa87+p384"
    );
    assert_eq!(PUBLIC_KEY_FILE_LENGTH, 5436);
    assert_eq!(MAX_PUBLIC_KEY_FILE_BYTES, 8192);
    let fixture = recovery_fixture(KEY_FILE_FIXTURE);
    let valid_a = |cases: &str| {
        let case = list(&fixture, cases)
            .iter()
            .find(|c| text(c, "case") == "valid_a")
            .unwrap();
        unhex(text(case, "content"))
    };
    let pair = test_pair("a");
    assert_eq!(
        valid_a("key_file_cases"),
        format!(
            "{KEY_FILE_HEADER}\n{}\n{}\n",
            to_hex(&pair.seed),
            to_hex(&pair.scalar)
        )
        .into_bytes()
    );
    assert_eq!(
        valid_a("public_key_file_cases"),
        format!("{PUBLIC_KEY_FILE_HEADER}\n{}\n", to_hex(&pair.public_key)).into_bytes()
    );
}

/// Runs both readers and fails for a member or a case none reads.
pub fn every_key_file_case_is_covered() {
    let fixture = recovery_fixture(KEY_FILE_FIXTURE);
    let pair_key = recovery_fixture(PAIR_KEY_FIXTURE);
    assert_eq!(
        members(&fixture),
        BTreeSet::from([
            "fixture_version",
            "kind",
            "description",
            "messages",
            "key_file_cases",
            "public_key_file_cases",
        ])
    );
    assert_eq!(fixture["fixture_version"], 1);
    assert_eq!(fixture["kind"], "recovery_key_file");
    let messages = &fixture["messages"];
    assert_eq!(
        members(messages),
        BTreeSet::from(["key_file", "public_key"])
    );
    assert_eq!(
        members(&messages["key_file"]),
        KEY_TEXT_ERRORS
            .iter()
            .map(|(_, class)| *class)
            .collect::<BTreeSet<_>>()
    );
    for (error, class) in KEY_TEXT_ERRORS {
        assert_eq!(
            error.to_string(),
            text(&messages["key_file"], class),
            "{class}"
        );
    }
    assert_eq!(
        members(&messages["public_key"]),
        BTreeSet::from(["not_public_key", "key"])
    );
    assert_eq!(
        PublicKeyTextError::Key(PairKeyError::WeakKey).to_string(),
        text(&messages["public_key"], "key")
    );

    let key_cases = list(&fixture, "key_file_cases");
    assert_eq!(
        run_key_file_cases(&fixture)
            .into_iter()
            .collect::<BTreeSet<_>>(),
        case_names(key_cases)
    );
    let public_cases = list(&fixture, "public_key_file_cases");
    assert_eq!(
        run_public_key_file_cases(&fixture, &pair_key)
            .into_iter()
            .collect::<BTreeSet<_>>(),
        case_names(public_cases)
    );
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
                "unknown_version",
                "not_recovery_key",
                "key_not_valid"
            ]
            .map(String::from)
        )
    );
    let public_classes = classes(public_cases);
    assert!(public_classes.contains("valid") && public_classes.contains("not_public_key"));
    for class in &public_classes {
        if let Some(inner) = class.strip_prefix("key:") {
            assert!(
                PAIR_KEY_ERRORS.iter().any(|(_, known)| *known == inner),
                "{class}"
            );
        }
    }
    // Section 8's list for the key file parser.
    for case in [
        "valid_a",
        "missing_final_newline",
        "extra_final_newline",
        "crlf_throughout",
        "upper_case_seed",
        "upper_case_scalar",
        "non_hex_in_seed",
        "short_seed",
        "long_seed",
        "short_scalar",
        "long_scalar",
        "version_2",
        "header_without_prefix",
        "256_bytes",
        "257_bytes",
        "zero_scalar",
        "scalar_n",
        "scalar_n_plus_1",
    ] {
        assert!(
            case_names(key_cases).contains(case),
            "no key file case {case}"
        );
    }
    // The valid key files are the test pairs; the scalar cases are what
    // their names say.
    for (case, pair) in [
        ("valid_a", "a"),
        ("valid_b", "b"),
        ("valid_zero_seed_scalar_n_minus_1", "c"),
        ("valid_all_ff_seed_scalar_1", "d"),
    ] {
        let case = key_cases.iter().find(|c| text(c, "case") == case).unwrap();
        assert_eq!(unhex(text(case, "public_key")), test_pair(pair).public_key);
        assert_eq!(text(case, "identity"), test_pair(pair).identity);
    }
    let scalar_of = |name: &str| {
        let case = key_cases.iter().find(|c| text(c, "case") == name).unwrap();
        let content = unhex(text(case, "content"));
        String::from_utf8(content[103..199].to_vec()).unwrap()
    };
    assert_eq!(scalar_of("zero_scalar"), "0".repeat(96));
    assert_eq!(scalar_of("scalar_n"), P384_N);
    let mut n_plus_1 = unhex(P384_N);
    n_plus_1[47] += 1;
    assert_eq!(scalar_of("scalar_n_plus_1"), to_hex(&n_plus_1));
}
