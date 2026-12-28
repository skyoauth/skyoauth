//! A65, hermetic half: the parts of the deployment's signature algorithm
//! policy (`docs/proposals/signature-algorithm-policy.md`) that need no
//! database, run on x86_64 and on aarch64 by the `scenarios-hermetic` job.
//! Expected: the setting `SKYOAUTH_SIGNATURE_ALGORITHMS` names each of the
//! six keys in one of four states, every key `allowed` when it is unset
//! or empty; a malformed or nothing-usable setting refuses the start before
//! any connection, naming the variable and never the value; only a move out
//! of `refused` to `flagged` or `allowed`, or out of `blocked` to any
//! state, is a widening, whose acknowledgement is
//! `<event>;<from>;<to>`; a stored text that is not canonical is no policy;
//! an RSA key is `rsa2048` at exactly 2048 bits and `rsa` above, by its
//! modulus, on upload and stored; a refused key gets the typed error of
//! proposal section 5 and every other key is still accepted (tasks §8 row
//! A65).
//!
//! **Tests of A65's `implemented` M1a stage**, beside the `pg` tests of
//! `security::a65` (the `pg` target): they are the stage's tests of its
//! `scenarios-hermetic` legs. What they cannot show, the `pg`
//! tests do: the mirror's write, its event and revision, W1's comparison
//! under the row lock and the race, the column's `CHECK` and grant, and the
//! refusal at each writer with nothing written.
//!
//! Every input is the public surface a start or a write uses: the setting
//! through `persistence::signature_algorithms_from_lookup` and the
//! acknowledgement through
//! `persistence::acknowledge_algorithms_widening_from_lookup`, over a
//! lookup of the test's own values (the process environment is never read
//! or set); the stored text through `AlgorithmPolicy::parse_canonical`;
//! an upload through `trust::validate_upload` (stage A of the keyset write,
//! on its bounded blocking pool) and a stored set through
//! `jwk::parse_stored`; a keyset key's verdict through
//! `PublicJwk::policy_verdict` and an enrollment's through
//! `algorithm_enforcement::check_new_use`, the checks each writer runs
//! after its own (proposal section 5, "Order"). The expected texts are
//! written out here from the proposal (the six keys in byte-wise order,
//! `key=state` joined by commas), never built with the crate's own
//! formatter.
//!
//! Keys: P-256 is RFC 7517 appendix A.1, Ed25519 RFC 8037 appendix A.2,
//! the P-384 and P-521 points those of `service/tests/jwk.rs` (generated
//! with Python's `cryptography`), each checked on its curve with integer
//! arithmetic in Python for this module, never with this crate. The
//! operator keys are the `ed25519_rfc8032_test1` and
//! `p256_rfc6979_uncompressed` cases of
//! `tests/conformance/fixtures/_recovery/public_identity.v1.json`. An RSA
//! modulus here is not a product of primes: the parser checks its size, its
//! leading octet and its parity only.

use std::ffi::OsString;

use serde_json::{Value, json};
use skyoauth_service::{
    algorithm_enforcement::{Refused, check_new_use},
    algorithm_policy::{
        self, AlgorithmPolicy, AlgorithmState, DEFAULT_CANONICAL, INITIAL_EVENT, NothingUsable,
        PolicyKey, PolicyTextError,
    },
    identity::canonical_public_identity_with_algorithm,
    jwk::{Algorithm, DEFAULT_ALLOWED_ALGORITHMS, JwkError, JwkSetError, PublicJwk, parse_stored},
    persistence::{
        self, ACKNOWLEDGE_ALGORITHMS_WIDENING_VAR, ConfigError, SIGNATURE_ALGORITHMS_VAR,
        registry::{KeyAlgorithm, mirror::ConfiguredAlgorithms},
    },
    trust::{KeysetWriteError, validate_upload},
};

use super::rsa_fixture::rsa;

/// The six keys in the canonical text's order, byte-wise by name (proposal
/// section 3, "The row": so `rsa` before `rsa2048`).
const KEYS: [&str; 6] = ["ed25519", "p256", "p384", "p521", "rsa", "rsa2048"];

/// The four states the service parses (U2; `blocked`, slice 4).
const STATES: [&str; 4] = ["allowed", "flagged", "refused", "blocked"];

/// The canonical text of `states`, one per key of [`KEYS`].
fn canonical(states: [&str; 6]) -> String {
    KEYS.iter()
        .zip(states)
        .map(|(key, state)| format!("{key}={state}"))
        .collect::<Vec<_>>()
        .join(",")
}

/// The canonical text with `key` in `state` and every other key `allowed`.
fn only(key: &str, state: &str) -> String {
    canonical(KEYS.map(|k| if k == key { state } else { "allowed" }))
}

/// The canonical text of `code`, one letter per key of [`KEYS`]: `a`
/// `allowed`, `f` `flagged`, `r` `refused`.
fn coded(code: &str) -> String {
    let states: Vec<&str> = code
        .chars()
        .map(|c| match c {
            'a' => "allowed",
            'f' => "flagged",
            'r' => "refused",
            other => panic!("{other} is no state"),
        })
        .collect();
    canonical(states.try_into().expect("one state per key"))
}

/// The policy key named `name`.
fn key(name: &str) -> PolicyKey {
    PolicyKey::from_name(name).unwrap_or_else(|| panic!("{name} is not a policy key"))
}

/// `SKYOAUTH_SIGNATURE_ALGORITHMS` as the start reads it, from `value`
/// (`None`: unset) instead of the process environment.
fn read(value: Option<OsString>) -> Result<AlgorithmPolicy, ConfigError> {
    persistence::signature_algorithms_from_lookup(|var| {
        assert_eq!(var, SIGNATURE_ALGORITHMS_VAR, "the setting's read");
        value.clone()
    })
}

/// The policy of the well-formed setting `text`.
#[track_caller]
fn setting(text: &str) -> AlgorithmPolicy {
    read(Some(text.into())).unwrap_or_else(|err| panic!("{text:?}: {err}"))
}

/// The refusal of the setting `value`, which must name the variable and be
/// one of the refusals that carry nothing of any value: each is a rule's
/// name alone, so neither its Display nor its Debug can show a part of
/// `value`, whatever its syntax.
#[track_caller]
fn refused_setting(value: OsString) -> ConfigError {
    let shown = format!("{value:?}");
    let err = match read(Some(value.clone())) {
        Err(err) => err,
        Ok(policy) => panic!("{shown} was read as {policy}"),
    };
    let display = err.to_string();
    assert!(
        display.starts_with("SKYOAUTH_SIGNATURE_ALGORITHMS "),
        "{shown}: {display}"
    );
    let rules = [
        PolicyTextError::Syntax,
        PolicyTextError::UnknownKey,
        PolicyTextError::UnknownState,
        PolicyTextError::RepeatedKey,
    ];
    let fixed = rules
        .map(ConfigError::SignatureAlgorithms)
        .into_iter()
        .chain(
            [NothingUsable::Identities, NothingUsable::Everything].map(ConfigError::NothingUsable),
        );
    assert!(
        fixed.into_iter().any(|fixed| fixed == err),
        "{shown}: {err:?}"
    );
    err
}

// ---------------------------------------------------------------------------
// The setting

/// Unset and empty are every key `allowed`, the column's `DEFAULT` text;
/// each of the six keys alone in each of the four states is read as that
/// state with every other key `allowed`; a setting naming every key, in any
/// order, is the policy whose canonical text lists them byte-wise.
#[test]
fn a65_pos_each_key_takes_each_state_and_unset_or_empty_is_every_key_allowed() {
    let default = canonical(["allowed"; 6]);
    assert_eq!(
        default,
        "ed25519=allowed,p256=allowed,p384=allowed,p521=allowed,rsa=allowed,rsa2048=allowed"
    );
    assert_eq!(DEFAULT_CANONICAL, default, "the column's DEFAULT");
    for unset in [None, Some(OsString::new())] {
        let policy = read(unset.clone()).unwrap();
        assert_eq!(policy.canonical(), default, "{unset:?}");
        assert_eq!(policy, AlgorithmPolicy::default(), "{unset:?}");
        for name in KEYS {
            assert_eq!(policy.state(key(name)), AlgorithmState::Allowed, "{name}");
        }
    }
    for name in KEYS {
        for state in STATES {
            let policy = setting(&format!("{name}={state}"));
            assert_eq!(policy.canonical(), only(name, state), "{name}={state}");
            for other in KEYS {
                let want = if other == name { state } else { "allowed" };
                assert_eq!(
                    policy.state(key(other)).name(),
                    want,
                    "{name}={state}: {other}"
                );
            }
        }
    }
    let every = setting(
        "rsa2048=flagged,rsa=refused,p521=flagged,p384=refused,p256=allowed,ed25519=flagged",
    );
    let text = "ed25519=flagged,p256=allowed,p384=refused,p521=flagged,rsa=refused,rsa2048=flagged";
    assert_eq!(every.canonical(), text);
    assert_eq!(setting(text), every, "the canonical text is a setting too");
    // A key not named stays allowed.
    assert_eq!(
        setting("rsa=refused,p384=refused").canonical(),
        coded("aarara")
    );
}

/// An unknown key or state (`block`, a near miss, included), a repeated
/// key, an empty entry, a key with no state or two, white space, another
/// case, another separator and a value that is not UTF-8 are each refused
/// by the start's read, before any connection, with an error that names
/// the variable and never the value. The control: well-formed settings
/// pass the same read, so each refusal is the parse's of its value.
#[test]
fn a65_neg_a_malformed_setting_is_refused_naming_only_the_variable() {
    use PolicyTextError::{RepeatedKey, UnknownKey, UnknownState};
    for value in [
        "p256=flagged",
        "rsa2048=refused,p256=flagged",
        "rsa=allowed",
    ] {
        setting(value);
    }
    for (value, rule) in [
        ("es256=refused", UnknownKey),
        ("rsa4096=refused", UnknownKey),
        ("ed448=flagged", UnknownKey),
        ("p256=flagged,x25519=refused", UnknownKey),
        ("p256=block", UnknownState),
        ("p256=warn", UnknownState),
        ("rsa=deny", UnknownState),
        ("p256=flagged,p256=flagged", RepeatedKey),
        ("p256=flagged,p256=refused", RepeatedKey),
        ("rsa=refused,p256=flagged,rsa=allowed", RepeatedKey),
    ] {
        assert_eq!(
            refused_setting(value.into()),
            ConfigError::SignatureAlgorithms(rule),
            "{value:?}"
        );
    }
    // Any other syntax: the proposal names no rule for each, only the
    // refusal.
    let mut others: Vec<OsString> = [
        ",",
        "p256",
        "p256=",
        "=refused",
        "p256=flagged,",
        ",p256=flagged",
        "p256=flagged,,rsa=refused",
        "p256=flagged=refused",
        "p256==flagged",
        "P256=flagged",
        "p256=Refused",
        "RSA2048=refused",
        "p256=flagged, rsa=refused",
        " p256=flagged",
        "p256=flagged\n",
        "p256\t=flagged",
        "p256=flagged;rsa=refused",
        "p256:flagged",
        "\"p256=flagged\"",
    ]
    .map(OsString::from)
    .into();
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt as _;
        others.push(OsString::from_vec(b"p256=flagged\xff".to_vec()));
        others.push(OsString::from_vec(b"p256=fl\x80agged".to_vec()));
    }
    for value in others {
        let shown = format!("{value:?}");
        let err = refused_setting(value);
        assert!(
            matches!(err, ConfigError::SignatureAlgorithms(_)),
            "{shown}: {err:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// Nothing usable

/// `ed25519` and `p256` both `refused`, whatever the other keys, and all
/// six `refused`, refuse the start before any connection, naming the
/// variable, never the value; refusing every key is reported as such.
#[test]
fn a65_neg_refusing_ed25519_and_p256_or_every_key_leaves_nothing_usable() {
    for (value, reason) in [
        ("ed25519=refused,p256=refused", NothingUsable::Identities),
        ("ed25519=blocked,p256=blocked", NothingUsable::Identities),
        ("ed25519=refused,p256=blocked", NothingUsable::Identities),
        (
            "ed25519=blocked,p256=blocked,p384=blocked,p521=blocked,rsa=blocked,rsa2048=blocked",
            NothingUsable::Everything,
        ),
        ("p256=refused,ed25519=refused", NothingUsable::Identities),
        (
            "ed25519=refused,p256=refused,p384=flagged,p521=allowed,rsa=flagged",
            NothingUsable::Identities,
        ),
        (
            "ed25519=refused,p256=refused,p384=refused,p521=refused,rsa=refused",
            NothingUsable::Identities,
        ),
        (
            "ed25519=refused,p256=refused,p384=refused,p521=refused,rsa=refused,rsa2048=refused",
            NothingUsable::Everything,
        ),
        (
            "rsa2048=refused,rsa=refused,p521=refused,p384=refused,p256=refused,ed25519=refused",
            NothingUsable::Everything,
        ),
    ] {
        let err = refused_setting(value.into());
        assert_eq!(err, ConfigError::NothingUsable(reason), "{value}");
        assert!(
            err.to_string()
                .starts_with("SKYOAUTH_SIGNATURE_ALGORITHMS leaves nothing usable"),
            "{err}"
        );
    }
}

/// The controls: refusing `ed25519` alone or `p256` alone, either RSA size
/// or both, every key but `ed25519`, every key but `p256`, or every key
/// but a `flagged` `p256` (flagged is usable), each leaves something
/// usable, and the start reads it.
#[test]
fn a65_pos_refusing_ed25519_alone_or_one_rsa_size_leaves_something_usable() {
    for (value, states) in [
        ("ed25519=refused", "raaaaa"),
        ("p256=refused", "araaaa"),
        ("rsa2048=refused", "aaaaar"),
        ("rsa=refused", "aaaara"),
        ("rsa=refused,rsa2048=refused", "aaaarr"),
        (
            "p256=refused,p384=refused,p521=refused,rsa=refused,rsa2048=refused",
            "arrrrr",
        ),
        (
            "ed25519=refused,p384=refused,p521=refused,rsa=refused,rsa2048=refused",
            "rarrrr",
        ),
        (
            "ed25519=refused,p256=flagged,p384=refused,p521=refused,rsa=refused,rsa2048=refused",
            "rfrrrr",
        ),
    ] {
        let policy = setting(value);
        assert_eq!(policy.canonical(), coded(states), "{value}");
        assert_eq!(policy.check_usable(), Ok(()), "{value}");
    }
}

// ---------------------------------------------------------------------------
// Widening (W1)

/// A move of a key out of `refused`, to `allowed` or to `flagged`, widens
/// exactly that key; with several keys moved at once, exactly the keys
/// leaving `refused`, in canonical order, and not a key narrowed beside
/// them.
#[test]
fn a65_neg_a_move_out_of_refused_flagged_included_widens_exactly_that_key() {
    for name in KEYS {
        let from = setting(&format!("{name}=refused"));
        for to in ["allowed", "flagged"] {
            let configured = setting(&format!("{name}={to}"));
            assert_eq!(
                configured.widened_keys(&from),
                [key(name)],
                "{name}: refused to {to}"
            );
        }
    }
    // Out of `blocked`, `refused` included; into it is no widening.
    for name in KEYS {
        let from = setting(&format!("{name}=blocked"));
        for to in ["allowed", "flagged", "refused"] {
            let configured = setting(&format!("{name}={to}"));
            assert_eq!(
                configured.widened_keys(&from),
                [key(name)],
                "{name}: blocked to {to}"
            );
        }
    }
    let from = setting("rsa=refused,p256=refused,p384=flagged");
    let to = setting("p384=refused,rsa=flagged,ed25519=flagged");
    assert_eq!(
        to.widened_keys(&from),
        [key("p256"), key("rsa")],
        "{from} to {to}"
    );
}

/// `flagged` to `allowed` removes a warning, not a refusal, so it is no
/// widening; neither is any narrowing (`allowed` or `flagged` to
/// `refused`, `allowed` to `flagged`) nor an unchanged key.
#[test]
fn a65_pos_flagged_to_allowed_and_every_narrowing_widen_nothing() {
    for name in KEYS {
        for from in STATES {
            for to in STATES {
                let leaves_refused = from == "refused" && matches!(to, "allowed" | "flagged");
                if leaves_refused || (from == "blocked" && to != "blocked") {
                    continue;
                }
                let configured = setting(&format!("{name}={to}"));
                let row = setting(&format!("{name}={from}"));
                assert_eq!(configured.widened_keys(&row), [], "{name}: {from} to {to}");
            }
        }
    }
    let row = setting("p256=flagged,rsa2048=flagged");
    let configured = setting("p256=refused,rsa=refused,ed25519=flagged");
    assert_eq!(configured.widened_keys(&row), [], "{row} to {configured}");
}

/// W1's acknowledgement is `<event>;<from>;<to>`: `initial` while the
/// instance has no `change_algorithms` event, else that event's ID, then
/// the row's and the configured canonical text, whatever order the
/// setting named the keys in. The variable is read as it is set, byte for
/// byte, and never refuses the start's read of its configuration, whatever
/// it holds: the start compares it with the row under its lock (the `pg`
/// tests), and a value that matches nothing is logged and ignored.
#[test]
fn a65_pos_the_acknowledgement_is_the_event_or_initial_then_both_canonical_texts() {
    assert_eq!(INITIAL_EVENT, "initial");
    let row = setting("p256=refused");
    let configured = setting("rsa2048=flagged,p256=allowed");
    let from = only("p256", "refused");
    let to = only("rsa2048", "flagged");
    assert_eq!(
        algorithm_policy::acknowledgement(None, &row, &configured),
        format!("initial;{from};{to}")
    );
    assert_eq!(
        algorithm_policy::acknowledgement(Some("aud_0000000000000000000002"), &row, &configured),
        format!("aud_0000000000000000000002;{from};{to}")
    );
    let mut values: Vec<OsString> = [
        format!("initial;{from};{to}"),
        "initial;x;y".to_owned(),
        " initial ; with spaces ".to_owned(),
        "p256=refused".to_owned(),
    ]
    .map(OsString::from)
    .into();
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt as _;
        values.push(OsString::from_vec(b"initial;\xff;\xfe".to_vec()));
    }
    for value in values {
        let lookup = |var: &str| match var {
            SIGNATURE_ALGORITHMS_VAR => Some(OsString::from("p256=allowed")),
            ACKNOWLEDGE_ALGORITHMS_WIDENING_VAR => Some(value.clone()),
            other => panic!("the start read {other}"),
        };
        let configured = ConfiguredAlgorithms {
            policy: persistence::signature_algorithms_from_lookup(lookup)
                .unwrap_or_else(|err| panic!("{value:?}: {err}")),
            acknowledge_widening: persistence::acknowledge_algorithms_widening_from_lookup(lookup),
        };
        assert_eq!(configured.acknowledge_widening, Some(value.clone()));
        assert_eq!(configured.policy, AlgorithmPolicy::default(), "{value:?}");
    }
    let unset = persistence::acknowledge_algorithms_widening_from_lookup(|var| {
        assert_eq!(var, ACKNOWLEDGE_ALGORITHMS_WIDENING_VAR);
        None
    });
    assert_eq!(unset, None);
}

// ---------------------------------------------------------------------------
// The stored text

/// A stored text the reader cannot take as the canonical one is no policy
/// (fail closed), never every key `allowed`: a setting-style partial text,
/// a key out of order, missing or repeated, an unknown state, another
/// case, white space, an empty entry and the empty text. The control: the
/// canonical text of each of the 4096 policies is read back as that policy.
#[test]
fn a65_neg_a_stored_text_that_is_not_canonical_reads_as_no_policy() {
    let mut count = 0;
    for index in 0..4_usize.pow(6) {
        let states: [&str; 6] =
            std::array::from_fn(|k| STATES[index / 4_usize.pow(5 - k as u32) % 4]);
        let text = canonical(states);
        let policy =
            AlgorithmPolicy::parse_canonical(&text).unwrap_or_else(|err| panic!("{text}: {err}"));
        for (name, state) in KEYS.iter().zip(states) {
            assert_eq!(policy.state(key(name)).name(), state, "{text}: {name}");
        }
        count += 1;
    }
    assert_eq!(count, 4096);
    let default = canonical(["allowed"; 6]);
    let mut not_canonical = vec![
        String::new(),
        "p256=refused".to_owned(),
        "ed25519=allowed,p256=allowed,p384=allowed,p521=allowed,rsa=allowed".to_owned(),
        "p256=allowed,ed25519=allowed,p384=allowed,p521=allowed,rsa=allowed,rsa2048=allowed"
            .to_owned(),
        "ed25519=allowed,p256=allowed,p384=allowed,p521=allowed,rsa2048=allowed,rsa=allowed"
            .to_owned(),
        format!("{default},rsa=allowed"),
        format!("{default},"),
        format!(",{default}"),
        format!(" {default}"),
        format!("{default}\n"),
        default.replace("p256=allowed", "p256=block"),
        default.replace("p256=allowed", "P256=allowed"),
        default.replace("p256=allowed", "p256=Allowed"),
        default.replace(',', ", "),
        default.replace(",p384", ",,p384"),
    ];
    not_canonical.push(default.replace("rsa2048=allowed", "rsa2048="));
    for text in not_canonical {
        assert!(
            AlgorithmPolicy::parse_canonical(&text).is_err(),
            "{text:?} was read as a policy"
        );
    }
}

// ---------------------------------------------------------------------------
// Keyset keys: the RSA size and the verdict

/// The Ed25519 key of RFC 8037 appendix A.2, with `alg` `EdDSA` or none.
fn ed25519(kid: &str, alg: bool) -> Value {
    let mut jwk = json!({"kty": "OKP", "crv": "Ed25519", "kid": kid,
        "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"});
    if alg {
        jwk["alg"] = json!("EdDSA");
    }
    jwk
}

/// An EC key on `crv` (the points named in the module docs), with its
/// curve's `alg` or none.
fn ec(kid: &str, crv: &str, alg: bool) -> Value {
    let (x, y, name) = match crv {
        "P-256" => (
            "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
            "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM",
            "ES256",
        ),
        "P-384" => (
            "qRllRbpjs0WpZzN326wyeDdyd_DuNSPjIaEW9aq7zWDKVCK37k6MmXTi1S9lLigq",
            "D9xVNK0DDLKUOB3ebm0L3nDrUEr2EP05s6TGcOsgNNkZjQPBEOgjbWsCT-WWX0A3",
            "ES384",
        ),
        "P-521" => (
            "ACZcq9r597gtjnSV4d4WBjMUaPF9ywO2R0MvC2vA2xTBOJ2D6SO7x6XIp1pV_hREE01OEgCbh95eah8S6-PEEiuK",
            "AZupTVy2snFxihMve6JA6-3G5VHhoDDZiGLQibc6EqQTFhsZqlN7SUsc-5NHRahHPDnLMGa-R2m_5laWIh7PH4Y0",
            "ES512",
        ),
        other => panic!("no {other} key here"),
    };
    let mut jwk = json!({"kty": "EC", "crv": crv, "kid": kid, "x": x, "y": y});
    if alg {
        jwk["alg"] = json!(name);
    }
    jwk
}

/// Stage A of a keyset upload, as the write runs it, with the default
/// allowed algorithms: the parsed keys, in `kid` order.
async fn upload(keys: Vec<Value>) -> Result<Vec<PublicJwk>, KeysetWriteError> {
    let validated = validate_upload(json!({ "keys": keys }), DEFAULT_ALLOWED_ALGORITHMS).await?;
    Ok(validated.keys().to_vec())
}

/// [`upload`] that must pass and return as many keys as it was given, so
/// the callers that pair the keys with their names pair every key.
async fn uploaded(keys: Vec<Value>) -> Vec<PublicJwk> {
    let parsed = upload(keys.clone())
        .await
        .unwrap_or_else(|err| panic!("{keys:?}: {err:?}"));
    assert_eq!(parsed.len(), keys.len(), "{keys:?}: the parsed keys");
    parsed
}

/// One key of each policy key with its `alg`, in `kid` order: `a` Ed25519,
/// `b` P-256, `c` P-384, `d` P-521, `e` RSA of 3072 bits (`rsa`), `f` RSA
/// of 2048 bits (`rsa2048`), each with its policy key and its `alg`.
async fn six_keys() -> Vec<(PublicJwk, &'static str, Algorithm)> {
    let keys = uploaded(vec![
        ed25519("a", true),
        ec("b", "P-256", true),
        ec("c", "P-384", true),
        ec("d", "P-521", true),
        rsa("e", "RS256", 3072),
        rsa("f", "PS256", 2048),
    ])
    .await;
    let names = [
        ("ed25519", Algorithm::EdDsa),
        ("p256", Algorithm::Es256),
        ("p384", Algorithm::Es384),
        ("p521", Algorithm::Es512),
        ("rsa", Algorithm::Rs256),
        ("rsa2048", Algorithm::Ps256),
    ];
    assert_eq!(keys.len(), names.len(), "one name for each uploaded key");
    keys.into_iter()
        .zip(names)
        .map(|(jwk, (name, alg))| (jwk, name, alg))
        .collect()
}

/// A modulus of exactly 2048 bits is `rsa2048` and one of 2049, 3072, 4096
/// or 8192 bits `rsa`, whether the key names `RS256` or `PS256` (the key,
/// not its `alg`, decides), on the uploaded keys and on the same set
/// stored and read back.
#[tokio::test]
async fn a65_pos_a_2048_bit_modulus_is_rsa2048_and_2049_to_8192_bits_rsa_on_upload_and_stored() {
    let sizes = [
        (2048, "rsa2048"),
        (2049, "rsa"),
        (3072, "rsa"),
        (4096, "rsa"),
        (8192, "rsa"),
    ];
    for alg in ["RS256", "PS256"] {
        let keys: Vec<Value> = sizes
            .iter()
            .map(|&(bits, _)| rsa(&format!("k{bits}"), alg, bits))
            .collect();
        let validated = validate_upload(json!({ "keys": keys }), DEFAULT_ALLOWED_ALGORITHMS)
            .await
            .unwrap_or_else(|err| panic!("{alg}: {err:?}"));
        let want: Vec<PolicyKey> = sizes.iter().map(|&(_, name)| key(name)).collect();
        let derived: Vec<PolicyKey> = validated
            .keys()
            .iter()
            .map(|jwk| jwk.key().policy_key())
            .collect();
        assert_eq!(derived, want, "{alg}, uploaded");
        let stored = parse_stored(validated.public_json()).unwrap();
        let reread: Vec<PolicyKey> = stored
            .keys()
            .iter()
            .map(|jwk| jwk.key().policy_key())
            .collect();
        assert_eq!(reread, want, "{alg}, stored");
        for &(bits, name) in &sizes {
            let one = uploaded(vec![rsa("k", alg, bits)]).await;
            assert_eq!(one[0].key().policy_key(), key(name), "{alg}, {bits} bits");
        }
    }
}

/// A 2047-bit modulus is refused by the upload's size floor and an
/// 8193-bit one by its ceiling: the parse refuses them, with its own
/// errors, before any policy verdict exists, whichever key of the set they
/// are. The control: 2048 and 8192 bits pass the same upload.
#[tokio::test]
async fn a65_neg_a_2047_bit_modulus_is_refused_by_the_size_floor_not_the_policy() {
    uploaded(vec![rsa("a", "RS256", 2048), rsa("b", "RS256", 8192)]).await;
    for (bits, error) in [
        (2047, JwkError::RsaModulusTooSmall { bits: 2047 }),
        (8193, JwkError::RsaModulusTooLarge { bits: 8193 }),
    ] {
        for keys in [
            vec![rsa("k", "RS256", bits)],
            vec![rsa("a", "RS256", 2048), rsa("k", "RS256", bits)],
        ] {
            let index = keys.len() - 1;
            match upload(keys).await {
                Err(KeysetWriteError::Upload(JwkSetError::Key { index: i, error: e }))
                    if i == index =>
                {
                    assert_eq!(e, error, "{bits} bits");
                }
                other => panic!("{bits} bits: expected the size bound's refusal, got {other:?}"),
            }
        }
    }
}

/// Under a policy that refuses one key, a parsed key of that key is
/// refused with the typed error of proposal section 5: an `EC` or `OKP`
/// key `AlgorithmNotAllowed` with its `alg`, or `NoAllowedAlgorithm`
/// without one; an RSA key `RsaSizeRefused` when the other RSA size is
/// still accepted, and `AlgorithmNotAllowed` with its `alg` when both are
/// refused. The control: every one of those keys passed the upload's parse
/// and is `allowed` under the default policy, so the refusal is the
/// policy's.
#[tokio::test]
async fn a65_neg_a_refused_key_is_refused_for_upload_with_its_typed_error() {
    let default = AlgorithmPolicy::default();
    let six = six_keys().await;
    for (jwk, name, _) in &six {
        assert_eq!(
            jwk.policy_verdict(&default),
            Ok(AlgorithmState::Allowed),
            "{name}"
        );
    }
    for (jwk, name, alg) in &six {
        let policy = setting(&format!("{name}=refused"));
        let want = if name.starts_with("rsa") {
            JwkError::RsaSizeRefused
        } else {
            JwkError::AlgorithmNotAllowed(*alg)
        };
        assert_eq!(jwk.policy_verdict(&policy), Err(want), "{name}=refused");
    }
    let both = setting("rsa=refused,rsa2048=refused");
    for (jwk, name, alg) in six.iter().filter(|(_, name, _)| name.starts_with("rsa")) {
        assert_eq!(
            jwk.policy_verdict(&both),
            Err(JwkError::AlgorithmNotAllowed(*alg)),
            "{name}, both RSA sizes refused"
        );
    }
    // A curve fixes the algorithm, so an EC or OKP key may omit `alg`.
    let bare = uploaded(vec![ed25519("a", false), ec("b", "P-256", false)]).await;
    let names = ["ed25519", "p256"];
    assert_eq!(bare.len(), names.len(), "one name for each uploaded key");
    for (jwk, name) in bare.iter().zip(names) {
        assert_eq!(
            jwk.policy_verdict(&default),
            Ok(AlgorithmState::Allowed),
            "{name}"
        );
        assert_eq!(
            jwk.policy_verdict(&setting(&format!("{name}=refused"))),
            Err(JwkError::NoAllowedAlgorithm),
            "{name}=refused, no alg"
        );
    }
}

/// Under a policy that refuses one key, every key of the other five is
/// still accepted for upload (`allowed`); under one that flags a key, that
/// key is accepted as `flagged` and the others as `allowed`.
#[tokio::test]
async fn a65_pos_under_a_refused_key_every_other_key_is_still_accepted_for_upload() {
    let six = six_keys().await;
    for refused in KEYS {
        let policy = setting(&format!("{refused}=refused"));
        for (jwk, name, _) in six.iter().filter(|(_, name, _)| *name != refused) {
            assert_eq!(
                jwk.policy_verdict(&policy),
                Ok(AlgorithmState::Allowed),
                "{refused}=refused: {name}"
            );
        }
    }
    for flagged in KEYS {
        let policy = setting(&format!("{flagged}=flagged"));
        for (jwk, name, _) in &six {
            let want = if *name == flagged {
                AlgorithmState::Flagged
            } else {
                AlgorithmState::Allowed
            };
            assert_eq!(
                jwk.policy_verdict(&policy),
                Ok(want),
                "{flagged}=flagged: {name}"
            );
        }
    }
}

/// `RS256` and `PS256` name both RSA keys, `rsa` and `rsa2048` (proposal
/// section 2, "Keys"), and every other name one curve's key; so under
/// `rsa2048 = refused` alone a source's `RS256` and `PS256` still name a
/// key the policy accepts, and the 2048-bit keys are refused one by one
/// while a 3072-bit `RS256` key is accepted.
#[tokio::test]
async fn a65_pos_rs256_and_ps256_name_both_rsa_sizes_so_refusing_rsa2048_alone_keeps_them() {
    for (name, keys) in [
        ("RS256", &["rsa", "rsa2048"][..]),
        ("PS256", &["rsa", "rsa2048"][..]),
        ("ES256", &["p256"][..]),
        ("ES384", &["p384"][..]),
        ("ES512", &["p521"][..]),
        ("EdDSA", &["ed25519"][..]),
    ] {
        let alg = Algorithm::from_name(name).unwrap_or_else(|| panic!("{name}"));
        let mut named: Vec<&str> = alg.policy_keys().iter().map(|k| k.name()).collect();
        named.sort_unstable();
        assert_eq!(named, keys, "{name}");
    }
    let policy = setting("rsa2048=refused");
    for name in ["RS256", "PS256"] {
        let alg = Algorithm::from_name(name).unwrap();
        assert!(
            alg.policy_keys()
                .iter()
                .any(|k| policy.state(*k) != AlgorithmState::Refused),
            "{name} names no accepted key under rsa2048=refused"
        );
    }
    let keys = uploaded(vec![rsa("a", "RS256", 3072), rsa("b", "RS256", 2048)]).await;
    assert_eq!(keys[0].policy_verdict(&policy), Ok(AlgorithmState::Allowed));
    assert_eq!(
        keys[1].policy_verdict(&policy),
        Err(JwkError::RsaSizeRefused)
    );
}

// ---------------------------------------------------------------------------
// Operator and checker keys

/// The DER of the case `case` of `_recovery/public_identity.v1.json` and
/// the identity it expects.
fn identity_case(case: &str) -> (Vec<u8>, String) {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/conformance/fixtures/_recovery/public_identity.v1.json"
    );
    let text = std::fs::read_to_string(path).unwrap_or_else(|err| panic!("{path}: {err}"));
    let doc: Value = serde_json::from_str(&text).unwrap_or_else(|err| panic!("{path}: {err}"));
    let found: Vec<&Value> = doc["cases"]
        .as_array()
        .expect("cases")
        .iter()
        .filter(|c| c["case"] == case)
        .collect();
    assert_eq!(found.len(), 1, "{case} in {path}");
    let unhex = |hex: &str| -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap())
            .collect()
    };
    // `hex`, then `fill_count` copies of the byte `fill_byte` (the file's
    // description).
    let spec = &found[0]["der"];
    let mut der = unhex(spec["hex"].as_str().expect("der.hex"));
    if let Some(count) = spec.get("fill_count") {
        let fill = unhex(spec["fill_byte"].as_str().expect("der.fill_byte"));
        let count = usize::try_from(count.as_u64().expect("der.fill_count")).unwrap();
        der.extend(std::iter::repeat_n(fill[0], count));
    }
    let identity = found[0]["expected"]["identity"].as_str().expect("identity");
    (der, identity.to_owned())
}

/// An operator credential's or checker's key is enrolled under its own
/// algorithm, derived from the key with its identity: the Ed25519 key is
/// `ed25519` and the P-256 key `p256`. Under a policy that refuses one of
/// them, an enrollment of that key is refused and of the other one is not;
/// a flagged one is accepted and flagged. The control: both are accepted,
/// not flagged, under the default policy; and a key of no accepted form is
/// refused by the identity check under every policy, before any verdict
/// (the policy only narrows).
#[test]
fn a65_neg_an_enrollment_of_a_refused_identity_key_is_refused_and_of_the_other_key_is_not() {
    let mut enrolled = Vec::new();
    for (case, name) in [
        ("ed25519_rfc8032_test1", "ed25519"),
        ("p256_rfc6979_uncompressed", "p256"),
    ] {
        let (der, identity) = identity_case(case);
        let (got, algorithm) = canonical_public_identity_with_algorithm(&der)
            .unwrap_or_else(|err| panic!("{case}: {err}"));
        assert_eq!(got, identity, "{case}");
        assert_eq!(algorithm.policy_key(), key(name), "{case}");
        enrolled.push((algorithm, name));
    }
    assert_eq!(
        enrolled.iter().map(|(a, _)| *a).collect::<Vec<_>>(),
        [KeyAlgorithm::Ed25519, KeyAlgorithm::P256]
    );
    let surface = "a65.enrollment";
    let default = AlgorithmPolicy::default();
    for (algorithm, name) in &enrolled {
        assert_eq!(
            check_new_use(&default, surface, algorithm.policy_key()),
            Ok(false),
            "{name}"
        );
    }
    for (refused, flagged) in [("ed25519", "p256"), ("p256", "ed25519")] {
        let policy = setting(&format!("{refused}=refused,{flagged}=flagged"));
        for (algorithm, name) in &enrolled {
            let want = if *name == refused {
                Err(Refused)
            } else {
                Ok(true)
            };
            assert_eq!(
                check_new_use(&policy, surface, algorithm.policy_key()),
                want,
                "{refused}=refused,{flagged}=flagged: {name}"
            );
        }
    }
    let (rsa_shape, _) = identity_case("rsa_shape_4096_bytes");
    assert!(
        canonical_public_identity_with_algorithm(&rsa_shape).is_err(),
        "an RSA key is no operator or checker key under any policy"
    );
}
