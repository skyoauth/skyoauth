//! `_profiles/wif.v1.json` says what it claims to: every accepted token
//! keeps the `wif` rules, and every refused one breaks the one rule it
//! names and no other. The rules below are written from
//! docs/contracts/token-profiles.md and identity-registry.md section 8, not
//! read from the file. This is a check of the fixture: no SkyOAuth verifier
//! or issuer is under test, and no conformance scenario rests on it.

use std::collections::BTreeSet;

use serde_json::{Map, Value};
use skyoauth_scenarios::fixtures::fixtures_dir;

const COMMON: [&str; 13] = [
    "iss",
    "sub",
    "aud",
    "iat",
    "nbf",
    "exp",
    "jti",
    "scope",
    "skyoauth_tenant",
    "skyoauth_profile",
    "skyoauth_profile_version",
    "skyoauth_policy_revision",
    "skyoauth_constraints",
];
/// What `wif` adds to [`COMMON`]; `act` in delegation only.
const WIF: [&str; 3] = ["skyoauth_mode", "skyoauth_grant", "act"];

fn catalogue() -> Value {
    let path = fixtures_dir().join("_profiles/wif.v1.json");
    let text = std::fs::read_to_string(&path).expect("read the profile catalogue");
    serde_json::from_str(&text).expect("the profile catalogue is JSON")
}

fn cases<'a>(catalogue: &'a Value, list: &str) -> &'a [Value] {
    let cases = catalogue[list].as_array().expect("a list of cases");
    assert!(!cases.is_empty(), "{list} is empty");
    cases
}

fn text<'a>(value: &'a Value, what: &str) -> &'a str {
    value.as_str().unwrap_or_else(|| panic!("{what}: {value}"))
}

/// The token of `case`: its base with `remove` and `set` applied. Each
/// removed member must exist, and each change must change something, so a
/// mistyped pointer fails here.
fn changed(catalogue: &Value, case: &Value) -> Value {
    let base = cases(catalogue, "accept")
        .iter()
        .find(|accepted| accepted["name"] == case["base"])
        .unwrap_or_else(|| panic!("no base for {}", case["name"]));
    let mut token = base.clone();
    let parent = |pointer: &str| {
        let (parent, name) = pointer.rsplit_once('/').expect("a JSON Pointer");
        (parent.to_owned(), name.to_owned())
    };
    for pointer in case["remove"].as_array().into_iter().flatten() {
        let (at, name) = parent(text(pointer, "a pointer"));
        let object = token.pointer_mut(&at).and_then(Value::as_object_mut);
        let removed = object.and_then(|object| object.remove(&name));
        assert!(removed.is_some(), "{}: nothing at {pointer}", case["name"]);
    }
    for (pointer, value) in case["set"].as_object().into_iter().flatten() {
        let (at, name) = parent(pointer);
        let object = token.pointer_mut(&at).and_then(Value::as_object_mut);
        let object = object.unwrap_or_else(|| panic!("{}: no object at {at}", case["name"]));
        let before = object.insert(name, value.clone());
        assert_ne!(before.as_ref(), Some(value), "{}: {pointer}", case["name"]);
    }
    token
}

/// An opaque ID (IR-024): any string that is not empty, whatever its prefix.
fn opaque(value: &Value) -> bool {
    value.as_str().is_some_and(|id| !id.is_empty())
}

/// A space-separated list of RFC 6749 `scope-token`s (IR-060, IR-066).
fn scope_tokens(scope: &str) -> bool {
    scope.split(' ').all(|token| {
        !token.is_empty()
            && token
                .bytes()
                .all(|b| b.is_ascii_graphic() && b != b'"' && b != b'\\')
    })
}

/// The rules of a verifier that `token` breaks. A rule about a claim is
/// judged only where the claim is there, so a missing claim breaks one rule.
fn broken(verifier: &Value, token: &Value) -> BTreeSet<&'static str> {
    let mut rules = BTreeSet::new();
    let mut refuse = |rule, broken: bool| {
        if broken {
            rules.insert(rule);
        }
    };
    let header = token["header"].as_object().expect("a header");
    let claims = token["claims"].as_object().expect("claims");
    refuse(
        "TP-012",
        header.get("typ").and_then(Value::as_str) != Some("skyoauth-access+jwt"),
    );
    let algorithms = verifier["algorithms"].as_array().expect("algorithms");
    refuse(
        "TP-013",
        !header
            .get("alg")
            .is_some_and(|alg| algorithms.contains(alg)),
    );
    refuse("TP-014", !header.get("kid").is_some_and(Value::is_string));
    refuse(
        "TP-030",
        COMMON.iter().any(|name| !claims.contains_key(*name)),
    );

    let wrong =
        |name: &str, right: &dyn Fn(&Value) -> bool| claims.get(name).is_some_and(|v| !right(v));
    refuse("TP-031", wrong("iss", &|v| *v == verifier["issuer"]));
    refuse("TP-032", wrong("aud", &|v| *v == verifier["audience"]));
    refuse("TP-034", wrong("scope", &Value::is_string));
    refuse(
        "IR-066",
        claims
            .get("scope")
            .and_then(Value::as_str)
            .is_some_and(|scope| !scope_tokens(scope)),
    );
    refuse("TP-035", wrong("skyoauth_policy_revision", &opaque));
    refuse(
        "IR-024",
        ["sub", "skyoauth_tenant", "skyoauth_grant"]
            .iter()
            .any(|name| wrong(name, &opaque)),
    );
    refuse("TP-021", wrong("skyoauth_profile", &|v| v == "wif"));
    refuse(
        "TP-021",
        wrong("skyoauth_profile_version", &|v| v.as_u64() == Some(1)),
    );
    refuse("TP-070", wrong("jti", &Value::is_string));

    let mode = claims.get("skyoauth_mode").and_then(Value::as_str);
    refuse("TP-040", !matches!(mode, Some("direct" | "delegation")));
    refuse("TP-040", !claims.contains_key("skyoauth_grant"));
    refuse(
        "TP-040",
        mode == Some("delegation") && !claims.contains_key("act"),
    );
    refuse(
        "TP-043",
        mode == Some("direct") && claims.contains_key("act"),
    );
    if let Some(act) = claims.get("act").filter(|_| mode == Some("delegation")) {
        refuse("TP-040", !act.get("sub").is_some_and(opaque));
        refuse("TP-046", act.get("iss") != Some(&verifier["issuer"]));
    }
    refuse(
        "TP-045",
        claims
            .keys()
            .any(|name| !COMMON.contains(&name.as_str()) && !WIF.contains(&name.as_str())),
    );

    let seconds = |name| claims.get(name).and_then(Value::as_u64);
    if let (Some(iat), Some(exp)) = (seconds("iat"), seconds("exp")) {
        let max = verifier["max_lifetime_seconds"]
            .as_u64()
            .expect("a lifetime");
        refuse("TP-060", exp.saturating_sub(iat) > max);
    }

    if let Some(constraints) = claims.get("skyoauth_constraints") {
        constraint_rules(verifier, constraints, &mut refuse);
    }
    rules
}

fn constraint_rules(
    verifier: &Value,
    constraints: &Value,
    refuse: &mut impl FnMut(&'static str, bool),
) {
    let constraints: &Map<String, Value> = constraints.as_object().expect("an object");
    let allowlist = constraints.get("authorization").and_then(Value::as_str) == Some("allowlist");
    refuse("TP-042", !allowlist);
    refuse(
        "IR-140",
        constraints.get("version").and_then(Value::as_u64) != Some(1),
    );
    if !allowlist {
        return;
    }
    let dimensions: Vec<&str> = verifier["required_dimensions"]
        .as_array()
        .expect("dimensions")
        .iter()
        .map(|name| text(name, "a dimension"))
        .collect();
    refuse(
        "IR-140",
        constraints.keys().any(|name| {
            !["version", "authorization"].contains(&name.as_str())
                && !dimensions.contains(&name.as_str())
        }),
    );
    refuse(
        "IR-121",
        dimensions.iter().any(|name| {
            !constraints
                .get(*name)
                .and_then(Value::as_array)
                .is_some_and(|values| !values.is_empty() && values.iter().all(opaque))
        }),
    );
}

/// The issuer's own rules that `token` breaks, beyond a verifier's.
fn issuer_broken(token: &Value) -> BTreeSet<&'static str> {
    let mut rules = BTreeSet::new();
    let claims = &token["claims"];
    let scopes: Vec<&str> = text(&claims["scope"], "scope").split(' ').collect();
    if !scopes.windows(2).all(|pair| pair[0] < pair[1]) {
        rules.insert("TP-034");
    }
    let seconds = |name: &str| claims[name].as_u64().expect("a NumericDate");
    if !(seconds("iat") <= seconds("nbf") && seconds("nbf") < seconds("exp")) {
        rules.insert("T20.2");
    }
    rules
}

#[test]
fn catalogue_envelope() {
    let catalogue = catalogue();
    assert_eq!(catalogue["fixture_version"], 1);
    assert_eq!(catalogue["kind"], "token_profile_catalogue");
    assert_eq!(catalogue["catalogue"], "wif");
    let verifier = &catalogue["verifier"];
    assert_eq!(verifier["max_lifetime_seconds"], 300);
    assert_eq!(
        verifier["algorithms"],
        serde_json::json!(["ES256", "ES384"])
    );
    assert_eq!(
        verifier["required_dimensions"],
        serde_json::json!(["environments", "projects"])
    );
}

#[test]
fn the_accepted_tokens_keep_every_rule() {
    let catalogue = catalogue();
    let mut seen = BTreeSet::new();
    for case in cases(&catalogue, "accept") {
        let name = &case["name"];
        assert_eq!(
            broken(&catalogue["verifier"], case),
            BTreeSet::new(),
            "{name}"
        );
        assert_eq!(issuer_broken(case), BTreeSet::new(), "{name}");
        seen.insert((
            text(&case["claims"]["skyoauth_mode"], "a mode"),
            text(&case["header"]["alg"], "an algorithm"),
        ));
    }
    for wanted in [
        ("direct", "ES256"),
        ("delegation", "ES256"),
        ("delegation", "ES384"),
    ] {
        assert!(seen.contains(&wanted), "no accepted case for {wanted:?}");
    }
}

#[test]
fn each_refused_token_breaks_the_one_rule_it_names() {
    let catalogue = catalogue();
    for case in cases(&catalogue, "verifier_reject") {
        let rules = broken(&catalogue["verifier"], &changed(&catalogue, case));
        let rules: Vec<&str> = rules.into_iter().collect();
        assert_eq!(rules, [text(&case["rule"], "a rule")], "{}", case["name"]);
    }
    for case in cases(&catalogue, "issuer_reject") {
        let token = changed(&catalogue, case);
        let name = &case["name"];
        assert_eq!(
            broken(&catalogue["verifier"], &token),
            BTreeSet::new(),
            "{name}"
        );
        let rules: Vec<&str> = issuer_broken(&token).into_iter().collect();
        assert_eq!(rules, [text(&case["rule"], "a rule")], "{name}");
    }
}

#[test]
fn every_common_claim_has_a_case_without_it_and_case_names_are_unique() {
    let catalogue = catalogue();
    let rejected = cases(&catalogue, "verifier_reject");
    for claim in COMMON {
        let pointer = format!("/claims/{claim}");
        assert!(
            rejected.iter().any(|case| {
                case["remove"]
                    .as_array()
                    .is_some_and(|remove| remove.len() == 1 && remove[0] == pointer.as_str())
            }),
            "no case without {claim}"
        );
    }
    let mut names = BTreeSet::new();
    for list in ["accept", "verifier_reject", "issuer_reject"] {
        for case in cases(&catalogue, list) {
            let name = text(&case["name"], "a name");
            assert!(names.insert(name.to_owned()), "{name} appears twice");
            assert!(
                name.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
                "{name}"
            );
        }
    }
}
