//! What the two fetched documents say: an issuer's discovery document and
//! its JWK Set.

use serde_json::{Map, Value, json};

use crate::{
    jwk::{Algorithm, JwkSet, KNOWN_ALGORITHMS, PRIVATE_MEMBERS, parse_jwk_set},
    jws::parse_json,
};

/// The members of a fetched key that are read. Issuers send others (`x5c`,
/// `x5t`), which are left out.
const READ_MEMBERS: [&str; 10] = [
    "kty", "kid", "use", "alg", "key_ops", "n", "e", "crv", "x", "y",
];

/// The `jwks_uri` of the discovery document `body`, whose `issuer` is
/// `exact_issuer` byte for byte (OpenID Connect Discovery, section 4.3).
pub(super) fn jwks_uri(body: &[u8], exact_issuer: &str) -> Option<String> {
    let document = parse_json(body).ok()?;
    let member = |name: &str| document.get(name).and_then(Value::as_str);
    if member("issuer")? != exact_issuer {
        return None;
    }
    member("jwks_uri").map(str::to_owned)
}

/// Whether `key` says it is one that could verify a proof: a key type and
/// curve of the platform's, a signing use, and an algorithm where its type
/// takes several. A key without a `kid` cannot be chosen.
fn can_verify(key: &Map<String, Value>) -> bool {
    let string = |name: &str| key.get(name).and_then(Value::as_str);
    let curve = string("crv");
    let usable_type = match string("kty") {
        // Every RSA key takes several algorithms.
        Some("RSA") => key.contains_key("alg"),
        Some("EC") => matches!(curve, Some("P-256" | "P-384" | "P-521")),
        Some("OKP") => curve == Some("Ed25519"),
        _ => false,
    };
    usable_type
        && key.contains_key("kid")
        && key.get("use").is_none_or(|value| value == "sig")
        && key
            .get("key_ops")
            .is_none_or(|ops| *ops == json!(["verify"]))
        && key
            .get("alg")
            .is_none_or(|alg| alg.as_str().and_then(Algorithm::from_name).is_some())
}

/// The keys of the JWK Set `body` that can verify a proof ([`can_verify`]),
/// each with its [`READ_MEMBERS`] alone, as a set of their own. `None` if
/// `body` is no set or any key holds a private member.
pub(super) fn usable_keys(body: &[u8]) -> Option<Value> {
    let document = parse_json(body).ok()?;
    let mut usable = Vec::new();
    for key in document.get("keys")?.as_array()? {
        let key = key.as_object()?;
        if PRIVATE_MEMBERS
            .iter()
            .any(|member| key.contains_key(*member))
        {
            return None;
        }
        if can_verify(key) {
            let read: Map<String, Value> = READ_MEMBERS
                .iter()
                .filter_map(|&member| Some((member.to_owned(), key.get(member)?.clone())))
                .collect();
            usable.push(Value::Object(read));
        }
    }
    Some(json!({ "keys": usable }))
}

/// The set of [`usable_keys`], parsed in full; refused if it is empty or a
/// key breaks a rule of [`parse_jwk_set`].
pub(super) fn parse(usable: &Value) -> Option<JwkSet> {
    parse_jwk_set(usable, &KNOWN_ALGORITHMS).ok()
}
