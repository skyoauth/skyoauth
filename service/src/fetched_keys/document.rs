//! What the two fetched documents say: an issuer's discovery document and
//! its JWK Set.

use serde_json::{Map, Value, json};

use crate::{
    jwk::{JwkError, JwkSet, KNOWN_ALGORITHMS, PRIVATE_MEMBERS, Points, parse_jwk, parse_jwk_set},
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

/// The keys of the JWK Set `body` that can verify a proof. A key of another
/// use, type, curve or algorithm is left out, as is one without a `kid` or,
/// where its type takes several algorithms, without an `alg`. The set is
/// refused if any key holds a private member, if nothing is left, and if what
/// is left breaks a rule of [`parse_jwk_set`].
pub(super) fn keys(body: &[u8]) -> Option<JwkSet> {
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
        let read: Map<String, Value> = READ_MEMBERS
            .iter()
            .filter_map(|&member| Some((member.to_owned(), key.get(member)?.clone())))
            .collect();
        // The points are checked once, by the parse of the whole set.
        match parse_jwk(&read, &KNOWN_ALGORITHMS, Points::Skip) {
            Err(
                JwkError::UnsupportedKeyType
                | JwkError::UnsupportedCurve
                | JwkError::UnsupportedAlgorithm
                | JwkError::ForbiddenAlgorithm
                | JwkError::AlgorithmRequired
                | JwkError::NoAllowedAlgorithm
                | JwkError::Use
                | JwkError::KeyOps
                | JwkError::MissingMember("kid"),
            ) => {}
            _ => usable.push(Value::Object(read)),
        }
    }
    parse_jwk_set(&json!({ "keys": usable }), &KNOWN_ALGORITHMS).ok()
}
