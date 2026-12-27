//! The key vectors and JWK builders of the A05 upload tests: a helper
//! module of the `pg` target (`security::a05`, whose `security::a05_wire`
//! takes the vectors only, its keys having kids of their own) and of the
//! `hermetic` target (`security::a05_hermetic`), not a scenario (no test),
//! so both targets build their sets from the same keys.

use serde_json::{Value, json};

// Key vectors. RFC 7517 appendix A.1 / RFC 7638 section 3.1 (the RSA key,
// kid "2011-04-29"); RFC 7517 appendices A.1 and A.2 (the P-256 key and its
// private `d`); RFC 8037 appendices A.1 and A.2 (the Ed25519 key and its
// private `d`); the P-256 points 1G and 2G (as in `tests/security/a04.rs`,
// computed and cross-checked in Python there). The same values as
// `service/tests/jwk.rs`.
pub(super) const RSA_N: &str = "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw";
pub(super) const P256_X: &str = "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4";
pub(super) const P256_Y: &str = "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM";
pub(super) const P256_D: &str = "870MB6gfuTJ4HtUnUvYMyJpr5eUZNP4Bk43bVdj3eAE";
pub(super) const ED25519_X: &str = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";
pub(super) const ED25519_D: &str = "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A";
pub(super) const P256_1G: (&str, &str) = (
    "axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY",
    "T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU",
);
pub(super) const P256_2G: (&str, &str) = (
    "fPJ7GI0DT36KUjgDBLUaw8CJaeJ38hs1pgtI_EdmmXg",
    "B3dVENuO0EApPZrGn3Qw27p9reY86YIpngS3nSJ4c9E",
);

pub(super) fn p256(kid: &str, (x, y): (&str, &str)) -> Value {
    json!({"kty": "EC", "crv": "P-256", "kid": kid, "x": x, "y": y})
}

pub(super) fn rsa(kid: &str) -> Value {
    json!({"kty": "RSA", "alg": "RS256", "kid": kid, "n": RSA_N, "e": "AQAB"})
}

pub(super) fn ed25519(kid: &str) -> Value {
    json!({"kty": "OKP", "crv": "Ed25519", "kid": kid, "x": ED25519_X})
}

/// `key` with `member` set to `value`.
pub(super) fn with(mut key: Value, member: &str, value: Value) -> Value {
    key.as_object_mut()
        .expect("a key is an object")
        .insert(member.to_owned(), value);
    key
}

pub(super) fn set(keys: Vec<Value>) -> Value {
    json!({ "keys": keys })
}

/// The good key every negative set is built around: the RFC 7517 appendix
/// A.1 P-256 public key.
pub(super) fn good_key() -> Value {
    p256("good", (P256_X, P256_Y))
}
