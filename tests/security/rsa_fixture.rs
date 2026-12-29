//! The unpadded base64url encoder and the RSA JWK builder of the A65
//! tests: a helper module of the `pg` target (`security::a65`) and of the
//! `hermetic` target (`security::a65_hermetic`), not a scenario (no test,
//! no name matching `a\d\d_`), so both targets encode their RSA fixtures
//! the same way.

use serde_json::{Value, json};

/// The base64url encoder of the package's mocks, which is written out
/// there so no expected value is built with the crate's own encoder.
pub(crate) use skyoauth_scenarios::jws::b64url as b64;

/// An RSA JWK `kid` with `alg` whose odd modulus has exactly `bits` bits
/// (its first octet holds the top bit, the others are `0xa5`), `e` 65537.
/// Not a product of primes: the parser checks the size, the leading octet
/// and the parity only.
pub(crate) fn rsa(kid: &str, alg: &str, bits: usize) -> Value {
    let mut n = vec![0xa5_u8; bits.div_ceil(8)];
    n[0] = 1 << ((bits - 1) % 8);
    *n.last_mut().unwrap() |= 1;
    json!({"kty": "RSA", "kid": kid, "alg": alg, "n": b64(&n), "e": "AQAB"})
}
