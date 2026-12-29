//! The unpadded base64url encoder and the RSA JWK builder of the A65
//! tests: a helper module of the `pg` target (`security::a65`) and of the
//! `hermetic` target (`security::a65_hermetic`), not a scenario (no test,
//! no name matching `a\d\d_`), so both targets encode their RSA fixtures
//! the same way.

use serde_json::{Value, json};

/// The base64url text (no padding) of `bytes`, written out here so no
/// expected value is built with the crate's own encoder.
pub(crate) fn b64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0_u32, |n, (i, &b)| n | u32::from(b) << (16 - 8 * i));
        for i in 0..=chunk.len() {
            let index = usize::try_from((n >> (18 - 6 * i)) & 63).unwrap();
            out.push(char::from(ALPHABET[index]));
        }
    }
    out
}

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
