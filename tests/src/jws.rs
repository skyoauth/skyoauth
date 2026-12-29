//! RS256 compact JWS for the in-process provider mocks: the GitHub OIDC
//! mock (`github_oidc`) signs its tokens here, and a scenario test can sign
//! a header and payload of its own choosing (a forbidden header member,
//! duplicate members, a key the issuer does not publish).
//!
//! Signatures are RSASSA-PKCS1-v1_5 with SHA-256 (RFC 7518 §3.3), GitHub's
//! algorithm, made by rustls's aws-lc-rs signing key. That scheme is
//! deterministic, so one key, header and payload always give the same
//! token, and a test may compare tokens byte for byte. The keys are the
//! committed test-only RSA keys of `_oidc/oidc.test-key.json`
//! (docs/testing/conformance-layout.md §1.3, "Token signing keys"); no key
//! is generated at test time and none is written out here.
//!
//! The base64url encoder is written out here rather than taken from the
//! service, so no token is built with the encoder of the code under test.
//! The test targets use it too, as `security::rsa_fixture::b64`.

use std::sync::Arc;

use rustls::{SignatureScheme, crypto::aws_lc_rs::sign::any_supported_type, sign::SigningKey};
use serde_json::{Value, json};

use crate::fixtures;

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// The base64url text (no padding) of `bytes` (RFC 7515 §2).
pub fn b64url(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0_u32, |n, (i, &b)| n | u32::from(b) << (16 - 8 * i));
        for i in 0..=chunk.len() {
            out.push(char::from(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize]));
        }
    }
    out
}

/// The bytes of unpadded base64url `text`, or `None` for a character
/// outside the alphabet, padding, a length of 1 mod 4 or nonzero unused
/// bits.
pub fn b64url_decode(text: &str) -> Option<Vec<u8>> {
    let values: Vec<u32> = text
        .bytes()
        .map(|c| ALPHABET.iter().position(|&a| a == c).map(|v| v as u32))
        .collect::<Option<_>>()?;
    if values.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(values.len() * 3 / 4);
    for chunk in values.chunks(4) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0_u32, |n, (i, &v)| n | v << (18 - 6 * i));
        let bytes = chunk.len() - 1;
        if n & ((1 << (8 * (3 - bytes))) - 1) != 0 {
            return None;
        }
        out.extend((0..bytes).map(|i| (n >> (16 - 8 * i)) as u8));
    }
    Some(out)
}

/// An RSA signing key with its `kid`, its public modulus and exponent.
#[derive(Clone)]
pub struct RsaKey {
    kid: String,
    key: Arc<dyn SigningKey>,
    n: Vec<u8>,
    e: Vec<u8>,
}

impl std::fmt::Debug for RsaKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RsaKey")
            .field("kid", &self.kid)
            .field("bits", &self.bits())
            .finish_non_exhaustive()
    }
}

impl RsaKey {
    /// The key `name` of `_oidc/oidc.test-key.json` (`signing`, `rotation`
    /// or `unrelated`), published as `kid`.
    pub fn fixture(kid: &str, name: &str) -> Self {
        let (der, bits) = fixtures::oidc_private_key(name);
        let key =
            any_supported_type(&der).unwrap_or_else(|error| panic!("the key of {name}: {error}"));
        assert_eq!(
            key.algorithm(),
            rustls::SignatureAlgorithm::RSA,
            "{name} holds an RSA key"
        );
        let spki = key.public_key().expect("an RSA key has a public key");
        let (n, e) = rsa_public_numbers(spki.as_ref());
        let loaded = Self {
            kid: kid.to_owned(),
            key,
            n,
            e,
        };
        assert_eq!(
            loaded.bits() as u64,
            bits,
            "the size the file states for {name}"
        );
        loaded
    }

    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// The modulus, big-endian, with no leading zero octet.
    pub fn modulus(&self) -> &[u8] {
        &self.n
    }

    /// The public exponent, big-endian, with no leading zero octet.
    pub fn exponent(&self) -> &[u8] {
        &self.e
    }

    /// The modulus length in bits.
    pub fn bits(&self) -> usize {
        self.n.len() * 8 - self.n[0].leading_zeros() as usize
    }

    /// The public JWK (RFC 7517, RFC 7518 §6.3.1): `kty`, `kid`, `use`,
    /// `alg`, `n` and `e`, no private member.
    pub fn public_jwk(&self) -> Value {
        json!({
            "kty": "RSA",
            "kid": self.kid,
            "use": "sig",
            "alg": "RS256",
            "n": b64url(&self.n),
            "e": b64url(&self.e),
        })
    }

    /// The RSASSA-PKCS1-v1_5 SHA-256 signature of `message`.
    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        let signer = self
            .key
            .choose_scheme(&[SignatureScheme::RSA_PKCS1_SHA256])
            .expect("an RSA key signs RSA_PKCS1_SHA256");
        signer.sign(message).expect("RS256 signature")
    }

    /// The compact JWS of `header` and `payload` as given, byte for byte:
    /// `b64url(header) . b64url(payload) . b64url(signature)`. Nothing is
    /// checked, so a test can sign a header that names another algorithm,
    /// repeats a member or is not JSON at all.
    pub fn compact_raw(&self, header: &[u8], payload: &[u8]) -> String {
        let input = format!("{}.{}", b64url(header), b64url(payload));
        let signature = self.sign(input.as_bytes());
        format!("{input}.{}", b64url(&signature))
    }

    /// The compact JWS of the JSON `header` and `claims` (members in
    /// sorted order, as `serde_json` writes a map).
    pub fn compact(&self, header: &Value, claims: &Value) -> String {
        self.compact_raw(
            serde_json::to_string(header).unwrap().as_bytes(),
            serde_json::to_string(claims).unwrap().as_bytes(),
        )
    }

    /// The protected header the mocks use by default: `alg` `RS256`, this
    /// key's `kid`, `typ` `JWT`.
    pub fn default_header(&self) -> Value {
        json!({"alg": "RS256", "kid": self.kid, "typ": "JWT"})
    }
}

/// One DER element: (tag, contents, rest). Definite lengths only.
fn der(input: &[u8]) -> (u8, &[u8], &[u8]) {
    let (&tag, rest) = input.split_first().expect("a DER tag");
    let (&first, mut rest) = rest.split_first().expect("a DER length");
    let len = if first < 0x80 {
        usize::from(first)
    } else {
        let count = usize::from(first & 0x7f);
        assert!((1..=4).contains(&count), "a DER length of {count} octets");
        let (octets, after) = rest.split_at(count);
        rest = after;
        octets
            .iter()
            .fold(0_usize, |len, &b| len << 8 | usize::from(b))
    };
    assert!(rest.len() >= len, "a DER element runs past its input");
    let (contents, rest) = rest.split_at(len);
    (tag, contents, rest)
}

/// The modulus and exponent of an RSA `SubjectPublicKeyInfo` (RFC 8017
/// A.1.1), each without leading zero octets.
fn rsa_public_numbers(spki: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let (tag, spki, _) = der(spki);
    assert_eq!(tag, 0x30, "SubjectPublicKeyInfo is a SEQUENCE");
    let (tag, _algorithm, rest) = der(spki);
    assert_eq!(tag, 0x30, "AlgorithmIdentifier is a SEQUENCE");
    let (tag, bits, _) = der(rest);
    assert_eq!(tag, 0x03, "subjectPublicKey is a BIT STRING");
    assert_eq!(bits.first(), Some(&0), "no unused bits");
    let (tag, key, _) = der(&bits[1..]);
    assert_eq!(tag, 0x30, "RSAPublicKey is a SEQUENCE");
    let (tag, n, rest) = der(key);
    assert_eq!(tag, 0x02, "the modulus is an INTEGER");
    let (tag, e, _) = der(rest);
    assert_eq!(tag, 0x02, "the exponent is an INTEGER");
    let strip = |v: &[u8]| v[v.iter().position(|&b| b != 0).unwrap_or(v.len())..].to_vec();
    (strip(n), strip(e))
}
