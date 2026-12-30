//! The signature check of [`crate::jws`]: `aws-lc-rs` over a validated
//! [`PublicJwk`], for exactly the algorithms [`crate::jwk`] accepts, each
//! key with its one algorithm ([`PublicJwk::algorithm`]).
//!
//! - `RS256`: RSASSA-PKCS1-v1_5 with SHA-256, `PS256`: RSASSA-PSS with
//!   SHA-256, MGF1 with SHA-256 and a 32-octet salt (RFC 7518 section
//!   3.5), both for moduli of 2048 to 8192 bits, the bounds of
//!   [`crate::jwk`]. The signature is exactly as long as the modulus
//!   (RFC 8017 sections 8.1.2 and 8.2.2).
//! - `ES256`, `ES384`, `ES512`: ECDSA on P-256 with SHA-256, P-384 with
//!   SHA-384 and P-521 with SHA-512, the signature the fixed-width `R || S`
//!   of RFC 7518 section 3.4 (64, 96 or 132 octets), never DER.
//! - `EdDSA` on Ed25519 (RFC 8037 section 3.1): `aws-lc` refuses an `S` at
//!   or above the group order and compares the encoding of the computed
//!   `R` with the signature's, so a noncanonical `R` never verifies; an `R`
//!   of order dividing 8 is refused before it is (inferred, the `R` rule of
//!   strict verification). A public key that is of small order or not
//!   canonically encoded is refused here too: the upload's parse checks
//!   points, but [`crate::jwk::parse_stored`] does not, and under the
//!   identity key anyone can sign. A key with a torsion component is not
//!   refused, and the verification is cofactorless.

use aws_lc_rs::signature::{
    self, ECDSA_P256_SHA256_FIXED, ECDSA_P384_SHA384_FIXED, ECDSA_P521_SHA512_FIXED,
    EcdsaVerificationAlgorithm, RSA_PKCS1_2048_8192_SHA256, RSA_PSS_2048_8192_SHA256,
    RsaParameters, RsaPublicKeyComponents, UnparsedPublicKey,
};

use super::JwsError;
use crate::jwk::point::{is_ed25519_small_order_encoding, is_weak_ed25519_key};
use crate::jwk::{Algorithm, EcCurve, OkpCurve, PublicJwk, PublicKey};

/// The length of an Ed25519 signature (RFC 8032 section 5.1.6).
const ED25519_SIGNATURE_LEN: usize = 64;

/// The exact length of a signature by `key` under its algorithm.
fn signature_len(key: &PublicJwk) -> usize {
    match key.key() {
        PublicKey::Rsa { n, .. } => n.len(),
        PublicKey::Ec { curve, .. } => 2 * curve.coordinate_len(),
        PublicKey::Okp {
            curve: OkpCurve::Ed25519,
            ..
        } => ED25519_SIGNATURE_LEN,
    }
}

/// Verifies `signature` on `message` (the JWS signing input) with `key`
/// under its one algorithm. The two refusals are a signature of the wrong
/// length and one that does not verify. The signer's unit tests
/// ([`crate::signer`]) verify the tokens it signs with it too.
pub(crate) fn verify(key: &PublicJwk, message: &[u8], signature: &[u8]) -> Result<(), JwsError> {
    if signature.len() != signature_len(key) {
        return Err(JwsError::SignatureLength);
    }
    let verified = match (key.algorithm(), key.key()) {
        (Algorithm::Rs256, PublicKey::Rsa { n, e }) => {
            rsa(&RSA_PKCS1_2048_8192_SHA256, n, e, message, signature)
        }
        (Algorithm::Ps256, PublicKey::Rsa { n, e }) => {
            rsa(&RSA_PSS_2048_8192_SHA256, n, e, message, signature)
        }
        (Algorithm::Es256, PublicKey::Ec { curve, x, y }) if *curve == EcCurve::P256 => {
            ecdsa(&ECDSA_P256_SHA256_FIXED, x, y, message, signature)
        }
        (Algorithm::Es384, PublicKey::Ec { curve, x, y }) if *curve == EcCurve::P384 => {
            ecdsa(&ECDSA_P384_SHA384_FIXED, x, y, message, signature)
        }
        (Algorithm::Es512, PublicKey::Ec { curve, x, y }) if *curve == EcCurve::P521 => {
            ecdsa(&ECDSA_P521_SHA512_FIXED, x, y, message, signature)
        }
        (
            Algorithm::EdDsa,
            PublicKey::Okp {
                curve: OkpCurve::Ed25519,
                x,
            },
        ) => {
            let (r, _) = signature.split_at(ED25519_SIGNATURE_LEN / 2);
            !is_weak_ed25519_key(x)
                && !is_ed25519_small_order_encoding(r)
                && UnparsedPublicKey::new(&signature::ED25519, x)
                    .verify(message, signature)
                    .is_ok()
        }
        // A parsed key's algorithm always fits its type and curve; any
        // other pair verifies nothing.
        _ => false,
    };
    if verified {
        Ok(())
    } else {
        Err(JwsError::Signature)
    }
}

fn rsa(
    parameters: &'static RsaParameters,
    n: &[u8],
    e: &[u8],
    message: &[u8],
    signature: &[u8],
) -> bool {
    RsaPublicKeyComponents { n, e }
        .verify(parameters, message, signature)
        .is_ok()
}

fn ecdsa(
    algorithm: &'static EcdsaVerificationAlgorithm,
    x: &[u8],
    y: &[u8],
    message: &[u8],
    signature: &[u8],
) -> bool {
    // The uncompressed point, SEC 1 section 2.3.3.
    let point: Vec<u8> = [&[0x04][..], x, y].concat();
    UnparsedPublicKey::new(algorithm, point)
        .verify(message, signature)
        .is_ok()
}
