//! The PKCS#11 key source's own encodings, with no token: the DER of a
//! token's ECDSA signature, the canonical public key of a `CKA_EC_POINT`,
//! the kind of a key object's attributes, and the handshake's error of a
//! signing failure. The token itself is the `pkcs11` test target's
//! (SoftHSM2). Each test names, in a comment, the mutants it kills.

use super::*;

// Mutants: a leading zero kept or a pad byte dropped (a negative INTEGER);
// the halves swapped; a signature of another length taken.
#[test]
fn a_token_signature_is_encoded_as_der() {
    let mut raw = [0_u8; 64];
    raw[..32].copy_from_slice(&[0x11; 32]);
    raw[32..].copy_from_slice(&[0x22; 32]);
    let mut expected = vec![0x30, 68, 0x02, 32];
    expected.extend([0x11; 32]);
    expected.extend([0x02, 32]);
    expected.extend([0x22; 32]);
    assert_eq!(ecdsa_der(&raw), Some(expected));

    // A high first bit is padded; leading zeros are dropped.
    let mut raw = [0_u8; 64];
    raw[0] = 0x80;
    raw[32..34].copy_from_slice(&[0x00, 0x01]);
    let der = ecdsa_der(&raw).unwrap();
    assert_eq!(&der[..5], &[0x30, 35 + 33, 0x02, 33, 0x00]);
    assert_eq!(der[5], 0x80);
    assert_eq!(&der[37..40], &[0x02, 31, 0x01]);
    assert_eq!(der.len(), 2 + 35 + 33);

    // A zero is one zero byte.
    assert_eq!(der_integer(&[0; 32]), vec![0x02, 1, 0]);
    for length in [0, 63, 65, 128] {
        assert_eq!(ecdsa_der(&vec![1; length]), None, "{length}");
    }
}

// Mutants: the OCTET STRING kept in the key, or a bare key refused; a key
// of the other kind's length taken.
#[test]
fn the_public_key_is_built_from_the_point() {
    let key = [0x5a; 32];
    let mut ed25519 = ED25519_SPKI_PREFIX.to_vec();
    ed25519.extend(key);
    assert_eq!(spki_of(KeyKind::Ed25519, &key), Some(ed25519.clone()));
    let wrapped = [&[0x04, 32][..], &key].concat();
    assert_eq!(spki_of(KeyKind::Ed25519, &wrapped), Some(ed25519.clone()));
    assert_eq!(canonical_kind(&ed25519), Some(KeyKind::Ed25519));

    let mut point = vec![0x04];
    point.extend([0x6b; 64]);
    let mut p256 = P256_SPKI_PREFIX.to_vec();
    p256.extend(&point);
    assert_eq!(spki_of(KeyKind::EcdsaP256, &point), Some(p256.clone()));
    let wrapped = [&[0x04, 65][..], &point].concat();
    assert_eq!(spki_of(KeyKind::EcdsaP256, &wrapped), Some(p256.clone()));
    assert_eq!(canonical_kind(&p256), Some(KeyKind::EcdsaP256));

    for (kind, point) in [
        (KeyKind::Ed25519, &point[..]),
        (KeyKind::Ed25519, &key[..31]),
        (KeyKind::EcdsaP256, &key[..]),
        (KeyKind::EcdsaP256, &wrapped[..66]),
    ] {
        assert_eq!(spki_of(kind, point), None, "{kind:?} {}", point.len());
    }
    // A bare point whose first coordinate begins with the wrapper's length
    // byte is still bare.
    let mut bare = vec![0x04, 65];
    bare.extend([0x6b; 63]);
    let mut spki = P256_SPKI_PREFIX.to_vec();
    spki.extend(&bare);
    assert_eq!(spki_of(KeyKind::EcdsaP256, &bare), Some(spki));
    // A compressed P-256 point has the right length for nothing.
    let mut compressed = vec![0x02];
    compressed.extend([0x6b; 32]);
    assert_eq!(spki_of(KeyKind::EcdsaP256, &compressed), None);
}

// Mutants: another curve's parameters taken for a kind, or the key type not
// compared; the printable-string form of edwards25519 refused.
#[test]
fn a_key_object_is_ed25519_or_p256() {
    let object = |key_type, params: &[u8]| {
        [
            Attribute::KeyType(key_type),
            Attribute::EcParams(params.to_vec()),
        ]
    };
    let p384 = [0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];
    let ed448 = [0x06, 0x03, 0x2b, 0x65, 0x71];
    for (attributes, kind) in [
        (
            object(KeyType::EC_EDWARDS, &ED25519_OID),
            Some(KeyKind::Ed25519),
        ),
        (
            object(KeyType::EC_EDWARDS, &ED25519_NAME),
            Some(KeyKind::Ed25519),
        ),
        (object(KeyType::EC, &P256_OID), Some(KeyKind::EcdsaP256)),
        (object(KeyType::EC, &ED25519_OID), None),
        (object(KeyType::EC_EDWARDS, &P256_OID), None),
        (object(KeyType::EC, &p384), None),
        (object(KeyType::EC_EDWARDS, &ed448), None),
        (object(KeyType::RSA, &P256_OID), None),
    ] {
        assert_eq!(kind_of(&attributes), kind, "{attributes:?}");
    }
    assert_eq!(kind_of(&[Attribute::KeyType(KeyType::EC)]), None);
    assert_eq!(
        kind_problem(&[Attribute::KeyType(KeyType::EC)]),
        refused(
            CredentialFlag::Pkcs11Object,
            ContentProblem::ObjectUnreadable
        )
    );
    assert_eq!(
        kind_problem(&[Attribute::EcParams(P256_OID.to_vec())]),
        refused(
            CredentialFlag::Pkcs11Object,
            ContentProblem::ObjectUnreadable
        )
    );
    for attributes in [
        object(KeyType::EC, &p384).to_vec(),
        vec![Attribute::KeyType(KeyType::RSA)],
    ] {
        assert_eq!(
            kind_problem(&attributes),
            refused(CredentialFlag::Pkcs11Object, ContentProblem::ObjectKind),
            "{attributes:?}"
        );
    }
}

// Mutant: a signing failure that names no flag, or shows the token's
// answer.
#[test]
fn a_signing_failure_names_its_flag() {
    let rustls::Error::Other(other) = SignerFailed::error() else {
        panic!("not an other error");
    };
    assert!(other.0.is::<SignerFailed>());
    assert_eq!(
        other.0.to_string(),
        "--pkcs11-object: the token did not sign the handshake"
    );
}
