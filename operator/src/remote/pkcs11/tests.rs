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

// Mutants: the probe's verification always true, or with the other kind's
// algorithm, the key taken with its SPKI prefix, or the raw ECDSA form
// verified instead of the DER the token's answer is encoded to.
#[test]
fn the_probe_verifies_with_the_pair_alone() {
    use aws_lc_rs::{
        rand::SystemRandom,
        signature::{
            ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair,
            Ed25519KeyPair, KeyPair as _,
        },
    };
    let spki = |prefix: &[u8], key: &[u8]| [prefix, key].concat();
    let ed = Ed25519KeyPair::generate().unwrap();
    let ed_other = Ed25519KeyPair::generate().unwrap();
    let ed_spki = spki(&ED25519_SPKI_PREFIX, ed.public_key().as_ref());
    let ed_other_spki = spki(&ED25519_SPKI_PREFIX, ed_other.public_key().as_ref());
    let ed_probe = ed.sign(PROBE).as_ref().to_vec();
    let random = SystemRandom::new();
    let p256_pkcs8 =
        EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &random).unwrap();
    let p256 =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, p256_pkcs8.as_ref()).unwrap();
    let p256_other = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap();
    let p256_spki = spki(&P256_SPKI_PREFIX, p256.public_key().as_ref());
    let p256_other_spki = spki(&P256_SPKI_PREFIX, p256_other.public_key().as_ref());
    let p256_probe = p256.sign(&random, PROBE).unwrap().as_ref().to_vec();

    assert!(verifies(KeyKind::Ed25519, &ed_spki, PROBE, &ed_probe));
    assert!(verifies(KeyKind::EcdsaP256, &p256_spki, PROBE, &p256_probe));
    for (kind, spki, message, signature) in [
        (KeyKind::Ed25519, &ed_other_spki, PROBE, &ed_probe),
        (
            KeyKind::Ed25519,
            &ed_spki,
            &b"another message"[..],
            &ed_probe,
        ),
        (KeyKind::EcdsaP256, &ed_spki, PROBE, &ed_probe),
        (KeyKind::EcdsaP256, &p256_other_spki, PROBE, &p256_probe),
        (
            KeyKind::EcdsaP256,
            &p256_spki,
            &b"another message"[..],
            &p256_probe,
        ),
        (KeyKind::Ed25519, &p256_spki, PROBE, &p256_probe),
    ] {
        assert!(
            !verifies(kind, spki, message, signature),
            "{kind:?} {}",
            spki.len()
        );
    }
    assert!(!verifies(
        KeyKind::Ed25519,
        &ed_spki[..10],
        PROBE,
        &ed_probe
    ));
    assert!(!verifies(KeyKind::Ed25519, &[], PROBE, &ed_probe));
    // A token's answer is the raw `r || s`: it verifies once encoded as
    // DER, as for the handshake, and not as it is.
    let fixed =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, p256_pkcs8.as_ref()).unwrap();
    let raw = fixed.sign(&random, PROBE).unwrap().as_ref().to_vec();
    assert_eq!(raw.len(), 64);
    assert!(!verifies(KeyKind::EcdsaP256, &p256_spki, PROBE, &raw));
    let der = ecdsa_der(&raw).unwrap();
    assert!(verifies(KeyKind::EcdsaP256, &p256_spki, PROBE, &der));
    // The probe is no TLS 1.3 signed content, which begins with 64 spaces.
    assert!(!PROBE.starts_with(b" "));
}

// Mutants: an empty `CKA_ID` taken as an ID (two objects with none would
// differ from one with one), or the first attribute taken whatever its
// type.
#[test]
fn a_key_object_id_is_one_that_is_not_empty() {
    assert_eq!(
        id_of(&[
            Attribute::Sign(true),
            Attribute::Id(vec![1, 2]),
            Attribute::Id(vec![3]),
        ]),
        Some(&[1_u8, 2][..])
    );
    assert_eq!(id_of(&[Attribute::Id(Vec::new())]), None);
    assert_eq!(id_of(&[Attribute::Sign(true)]), None);
    assert_eq!(id_of(&[]), None);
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
