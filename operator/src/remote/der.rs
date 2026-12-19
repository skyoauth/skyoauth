//! The kind of a client key, read from its own PKCS#8 DER as an allowlist
//! (`docs/proposals/operator-cli-remote.md`, "Client credential and key
//! loading", step 4), and the outer shape of a certificate's DER.
//!
//! The two accepted kinds are the operator credential's (tasks §13,
//! "Canonical public identity"): Ed25519 (RFC 8410) and ECDSA on P-256
//! (RFC 5480, RFC 5915). Every other kind is refused by its algorithm
//! identifier or its curve: P-384, P-521, RSA, ML-DSA, Ed448, X25519 and
//! anything unknown, so a TLS provider that loads more kinds after an
//! upgrade does not widen the list. The DER is read as the admin
//! listener's server key check reads it (`service/src/admin_http/config/server_key.rs`,
//! reimplemented here: the crate does not depend on the service), its
//! forms narrowed to PKCS#8: PKCS#8 version 0 or 1 (RFC 5958), the
//! optional `attributes` and, in version 1 only, the `[1] publicKey`, and
//! nothing else; inside, the Ed25519 key of exactly 32 octets, or the SEC 1
//! `ECPrivateKey` of version 1 with a 32-octet scalar, its optional curve
//! (P-256 only) and public key. Each optional public key (PKCS#8's and
//! SEC 1's) is a BIT STRING whose contents start with their count of
//! unused bits, present and at most 7, 0 for an empty bit string, and
//! whose unused bits are zero (DER, X.690 11.2).
//!
//! This parse loads no key and derives no public key: the TLS client's
//! configuration (`super::tls`) loads the key with its provider, compares
//! its public key byte for byte with the two canonical forms (step 4) and
//! checks that it matches the certificate (step 5).

/// The kind of an accepted client key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyKind {
    /// Ed25519 (RFC 8410).
    Ed25519,
    /// ECDSA on P-256 (`secp256r1`).
    EcdsaP256,
}

/// Why a key's DER is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyRefusal {
    /// Not PKCS#8 DER of the form its algorithm identifier says.
    Malformed,
    /// A kind of key other than the two accepted.
    Kind,
}

const INTEGER: u8 = 0x02;
const BIT_STRING: u8 = 0x03;
const OCTET_STRING: u8 = 0x04;
const OBJECT_IDENTIFIER: u8 = 0x06;
const SEQUENCE: u8 = 0x30;
/// `[0]`, constructed: the PKCS#8 `attributes`, and the SEC 1 curve.
const CONTEXT_0: u8 = 0xa0;
/// `[1]`, primitive: the PKCS#8 (RFC 5958) `publicKey`.
const CONTEXT_1_PRIMITIVE: u8 = 0x81;
/// `[1]`, constructed: the SEC 1 `publicKey`.
const CONTEXT_1: u8 = 0xa1;

/// `id-Ed25519`, 1.3.101.112 (RFC 8410).
const ID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];
/// `id-ecPublicKey`, 1.2.840.10045.2.1 (RFC 5480).
const ID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
/// `secp256r1`, 1.2.840.10045.3.1.7.
const SECP256R1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
/// The octets of an Ed25519 private key (RFC 8410 section 7).
const ED25519_KEY_OCTETS: usize = 32;
/// The octets of a P-256 private scalar (RFC 5915).
const P256_SCALAR_OCTETS: usize = 32;

/// The kind of the PKCS#8 key `der`.
///
/// # Errors
///
/// [`KeyRefusal::Kind`] for a well-formed key of another algorithm or
/// curve; [`KeyRefusal::Malformed`] for DER that is not PKCS#8, or not of
/// the form its algorithm says.
pub(crate) fn pkcs8_kind(der: &[u8]) -> Result<KeyKind, KeyRefusal> {
    let malformed = KeyRefusal::Malformed;
    let body = only(der, SEQUENCE).ok_or(malformed)?;
    let (version, body) = take(body, INTEGER).ok_or(malformed)?;
    if version != [0] && version != [1] {
        return Err(malformed);
    }
    let (algorithm, body) = take(body, SEQUENCE).ok_or(malformed)?;
    let (private_key, mut rest) = take(body, OCTET_STRING).ok_or(malformed)?;
    let mut public_key = false;
    for tag in [CONTEXT_0, CONTEXT_1_PRIMITIVE] {
        if let Some((found, contents, after)) = element(rest)
            && found == tag
        {
            // The `[1] publicKey` is an implicitly tagged BIT STRING.
            if tag == CONTEXT_1_PRIMITIVE {
                if !is_bit_string_contents(contents) {
                    return Err(malformed);
                }
                public_key = true;
            }
            rest = after;
        }
    }
    // The `publicKey` is version 1's (RFC 5958 section 2).
    if !rest.is_empty() || (public_key && version == [0]) {
        return Err(malformed);
    }
    let (oid, parameters) = take(algorithm, OBJECT_IDENTIFIER).ok_or(malformed)?;
    match oid {
        ID_ED25519 => {
            let key = only(private_key, OCTET_STRING).ok_or(malformed)?;
            if parameters.is_empty() && key.len() == ED25519_KEY_OCTETS {
                Ok(KeyKind::Ed25519)
            } else {
                Err(malformed)
            }
        }
        ID_EC_PUBLIC_KEY => {
            if only(parameters, OBJECT_IDENTIFIER).ok_or(malformed)? != SECP256R1 {
                return Err(KeyRefusal::Kind);
            }
            if p256_private_key(private_key) {
                Ok(KeyKind::EcdsaP256)
            } else {
                Err(malformed)
            }
        }
        _ => Err(KeyRefusal::Kind),
    }
}

/// Whether `der` is a SEC 1 (RFC 5915) `ECPrivateKey` of P-256: version 1,
/// a 32-octet scalar, then only the optional curve (P-256) and the optional
/// constructed `[1]` public key, which holds one BIT STRING whose contents
/// start with their count of unused bits ([`is_bit_string_contents`]).
fn p256_private_key(der: &[u8]) -> bool {
    let Some(body) = only(der, SEQUENCE) else {
        return false;
    };
    let Some(([1], body)) = take(body, INTEGER) else {
        return false;
    };
    let Some((scalar, mut rest)) = take(body, OCTET_STRING) else {
        return false;
    };
    if let Some((CONTEXT_0, curve, after)) = element(rest) {
        if only(curve, OBJECT_IDENTIFIER) != Some(SECP256R1) {
            return false;
        }
        rest = after;
    }
    scalar.len() == P256_SCALAR_OCTETS
        && (rest.is_empty()
            || only(rest, CONTEXT_1)
                .is_some_and(|key| only(key, BIT_STRING).is_some_and(is_bit_string_contents)))
}

/// Whether `contents` can be a DER BIT STRING's contents (X.690 8.6.2 and
/// 11.2): a first octet, the count of unused bits in the last octet, that
/// is present and at most 7; a count of 0 when no octet follows it (an
/// empty bit string is that one octet alone); and the unused bits of the
/// last octet, those the count names, all zero.
fn is_bit_string_contents(contents: &[u8]) -> bool {
    let Some((&unused, bits)) = contents.split_first() else {
        return false;
    };
    if unused > 7 {
        return false;
    }
    match bits.last() {
        None => unused == 0,
        Some(last) => last & ((1_u8 << unused) - 1) == 0,
    }
}

/// Whether `der` is one whole DER `SEQUENCE` and nothing after it: the
/// outer shape of a certificate, whose content the TLS client checks.
pub(crate) fn is_one_sequence(der: &[u8]) -> bool {
    only(der, SEQUENCE).is_some()
}

/// Whether `der` has the outline of a `SubjectPublicKeyInfo` (RFC 5280
/// 4.1.2.7) and nothing after it: one `SEQUENCE` of a `SEQUENCE` (the
/// algorithm) and a `BIT STRING` (the key), nothing else, the outline of
/// a `--public-key` (S9b PR 5d). The algorithm and the key are the
/// service's to check (its 400). Every private key form (PKCS#8, PKCS#1,
/// SEC 1) starts with an `INTEGER`, so none passes.
pub(crate) fn is_spki(der: &[u8]) -> bool {
    only(der, SEQUENCE)
        .and_then(|contents| take(contents, SEQUENCE))
        .is_some_and(|(_, key)| only(key, BIT_STRING).is_some())
}

/// The contents of `input`'s one element if it has `tag` and nothing
/// follows it.
fn only(input: &[u8], tag: u8) -> Option<&[u8]> {
    let (contents, rest) = take(input, tag)?;
    rest.is_empty().then_some(contents)
}

/// The contents of `input`'s first element if it has `tag`, and the input
/// after it.
fn take(input: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let (found, contents, rest) = element(input)?;
    (found == tag).then_some((contents, rest))
}

/// The first DER element of `input`: its tag (a low tag number only), its
/// contents and the input after it. Only the definite, minimal length
/// forms, of at most four length octets.
fn element(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    if tag & 0x1f == 0x1f {
        return None;
    }
    let (&first, rest) = rest.split_first()?;
    let (length, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let count = usize::from(first & 0x7f);
        if !(1..=4).contains(&count) || rest.len() < count {
            return None;
        }
        let (octets, rest) = rest.split_at(count);
        if octets[0] == 0 {
            return None;
        }
        let length = octets.iter().try_fold(0_usize, |length, octet| {
            length.checked_mul(256)?.checked_add(usize::from(*octet))
        })?;
        if length < 0x80 {
            return None;
        }
        (length, rest)
    };
    if rest.len() < length {
        return None;
    }
    let (contents, rest) = rest.split_at(length);
    Some((tag, contents, rest))
}

#[cfg(test)]
mod tests {
    use super::*;

    const NULL: u8 = 0x05;
    /// `rsaEncryption`, 1.2.840.113549.1.1.1.
    const RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
    /// `secp384r1`, 1.3.132.0.34, and `secp521r1`, 1.3.132.0.35.
    const SECP384R1: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
    const SECP521R1: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x23];
    /// The ML-DSA-44, -65 and -87 OIDs, 2.16.840.1.101.3.4.3.17 to 19.
    const ML_DSA: [&[u8]; 3] = [
        &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11],
        &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12],
        &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13],
    ];

    /// A DER element of `tag` with `contents`.
    fn tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let length = contents.len();
        if length < 0x80 {
            out.push(u8::try_from(length).unwrap());
        } else {
            let octets: Vec<u8> = length
                .to_be_bytes()
                .into_iter()
                .skip_while(|octet| *octet == 0)
                .collect();
            out.push(0x80 | u8::try_from(octets.len()).unwrap());
            out.extend(octets);
        }
        out.extend_from_slice(contents);
        out
    }

    /// A PKCS#8 key of `version` with `trailing` (DER) after the private
    /// key.
    fn pkcs8_with(
        version: &[u8],
        oid: &[u8],
        parameters: &[u8],
        private_key: &[u8],
        trailing: &[u8],
    ) -> Vec<u8> {
        let algorithm = tlv(
            SEQUENCE,
            &[&tlv(OBJECT_IDENTIFIER, oid)[..], parameters].concat(),
        );
        tlv(
            SEQUENCE,
            &[
                &tlv(INTEGER, version)[..],
                &algorithm,
                &tlv(OCTET_STRING, private_key),
                trailing,
            ]
            .concat(),
        )
    }

    fn pkcs8(oid: &[u8], parameters: &[u8], private_key: &[u8]) -> Vec<u8> {
        pkcs8_with(&[0], oid, parameters, private_key, &[])
    }

    /// A SEC 1 key: version 1, `scalar_octets`, the curve when given, then
    /// a stand-in public key.
    fn sec1(scalar_octets: usize, curve: Option<&[u8]>) -> Vec<u8> {
        let mut body = [
            &tlv(INTEGER, &[1])[..],
            &tlv(OCTET_STRING, &vec![0x11; scalar_octets]),
        ]
        .concat();
        if let Some(curve) = curve {
            body.extend(tlv(CONTEXT_0, &tlv(OBJECT_IDENTIFIER, curve)));
        }
        body.extend(tlv(CONTEXT_1, &tlv(BIT_STRING, &[0, 4, 1, 2])));
        tlv(SEQUENCE, &body)
    }

    /// A P-256 SEC 1 key, as PKCS#8, whose `[1]` wrapper holds `inside`.
    fn sec1_with_wrapper(inside: &[u8]) -> Vec<u8> {
        pkcs8(
            ID_EC_PUBLIC_KEY,
            &tlv(OBJECT_IDENTIFIER, SECP256R1),
            &tlv(
                SEQUENCE,
                &[
                    &tlv(INTEGER, &[1])[..],
                    &tlv(OCTET_STRING, &[1; 32]),
                    &tlv(CONTEXT_1, inside),
                ]
                .concat(),
            ),
        )
    }

    fn ec(curve: &[u8], scalar_octets: usize) -> Vec<u8> {
        pkcs8(
            ID_EC_PUBLIC_KEY,
            &tlv(OBJECT_IDENTIFIER, curve),
            &sec1(scalar_octets, None),
        )
    }

    fn ed25519(octets: usize) -> Vec<u8> {
        pkcs8(ID_ED25519, &[], &tlv(OCTET_STRING, &vec![7; octets]))
    }

    // Mutants: the Ed25519 arm or the P-256 arm refusing; the curve check
    // inverted.
    #[test]
    fn ed25519_and_p256_are_taken() {
        assert_eq!(pkcs8_kind(&ed25519(32)), Ok(KeyKind::Ed25519));
        assert_eq!(pkcs8_kind(&ec(SECP256R1, 32)), Ok(KeyKind::EcdsaP256));
        // The SEC 1 key naming its curve, the same as the algorithm's.
        let named = pkcs8(
            ID_EC_PUBLIC_KEY,
            &tlv(OBJECT_IDENTIFIER, SECP256R1),
            &sec1(32, Some(SECP256R1)),
        );
        assert_eq!(pkcs8_kind(&named), Ok(KeyKind::EcdsaP256));
        // Version 1 with `[1] publicKey`, after `[0] attributes` or alone;
        // version 0 with attributes.
        let public_key = tlv(CONTEXT_1_PRIMITIVE, &[0, 9, 9]);
        let attributes = tlv(CONTEXT_0, &tlv(SEQUENCE, &[]));
        let key = tlv(OCTET_STRING, &[7; 32]);
        for (version, trailing) in [
            (&[1][..], public_key.clone()),
            (&[1], [&attributes[..], &public_key].concat()),
            (&[0], attributes.clone()),
            (&[1], Vec::new()),
        ] {
            assert_eq!(
                pkcs8_kind(&pkcs8_with(version, ID_ED25519, &[], &key, &trailing)),
                Ok(KeyKind::Ed25519),
                "{version:?} {trailing:02x?}"
            );
        }
    }

    // Mutants: the P-256 comparison dropped (P-384 and P-521 taken); the
    // catch-all arm taking RSA or ML-DSA.
    #[test]
    fn every_other_kind_is_refused() {
        let mut cases: Vec<(&str, Vec<u8>)> = vec![
            ("P-384", ec(SECP384R1, 48)),
            ("P-521", ec(SECP521R1, 66)),
            ("P-384 with a P-256-sized scalar", ec(SECP384R1, 32)),
            (
                "RSA",
                pkcs8(
                    RSA_ENCRYPTION,
                    &tlv(NULL, &[]),
                    &tlv(SEQUENCE, &tlv(INTEGER, &[0])),
                ),
            ),
            (
                "Ed448",
                pkcs8(&[0x2b, 0x65, 0x71], &[], &tlv(OCTET_STRING, &[7; 57])),
            ),
            (
                "X25519",
                pkcs8(&[0x2b, 0x65, 0x6e], &[], &tlv(OCTET_STRING, &[7; 32])),
            ),
            ("secp256k1", ec(&[0x2b, 0x81, 0x04, 0x00, 0x0a], 32)),
        ];
        for oid in ML_DSA {
            cases.push(("ML-DSA", pkcs8(oid, &[], &tlv(0x80, &[0x42; 32]))));
        }
        for (name, der) in cases {
            assert_eq!(pkcs8_kind(&der), Err(KeyRefusal::Kind), "{name}");
        }
    }

    // Mutants: each structural check of `pkcs8_kind` and of
    // `p256_private_key` removed.
    #[test]
    fn a_key_not_read_whole_is_malformed() {
        let key = tlv(OCTET_STRING, &[7; 32]);
        let public_key = tlv(CONTEXT_1_PRIMITIVE, &[0, 9, 9]);
        let attributes = tlv(CONTEXT_0, &tlv(SEQUENCE, &[]));
        let p256 = tlv(OBJECT_IDENTIFIER, SECP256R1);
        let mut cases: Vec<(&str, Vec<u8>)> = vec![
            ("empty", Vec::new()),
            ("trailing byte", [ed25519(32), vec![0]].concat()),
            ("Ed25519, 31 octets", ed25519(31)),
            ("Ed25519, 33 octets", ed25519(33)),
            (
                "Ed25519 with parameters",
                pkcs8(ID_ED25519, &tlv(NULL, &[]), &key),
            ),
            (
                "Ed25519 key not an OCTET STRING",
                pkcs8(ID_ED25519, &[], &tlv(INTEGER, &[7; 32])),
            ),
            ("P-256, 31-octet scalar", ec(SECP256R1, 31)),
            ("P-256, 48-octet scalar", ec(SECP256R1, 48)),
            (
                "P-256 without parameters",
                pkcs8(ID_EC_PUBLIC_KEY, &[], &sec1(32, None)),
            ),
            (
                "P-256 with a NULL after the curve",
                pkcs8(
                    ID_EC_PUBLIC_KEY,
                    &[&p256[..], &tlv(NULL, &[])].concat(),
                    &sec1(32, None),
                ),
            ),
            (
                "P-256 algorithm, P-384 inner curve",
                pkcs8(ID_EC_PUBLIC_KEY, &p256, &sec1(32, Some(SECP384R1))),
            ),
            (
                "SEC 1 version 0",
                pkcs8(
                    ID_EC_PUBLIC_KEY,
                    &p256,
                    &tlv(
                        SEQUENCE,
                        &[&tlv(INTEGER, &[0])[..], &tlv(OCTET_STRING, &[1; 32])].concat(),
                    ),
                ),
            ),
            ("SEC 1 with an empty [1] wrapper", sec1_with_wrapper(&[])),
            (
                "SEC 1 with a [1] wrapper holding an OCTET STRING",
                sec1_with_wrapper(&tlv(OCTET_STRING, &[0, 4, 1, 2])),
            ),
            (
                "SEC 1 with a [1] wrapper holding two BIT STRINGS",
                sec1_with_wrapper(&[tlv(BIT_STRING, &[0, 4]), tlv(BIT_STRING, &[0, 4])].concat()),
            ),
            (
                "SEC 1 with a trailing NULL",
                pkcs8(
                    ID_EC_PUBLIC_KEY,
                    &p256,
                    &tlv(
                        SEQUENCE,
                        &[
                            &tlv(INTEGER, &[1])[..],
                            &tlv(OCTET_STRING, &[1; 32]),
                            &tlv(NULL, &[]),
                        ]
                        .concat(),
                    ),
                ),
            ),
        ];
        for (name, version, trailing) in [
            ("version 2", &[2][..], Vec::new()),
            ("version 0, non-minimal", &[0, 0], Vec::new()),
            ("an empty version", &[], Vec::new()),
            (
                "[1] before [0]",
                &[1],
                [&public_key[..], &attributes].concat(),
            ),
            ("[1] twice", &[1], [&public_key[..], &public_key].concat()),
            ("version 0, [1]", &[0], public_key.clone()),
            ("constructed [1]", &[1], tlv(CONTEXT_1, &[0x03, 0x01, 0x00])),
            ("another element", &[0], tlv(OCTET_STRING, &[1])),
        ] {
            cases.push((name, pkcs8_with(version, ID_ED25519, &[], &key, &trailing)));
        }
        for (name, der) in cases {
            assert_eq!(pkcs8_kind(&der), Err(KeyRefusal::Malformed), "{name}");
        }
    }

    // Mutants: `is_bit_string_contents` dropped from the PKCS#8 `[1]
    // publicKey` or from the SEC 1 `[1]` wrapper's BIT STRING (an empty
    // one, or a count of unused bits over 7, taken); its bound off by one
    // (`< 7`, or `<= 8`); the padding check dropped (an unused bit set
    // taken) or its mask off by one bit; the empty payload's zero count
    // dropped (a count with no octet after it taken).
    #[test]
    fn a_public_key_bit_string_starts_with_its_unused_bits() {
        let key = tlv(OCTET_STRING, &[7; 32]);
        let attributes = tlv(CONTEXT_0, &tlv(SEQUENCE, &[]));
        let outer = |contents: &[u8]| {
            let public_key = tlv(CONTEXT_1_PRIMITIVE, contents);
            [
                pkcs8_with(&[1], ID_ED25519, &[], &key, &public_key),
                pkcs8_with(
                    &[1],
                    ID_ED25519,
                    &[],
                    &key,
                    &[&attributes[..], &public_key].concat(),
                ),
            ]
        };
        let sec1 = |contents: &[u8]| sec1_with_wrapper(&tlv(BIT_STRING, contents));
        // Taken in both places: the largest count, 7, its unused bits zero;
        // each count with only its unused bits zero; the empty bit string,
        // a count of 0 alone.
        for contents in [
            &[7, 9, 0x80][..],
            &[0],
            &[0, 0xff],
            &[1, 0xfe],
            &[3, 9, 0xf8],
            &[6, 0xc0],
        ] {
            for der in outer(contents) {
                assert_eq!(pkcs8_kind(&der), Ok(KeyKind::Ed25519), "{contents:02x?}");
            }
            assert_eq!(
                pkcs8_kind(&sec1(contents)),
                Ok(KeyKind::EcdsaP256),
                "{contents:02x?}"
            );
        }
        for (name, contents) in [
            ("no count", &[][..]),
            ("a count of 8", &[8, 9, 9]),
            ("a count of 8 alone", &[8]),
            ("a count of 255", &[0xff, 9]),
            ("a count of 1 alone", &[1]),
            ("a count of 7 alone", &[7]),
            ("a count of 7, an unused bit set", &[7, 9, 9]),
            ("a count of 7, the lowest unused bit set", &[7, 0x81]),
            ("a count of 7, the highest unused bit set", &[7, 0xc0]),
            ("a count of 1, its unused bit set", &[1, 0xff]),
            ("a count of 3, an unused bit set", &[3, 0, 0xfc]),
        ] {
            for der in outer(contents) {
                assert_eq!(
                    pkcs8_kind(&der),
                    Err(KeyRefusal::Malformed),
                    "PKCS#8 publicKey: {name}"
                );
            }
            assert_eq!(
                pkcs8_kind(&sec1(contents)),
                Err(KeyRefusal::Malformed),
                "SEC 1 publicKey: {name}"
            );
        }
    }

    // Mutants: the minimal-length checks of `element`; `is_one_sequence`
    // taking trailing bytes or another tag.
    #[test]
    fn the_der_reader_is_strict() {
        assert!(is_one_sequence(&tlv(SEQUENCE, &[0; 300])));
        assert!(!is_one_sequence(
            &[tlv(SEQUENCE, &[0; 3]), vec![0]].concat()
        ));
        assert!(!is_one_sequence(&tlv(OCTET_STRING, &[0; 3])));
        assert!(!is_one_sequence(&[]));
        let padded = [&[0x30, 0x82, 0x00, 0x80][..], &[0; 128]].concat();
        for bad in [
            &[0x30, 0x80][..],
            &[0x30, 0x81, 0x05, 1, 2, 3, 4, 5],
            &padded,
            &[0x30, 0x85, 1, 0, 0, 0, 0],
            &[0x30, 0x02, 0xff],
            &[0x3f, 0x01, 0x00],
            &[0x30],
        ] {
            assert_eq!(element(bad), None, "{bad:02x?}");
        }
    }

    // Mutants: `is_spki` taking an element after the key's BIT STRING (its
    // `only` made a `take`), or any first element as the algorithm (its
    // SEQUENCE tag unchecked).
    #[test]
    fn a_public_key_is_one_algorithm_and_one_bit_string() {
        let algorithm = tlv(SEQUENCE, &tlv(OBJECT_IDENTIFIER, ID_ED25519));
        let key = tlv(BIT_STRING, &[0; 33]);
        let spki = |elements: &[&[u8]]| tlv(SEQUENCE, &elements.concat());
        assert!(is_spki(&spki(&[&algorithm, &key])));
        for (name, der) in [
            (
                "an element after the BIT STRING",
                spki(&[&algorithm, &key, &tlv(NULL, &[])]),
            ),
            ("a second BIT STRING", spki(&[&algorithm, &key, &key])),
            ("an INTEGER first", spki(&[&tlv(INTEGER, &[0]), &key])),
            (
                "an OCTET STRING first",
                spki(&[&tlv(OCTET_STRING, &algorithm), &key]),
            ),
            ("no algorithm", spki(&[&key])),
            (
                "an OCTET STRING key",
                spki(&[&algorithm, &tlv(OCTET_STRING, &[0; 33])]),
            ),
            (
                "a byte after it",
                [spki(&[&algorithm, &key]), vec![0]].concat(),
            ),
            ("a PKCS#8 key", ed25519(32)),
        ] {
            assert!(!is_spki(&der), "{name}");
        }
    }
}
