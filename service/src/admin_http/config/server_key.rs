//! The kinds of private key the admin listener's server key may be (S7b-2
//! of `docs/proposals/s7-admin-listener.md`, 7.2, ruled by the lead,
//! 2026-12-12, Q12): Ed25519, ECDSA on P-256, P-384 and P-521, and RSA of
//! 2048 to 8192 bits, the audit sink's kinds for its own certificates.
//! ML-DSA, and every other kind, is refused at start, naming
//! `SKYOAUTH_ADMIN_TLS_KEY_FILE`.
//!
//! The kinds are selected directly, as an allowlist read from the key's own
//! DER (the PKCS#8 algorithm identifier and its curve, the SEC 1 curve, or
//! the RSA modulus), never as "what the TLS provider loads": a provider
//! that loads more kinds after a dependency upgrade (ML-DSA, say) does not
//! widen the list. This parse loads no key: the listener's configuration
//! then loads it with the listener's provider (`serve::tls::provider`), and
//! the `ServerConfig` (`serve::tls`, S7b-3) checks that it matches the
//! chain's first certificate.
//!
//! A PKCS#8 key of version 0 that carries the `[1] publicKey` of version 1
//! (RFC 5958) is refused: the form is read whole or not at all.

use tokio_rustls::rustls::pki_types::PrivateKeyDer;

/// A server key kind the admin listener takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ServerKeyKind {
    Ed25519,
    EcdsaP256,
    EcdsaP384,
    EcdsaP521,
    /// RSA (`rsaEncryption`), with the modulus's length in bits: 2048 to
    /// 8192.
    Rsa(u32),
}

const INTEGER: u8 = 0x02;
const OCTET_STRING: u8 = 0x04;
const NULL: u8 = 0x05;
const OBJECT_IDENTIFIER: u8 = 0x06;
const SEQUENCE: u8 = 0x30;
/// `[0]`, constructed: the PKCS#8 `attributes`, and the SEC 1 curve
/// parameters.
const CONTEXT_0: u8 = 0xa0;
/// `[1]`, primitive: the PKCS#8 (RFC 5958) `publicKey`.
const CONTEXT_1_PRIMITIVE: u8 = 0x81;
/// `[1]`, constructed: the SEC 1 `publicKey`.
const CONTEXT_1: u8 = 0xa1;

/// `id-Ed25519`, 1.3.101.112 (RFC 8410).
const ID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];
/// `id-ecPublicKey`, 1.2.840.10045.2.1 (RFC 5480).
const ID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
/// `rsaEncryption`, 1.2.840.113549.1.1.1 (RFC 8017).
const RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
/// `secp256r1`, 1.2.840.10045.3.1.7.
const SECP256R1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
/// `secp384r1`, 1.3.132.0.34.
const SECP384R1: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
/// `secp521r1`, 1.3.132.0.35.
const SECP521R1: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x23];
/// The octets of an Ed25519 private key (RFC 8410 section 7).
const ED25519_KEY_OCTETS: usize = 32;
/// The bounds of an RSA modulus, in bits.
const RSA_BITS: std::ops::RangeInclusive<u32> = 2048..=8192;

/// The kind of `key` if the admin listener takes it, else `None`: a kind
/// outside the list (ML-DSA, Ed448, another curve, RSA outside 2048 to 8192
/// bits, RSA-PSS-only keys, DSA) or DER that does not parse as the form its
/// PEM label says.
pub(crate) fn server_key_kind(key: &PrivateKeyDer<'_>) -> Option<ServerKeyKind> {
    match key {
        PrivateKeyDer::Pkcs8(key) => pkcs8(key.secret_pkcs8_der()),
        PrivateKeyDer::Sec1(key) => ec_private_key(key.secret_sec1_der(), None),
        PrivateKeyDer::Pkcs1(key) => rsa_private_key(key.secret_pkcs1_der()),
        _ => None,
    }
}

/// A PKCS#8 (RFC 5958) `OneAsymmetricKey`: version 0 or 1, the algorithm,
/// the private key, then only the optional `attributes` and, in version 1
/// only, `publicKey`.
fn pkcs8(der: &[u8]) -> Option<ServerKeyKind> {
    let body = only(der, SEQUENCE)?;
    let (version, body) = take(body, INTEGER)?;
    if version != [0] && version != [1] {
        return None;
    }
    let (algorithm, body) = take(body, SEQUENCE)?;
    let (private_key, mut rest) = take(body, OCTET_STRING)?;
    // RFC 5958's `[1] IMPLICIT BIT STRING` only (0x81, as `ring` writes
    // PKCS#8 v2). The constructed `[1]` (0xa1) of older Ed25519 encoders is
    // refused: fail-closed by design, since a key the parse cannot read
    // whole is never taken.
    let mut public_key = false;
    for tag in [CONTEXT_0, CONTEXT_1_PRIMITIVE] {
        if let Some((found, _, after)) = element(rest)
            && found == tag
        {
            public_key = tag == CONTEXT_1_PRIMITIVE;
            rest = after;
        }
    }
    // The `publicKey` is v2's (RFC 5958 section 2: version 1 when it is
    // present); a version 0 key carrying one is malformed, and refused.
    if !rest.is_empty() || (public_key && version == [0]) {
        return None;
    }
    let (oid, parameters) = take(algorithm, OBJECT_IDENTIFIER)?;
    match oid {
        ID_ED25519 => (parameters.is_empty()
            && only(private_key, OCTET_STRING)?.len() == ED25519_KEY_OCTETS)
            .then_some(ServerKeyKind::Ed25519),
        ID_EC_PUBLIC_KEY => ec_private_key(
            private_key,
            Some(curve(only(parameters, OBJECT_IDENTIFIER)?)?),
        ),
        RSA_ENCRYPTION => {
            if !only(parameters, NULL)?.is_empty() {
                return None;
            }
            rsa_private_key(private_key)
        }
        _ => None,
    }
}

/// The ECDSA kind of a named curve's `OBJECT IDENTIFIER` contents.
fn curve(oid: &[u8]) -> Option<ServerKeyKind> {
    match oid {
        SECP256R1 => Some(ServerKeyKind::EcdsaP256),
        SECP384R1 => Some(ServerKeyKind::EcdsaP384),
        SECP521R1 => Some(ServerKeyKind::EcdsaP521),
        _ => None,
    }
}

/// A SEC 1 (RFC 5915) `ECPrivateKey`: version 1, the private scalar of the
/// curve's length, the optional curve parameters and public key. Inside
/// PKCS#8, `outer` is the algorithm's curve; parameters here must name the
/// same one. Bare SEC 1 must name its curve.
fn ec_private_key(der: &[u8], outer: Option<ServerKeyKind>) -> Option<ServerKeyKind> {
    let body = only(der, SEQUENCE)?;
    let (version, body) = take(body, INTEGER)?;
    if version != [1] {
        return None;
    }
    let (scalar, mut rest) = take(body, OCTET_STRING)?;
    let mut inner = None;
    if let Some((CONTEXT_0, parameters, after)) = element(rest) {
        inner = Some(curve(only(parameters, OBJECT_IDENTIFIER)?)?);
        rest = after;
    }
    if !rest.is_empty() {
        only(rest, CONTEXT_1)?;
    }
    let kind = match (outer, inner) {
        (Some(outer), Some(inner)) if outer == inner => outer,
        (Some(kind), None) | (None, Some(kind)) => kind,
        _ => return None,
    };
    let octets = match kind {
        ServerKeyKind::EcdsaP256 => 32,
        ServerKeyKind::EcdsaP384 => 48,
        ServerKeyKind::EcdsaP521 => 66,
        _ => return None,
    };
    (scalar.len() == octets).then_some(kind)
}

/// A PKCS#1 (RFC 8017) two-prime `RSAPrivateKey`: version 0, then a
/// positive modulus of 2048 to 8192 bits and the public exponent (the
/// other fields are the provider's to read).
fn rsa_private_key(der: &[u8]) -> Option<ServerKeyKind> {
    let body = only(der, SEQUENCE)?;
    let (version, body) = take(body, INTEGER)?;
    if version != [0] {
        return None;
    }
    let (modulus, body) = take(body, INTEGER)?;
    take(body, INTEGER)?;
    let bits = positive_bits(modulus)?;
    RSA_BITS.contains(&bits).then_some(ServerKeyKind::Rsa(bits))
}

/// The length in bits of the positive, minimally encoded `INTEGER` whose
/// contents are `integer`; `None` for zero, a negative number or a
/// non-minimal encoding.
fn positive_bits(integer: &[u8]) -> Option<u32> {
    let magnitude = match integer {
        [0, next, ..] if next & 0x80 != 0 => &integer[1..],
        [first, ..] if first & 0x80 == 0 && *first != 0 => integer,
        _ => return None,
    };
    let bytes = u32::try_from(magnitude.len()).ok()?;
    Some((bytes - 1).checked_mul(8)? + (8 - magnitude[0].leading_zeros()))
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
        let length = octets.iter().try_fold(0usize, |length, octet| {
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
    use tokio_rustls::rustls::pki_types::{
        PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer, pem::PemObject as _,
    };

    use super::*;
    use crate::audit_sink::test_acceptor::Fixture;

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

    fn concat(parts: &[&[u8]]) -> Vec<u8> {
        parts.concat()
    }

    /// A PKCS#8 key: version 0, `algorithm` (an OID's contents and the
    /// parameters' DER) and `private_key` (the inner DER).
    fn pkcs8_key(oid: &[u8], parameters: &[u8], private_key: &[u8]) -> Vec<u8> {
        pkcs8_with(&[0], oid, parameters, private_key, &[])
    }

    /// A PKCS#8 key of `version` (an `INTEGER`'s contents) with `trailing`
    /// (DER) after the private key.
    fn pkcs8_with(
        version: &[u8],
        oid: &[u8],
        parameters: &[u8],
        private_key: &[u8],
        trailing: &[u8],
    ) -> Vec<u8> {
        let algorithm = tlv(
            SEQUENCE,
            &concat(&[&tlv(OBJECT_IDENTIFIER, oid), parameters]),
        );
        tlv(
            SEQUENCE,
            &concat(&[
                &tlv(INTEGER, version),
                &algorithm,
                &tlv(OCTET_STRING, private_key),
                trailing,
            ]),
        )
    }

    /// The SEC 1 `[1]` public key element (a stand-in point).
    fn sec1_public_key() -> Vec<u8> {
        tlv(CONTEXT_1, &tlv(0x03, &[0, 4, 1, 2]))
    }

    /// A SEC 1 key of `scalar_octets`, with the curve `curve` when given.
    fn sec1_key(scalar_octets: usize, curve: Option<&[u8]>) -> Vec<u8> {
        let curve = curve.map(|curve| tlv(CONTEXT_0, &tlv(OBJECT_IDENTIFIER, curve)));
        sec1_with(&[1], scalar_octets, curve.as_deref(), &sec1_public_key())
    }

    /// A SEC 1 key of `version` with the `[0]` element `curve` (DER) when
    /// given, then `trailing` (DER).
    fn sec1_with(
        version: &[u8],
        scalar_octets: usize,
        curve: Option<&[u8]>,
        trailing: &[u8],
    ) -> Vec<u8> {
        let mut body = concat(&[
            &tlv(INTEGER, version),
            &tlv(OCTET_STRING, &vec![0x11; scalar_octets]),
        ]);
        if let Some(curve) = curve {
            body.extend(curve);
        }
        body.extend(trailing);
        tlv(SEQUENCE, &body)
    }

    fn kind_of_sec1(der: Vec<u8>) -> Option<ServerKeyKind> {
        server_key_kind(&PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(der)))
    }

    fn kind_of_pkcs1(der: Vec<u8>) -> Option<ServerKeyKind> {
        server_key_kind(&PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(der)))
    }

    /// A PKCS#1 key whose modulus has `bits` bits (a positive `INTEGER`,
    /// minimally encoded).
    fn pkcs1_key(bits: usize) -> Vec<u8> {
        let mut magnitude = vec![0xa5; bits.div_ceil(8)];
        let top = bits % 8;
        magnitude[0] = if top == 0 { 0x80 } else { 1 << (top - 1) };
        if magnitude[0] & 0x80 != 0 {
            magnitude.insert(0, 0);
        }
        let mut body = concat(&[&tlv(INTEGER, &[0]), &tlv(INTEGER, &magnitude)]);
        for _ in 0..7 {
            body.extend(tlv(INTEGER, &[1, 0, 1]));
        }
        tlv(SEQUENCE, &body)
    }

    /// The PKCS#8 form of an RSA key of `bits`.
    fn rsa_pkcs8(bits: usize) -> Vec<u8> {
        pkcs8_key(RSA_ENCRYPTION, &tlv(NULL, &[]), &pkcs1_key(bits))
    }

    /// The PKCS#8 form of an EC key on `curve` with a scalar of
    /// `scalar_octets`.
    fn ec_pkcs8(curve: &[u8], scalar_octets: usize) -> Vec<u8> {
        pkcs8_key(
            ID_EC_PUBLIC_KEY,
            &tlv(OBJECT_IDENTIFIER, curve),
            &sec1_key(scalar_octets, None),
        )
    }

    /// The ML-DSA-44, -65 and -87 OIDs, 2.16.840.1.101.3.4.3.17 to 19
    /// (FIPS 204; the IETF's ML-DSA in X.509 profile).
    const ML_DSA: [&[u8]; 3] = [
        &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11],
        &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12],
        &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13],
    ];

    /// An ML-DSA PKCS#8 key: the seed form (`[0]` and 32 octets).
    fn ml_dsa_pkcs8(oid: &[u8]) -> Vec<u8> {
        pkcs8_key(oid, &[], &tlv(0x80, &[0x42; 32]))
    }

    fn kind_of_pkcs8(der: Vec<u8>) -> Option<ServerKeyKind> {
        server_key_kind(&PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der)))
    }

    /// Every fixture key the TLS fixtures hold is of a listed kind, in
    /// each PEM form the parse takes.
    #[test]
    fn each_fixture_key_is_of_its_kind() {
        let fixture = Fixture::load();
        for (name, kind) in [
            ("server_localhost", ServerKeyKind::EcdsaP256),
            ("server_localhost_ed25519", ServerKeyKind::Ed25519),
            ("client_ed25519", ServerKeyKind::Ed25519),
            ("client_p256", ServerKeyKind::EcdsaP256),
            ("client_p384", ServerKeyKind::EcdsaP384),
            ("client_rsa2048", ServerKeyKind::Rsa(2048)),
            ("client_p256_sec1", ServerKeyKind::EcdsaP256),
            ("client_rsa2048_pkcs1", ServerKeyKind::Rsa(2048)),
            ("server_localhost_p521", ServerKeyKind::EcdsaP521),
            ("server_localhost_rsa8192", ServerKeyKind::Rsa(8192)),
            ("client_rsa8192", ServerKeyKind::Rsa(8192)),
        ] {
            let pem = fixture.private_key(name);
            let key = PrivateKeyDer::from_pem_slice(pem.as_bytes()).unwrap();
            assert_eq!(server_key_kind(&key), Some(kind), "{name}");
        }
    }

    /// The kinds of the list in each form, built in the test: P-521 in
    /// PKCS#8 and SEC 1, and RSA at both ends of its bounds (the fixture
    /// keys of P-521 and RSA-8192 are in `each_fixture_key_is_of_its_kind`).
    #[test]
    fn each_listed_kind_is_taken() {
        assert_eq!(
            kind_of_pkcs8(ec_pkcs8(SECP521R1, 66)),
            Some(ServerKeyKind::EcdsaP521)
        );
        assert_eq!(
            kind_of_pkcs8(ec_pkcs8(SECP384R1, 48)),
            Some(ServerKeyKind::EcdsaP384)
        );
        assert_eq!(
            kind_of_pkcs8(ec_pkcs8(SECP256R1, 32)),
            Some(ServerKeyKind::EcdsaP256)
        );
        for (curve, octets, kind) in [
            (SECP256R1, 32, ServerKeyKind::EcdsaP256),
            (SECP384R1, 48, ServerKeyKind::EcdsaP384),
            (SECP521R1, 66, ServerKeyKind::EcdsaP521),
        ] {
            let key = PrivateSec1KeyDer::from(sec1_key(octets, Some(curve)));
            assert_eq!(
                server_key_kind(&PrivateKeyDer::Sec1(key)),
                Some(kind),
                "{kind:?}"
            );
        }
        for bits in [2048, 2049, 3072, 4096, 8191, 8192] {
            let expected = Some(ServerKeyKind::Rsa(u32::try_from(bits).unwrap()));
            assert_eq!(kind_of_pkcs8(rsa_pkcs8(bits)), expected, "{bits}");
            let key = PrivatePkcs1KeyDer::from(pkcs1_key(bits));
            assert_eq!(
                server_key_kind(&PrivateKeyDer::Pkcs1(key)),
                expected,
                "{bits}"
            );
        }
        let ed25519 = pkcs8_key(ID_ED25519, &[], &tlv(OCTET_STRING, &[7; 32]));
        assert_eq!(kind_of_pkcs8(ed25519), Some(ServerKeyKind::Ed25519));
    }

    /// ML-DSA (each parameter set) and every kind outside the list are
    /// refused, and so is a key whose DER does not match its form.
    #[test]
    fn ml_dsa_and_every_other_kind_are_refused() {
        for oid in ML_DSA {
            assert_eq!(kind_of_pkcs8(ml_dsa_pkcs8(oid)), None, "{oid:02x?}");
        }
        let null = tlv(NULL, &[]);
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("RSA 2047", rsa_pkcs8(2047)),
            ("RSA 8193", rsa_pkcs8(8193)),
            ("RSA 1024", rsa_pkcs8(1024)),
            // Ed448 and X25519, RFC 8410.
            (
                "Ed448",
                pkcs8_key(&[0x2b, 0x65, 0x71], &[], &tlv(OCTET_STRING, &[7; 57])),
            ),
            (
                "X25519",
                pkcs8_key(&[0x2b, 0x65, 0x6e], &[], &tlv(OCTET_STRING, &[7; 32])),
            ),
            // secp256k1 (1.3.132.0.10) and P-224 (1.3.132.0.33).
            ("secp256k1", ec_pkcs8(&[0x2b, 0x81, 0x04, 0x00, 0x0a], 32)),
            ("P-224", ec_pkcs8(&[0x2b, 0x81, 0x04, 0x00, 0x21], 28)),
            // RSASSA-PSS keys (1.2.840.113549.1.1.10) and DSA
            // (1.2.840.10040.4.1).
            (
                "RSA-PSS",
                pkcs8_key(
                    &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a],
                    &tlv(SEQUENCE, &[]),
                    &pkcs1_key(2048),
                ),
            ),
            (
                "DSA",
                pkcs8_key(
                    &[0x2a, 0x86, 0x48, 0xce, 0x38, 0x04, 0x01],
                    &tlv(SEQUENCE, &[]),
                    &tlv(INTEGER, &[5]),
                ),
            ),
            // A scalar of another curve's length.
            ("P-256 OID, 48-octet scalar", ec_pkcs8(SECP256R1, 48)),
            ("P-521 OID, 32-octet scalar", ec_pkcs8(SECP521R1, 32)),
            // The curve inside naming another than the algorithm's.
            (
                "P-256 OID, P-384 inner curve",
                pkcs8_key(
                    ID_EC_PUBLIC_KEY,
                    &tlv(OBJECT_IDENTIFIER, SECP256R1),
                    &sec1_key(32, Some(SECP384R1)),
                ),
            ),
            (
                "Ed25519 with parameters",
                pkcs8_key(ID_ED25519, &null, &tlv(OCTET_STRING, &[7; 32])),
            ),
            (
                "Ed25519, 31 octets",
                pkcs8_key(ID_ED25519, &[], &tlv(OCTET_STRING, &[7; 31])),
            ),
            (
                "RSA without NULL",
                pkcs8_key(RSA_ENCRYPTION, &[], &pkcs1_key(2048)),
            ),
            (
                "RSA with a NULL that has contents",
                pkcs8_key(RSA_ENCRYPTION, &tlv(NULL, &[0]), &pkcs1_key(2048)),
            ),
            (
                "RSA with NULL and more",
                pkcs8_key(RSA_ENCRYPTION, &concat(&[&null, &null]), &pkcs1_key(2048)),
            ),
            ("empty", Vec::new()),
            ("trailing byte", [rsa_pkcs8(2048), vec![0]].concat()),
        ];
        for (name, der) in cases {
            assert_eq!(kind_of_pkcs8(der), None, "{name}");
        }
        // PKCS#1 outside the bounds, read as PKCS#1.
        for bits in [1024, 2047, 8193] {
            assert_eq!(kind_of_pkcs1(pkcs1_key(bits)), None, "{bits}");
        }
        // Bare SEC 1 without its curve cannot be read.
        assert_eq!(kind_of_sec1(sec1_key(32, None)), None);
    }

    /// Each form is read whole: the versions, the optional fields in their
    /// order, nothing after them, the RSA exponent, the curve parameters
    /// alone and the Ed25519 key's exact length.
    #[test]
    fn each_form_is_read_whole() {
        let ed25519 = tlv(OCTET_STRING, &[7; 32]);
        let public_key = tlv(CONTEXT_1_PRIMITIVE, &[0, 9, 9]);
        let attributes = tlv(CONTEXT_0, &tlv(SEQUENCE, &[]));
        let p256 = tlv(OBJECT_IDENTIFIER, SECP256R1);
        let ec = sec1_key(32, None);
        // PKCS#8 v2 (`ring` writes it): version 1 and `[1] publicKey`,
        // after `[0] attributes` or alone; v1 with attributes.
        for (version, trailing) in [
            (&[1][..], public_key.clone()),
            (&[1], concat(&[&attributes, &public_key])),
            (&[0], attributes.clone()),
            (&[1], Vec::new()),
        ] {
            assert_eq!(
                kind_of_pkcs8(pkcs8_with(version, ID_ED25519, &[], &ed25519, &trailing)),
                Some(ServerKeyKind::Ed25519),
                "{version:?} {trailing:02x?}"
            );
            assert_eq!(
                kind_of_pkcs8(pkcs8_with(version, ID_EC_PUBLIC_KEY, &p256, &ec, &trailing)),
                Some(ServerKeyKind::EcdsaP256),
                "{version:?} {trailing:02x?}"
            );
        }
        for (name, version, trailing) in [
            ("version 2", &[2][..], Vec::new()),
            ("version 0, non-minimal", &[0, 0], Vec::new()),
            ("an empty version", &[], Vec::new()),
            ("[1] before [0]", &[1], concat(&[&public_key, &attributes])),
            ("[1] twice", &[1], concat(&[&public_key, &public_key])),
            // `publicKey` is v2's: version 0 with it is refused, alone or
            // after attributes.
            ("version 0, [1]", &[0], public_key.clone()),
            (
                "version 0, [0] then [1]",
                &[0],
                concat(&[&attributes, &public_key]),
            ),
            // The constructed [1] of older Ed25519 encoders (fail-closed).
            ("constructed [1]", &[1], tlv(CONTEXT_1, &[0x03, 0x01, 0x00])),
            ("another element", &[0], tlv(OCTET_STRING, &[1])),
            ("a NULL", &[0], tlv(NULL, &[])),
        ] {
            assert_eq!(
                kind_of_pkcs8(pkcs8_with(version, ID_ED25519, &[], &ed25519, &trailing)),
                None,
                "{name}"
            );
        }
        // Ed25519's inner key: one OCTET STRING of exactly 32 octets.
        for (name, inner) in [
            ("33 octets", tlv(OCTET_STRING, &[7; 33])),
            ("no OCTET STRING", tlv(INTEGER, &[7; 32])),
            ("trailing", concat(&[&ed25519, &tlv(NULL, &[])])),
        ] {
            assert_eq!(
                kind_of_pkcs8(pkcs8_key(ID_ED25519, &[], &inner)),
                None,
                "{name}"
            );
        }
        // The EC algorithm's parameters: one named curve OID, nothing else.
        for (name, parameters) in [
            ("a NULL after the curve", concat(&[&p256, &tlv(NULL, &[])])),
            ("no parameters", Vec::new()),
            ("explicit parameters", tlv(SEQUENCE, &[])),
        ] {
            assert_eq!(
                kind_of_pkcs8(pkcs8_key(ID_EC_PUBLIC_KEY, &parameters, &ec)),
                None,
                "{name}"
            );
        }
        // SEC 1: version 1, the curve `[0]` holding one OID, then at most
        // the constructed `[1]` public key.
        let curve = tlv(CONTEXT_0, &p256);
        assert_eq!(
            kind_of_sec1(sec1_with(&[1], 32, Some(&curve), &[])),
            Some(ServerKeyKind::EcdsaP256)
        );
        assert_eq!(
            kind_of_sec1(sec1_with(&[1], 32, Some(&curve), &sec1_public_key())),
            Some(ServerKeyKind::EcdsaP256)
        );
        for (name, version, curve, trailing) in [
            ("version 0", &[0][..], curve.clone(), sec1_public_key()),
            ("version 2", &[2], curve.clone(), sec1_public_key()),
            (
                "trailing after [1]",
                &[1],
                curve.clone(),
                concat(&[&sec1_public_key(), &tlv(NULL, &[])]),
            ),
            (
                "primitive [1]",
                &[1],
                curve.clone(),
                tlv(CONTEXT_1_PRIMITIVE, &[0, 4]),
            ),
            (
                "two OIDs in [0]",
                &[1],
                tlv(CONTEXT_0, &concat(&[&p256, &p256])),
                sec1_public_key(),
            ),
            (
                "an unlisted curve in [0]",
                &[1],
                tlv(
                    CONTEXT_0,
                    &tlv(OBJECT_IDENTIFIER, &[0x2b, 0x81, 0x04, 0x00, 0x0a]),
                ),
                sec1_public_key(),
            ),
        ] {
            assert_eq!(
                kind_of_sec1(sec1_with(version, 32, Some(&curve), &trailing)),
                None,
                "{name}"
            );
        }
        // PKCS#1: version 0, the modulus, then the public exponent.
        let modulus = {
            let mut magnitude = vec![0x00, 0x80];
            magnitude.extend([0xa5; 255]);
            tlv(INTEGER, &magnitude)
        };
        let exponent = tlv(INTEGER, &[1, 0, 1]);
        assert_eq!(
            kind_of_pkcs1(tlv(
                SEQUENCE,
                &concat(&[&tlv(INTEGER, &[0]), &modulus, &exponent])
            )),
            Some(ServerKeyKind::Rsa(2048))
        );
        for (name, body) in [
            (
                "version 1",
                concat(&[&tlv(INTEGER, &[1]), &modulus, &exponent]),
            ),
            ("no exponent", concat(&[&tlv(INTEGER, &[0]), &modulus])),
            (
                "an exponent that is no INTEGER",
                concat(&[&tlv(INTEGER, &[0]), &modulus, &tlv(OCTET_STRING, &[3])]),
            ),
        ] {
            assert_eq!(kind_of_pkcs1(tlv(SEQUENCE, &body)), None, "{name}");
        }
    }

    /// The DER reader takes only definite, minimal lengths, and a
    /// modulus only as a positive, minimal `INTEGER`.
    #[test]
    fn the_der_reader_is_strict() {
        assert_eq!(
            element(&[0x04, 0x01, 0xff]),
            Some((0x04, &[0xff][..], &[][..]))
        );
        let long = tlv(OCTET_STRING, &[0; 200]);
        assert_eq!(&long[..3], &[0x04, 0x81, 200]);
        assert!(element(&long).is_some());
        let longer = tlv(OCTET_STRING, &[0; 256]);
        assert_eq!(&longer[..4], &[0x04, 0x82, 0x01, 0x00]);
        assert_eq!(
            element(&longer).map(|(_, contents, _)| contents.len()),
            Some(256)
        );
        // Two length octets for 128 contents octets: whole, but not
        // minimal (a leading zero).
        let padded = concat(&[&[0x04, 0x82, 0x00, 0x80], &[0; 128]]);
        for bad in [
            &[0x04, 0x80][..],
            &[0x04, 0x81, 0x05, 1, 2, 3, 4, 5],
            &padded,
            &[0x04, 0x85, 1, 0, 0, 0, 0],
            &[0x04, 0x02, 0xff],
            &[0x1f, 0x01, 0x00],
            &[0x04],
            &[],
        ] {
            assert_eq!(element(bad), None, "{bad:02x?}");
        }
        assert_eq!(positive_bits(&[0x01]), Some(1));
        assert_eq!(positive_bits(&[0x00, 0x80]), Some(8));
        assert_eq!(positive_bits(&[0x7f, 0xff]), Some(15));
        for bad in [&[][..], &[0x00], &[0x80], &[0x00, 0x7f], &[0xff, 0xff]] {
            assert_eq!(positive_bits(bad), None, "{bad:02x?}");
        }
    }
}
