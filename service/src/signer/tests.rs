//! Unit tests of [`super`]: keys generated here at run time, every load and
//! encode refusal, the exact header and claims, and the round trip through
//! the service's own JWS signature check ([`crate::jws`]).

use std::collections::HashMap;
use std::path::PathBuf;

use aws_lc_rs::signature::{ECDSA_P521_SHA512_FIXED_SIGNING, Ed25519KeyPair};
use serde_json::{Value, json};
use skyoauth_core::exchange::Proposed;
use skyoauth_core::issuance::{Actor, Allowlist, Dimension};
use skyoauth_core::opaque::{Opaque, Seconds};

use super::*;
use crate::jwk::{KNOWN_ALGORITHMS, PublicJwk, parse_jwk_set};
use crate::jws::verify_signature;

mod finalized;

/// The signing key directory of the in-memory files.
const DIR: &str = "/run/skyoauth-signing-keys";
/// The key file's name, a marker no error or `Debug` may show.
const NAME: &str = "secret-marker.pem";
const KID: &str = "issuer-1";

/// A key generated for one test: its PEM file, its DER
/// `SubjectPublicKeyInfo` and its public JWK.
struct TestKey {
    der: Vec<u8>,
    pem: String,
    spki: Vec<u8>,
    jwk: PublicJwk,
}

fn generate(curve: Curve) -> TestKey {
    let pair = EcdsaKeyPair::generate(curve.signing()).unwrap();
    let der = pair.to_pkcs8v1().unwrap().as_ref().to_vec();
    let spki = pair.public_key().as_der().unwrap().as_ref().to_vec();
    // The uncompressed point: `04`, then x and y.
    let point = pair.public_key().as_ref();
    let half = (point.len() - 1) / 2;
    let crv = match curve {
        Curve::P256 => "P-256",
        Curve::P384 => "P-384",
    };
    let set = json!({"keys": [{
        "kty": "EC",
        "crv": crv,
        "kid": KID,
        "x": base64url::encode(&point[1..=half]),
        "y": base64url::encode(&point[1 + half..]),
    }]});
    let jwk = parse_jwk_set(&set, &KNOWN_ALGORITHMS).unwrap().keys()[0].clone();
    TestKey {
        pem: pem("PRIVATE KEY", &der),
        der,
        spki,
        jwk,
    }
}

/// `der` as one PEM section of `label`: standard base64 in lines of 64.
fn pem(label: &str, der: &[u8]) -> String {
    let mut base64: String = base64url::encode(der)
        .chars()
        .map(|c| match c {
            '-' => '+',
            '_' => '/',
            c => c,
        })
        .collect();
    while !base64.len().is_multiple_of(4) {
        base64.push('=');
    }
    let mut out = format!("-----BEGIN {label}-----\n");
    for line in base64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).unwrap());
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

fn registration<'a>(algorithm: &'a str, spki: &'a [u8]) -> KeyRegistration<'a> {
    KeyRegistration {
        kid: KID,
        algorithm,
        public_key: spki,
        signing_key_reference: NAME,
    }
}

/// Loads `registration` from [`DIR`], where `files` are the only files.
fn load_from(
    files: &[(&str, &[u8])],
    registration: &KeyRegistration<'_>,
) -> Result<SigningKey, SigningKeyError> {
    load_in(DIR, files, registration)
}

fn load_in(
    directory: &str,
    files: &[(&str, &[u8])],
    registration: &KeyRegistration<'_>,
) -> Result<SigningKey, SigningKeyError> {
    let files: HashMap<PathBuf, Vec<u8>> = files
        .iter()
        .map(|(name, bytes)| (Path::new(DIR).join(name), bytes.to_vec()))
        .collect();
    SigningKey::load_with(Path::new(directory), registration, |path| {
        files.get(path).cloned()
    })
}

/// The key of `test` registered under `algorithm`, read from [`NAME`].
fn load(test: &TestKey, algorithm: &str) -> Result<SigningKey, SigningKeyError> {
    load_from(
        &[(NAME, test.pem.as_bytes())],
        &registration(algorithm, &test.spki),
    )
}

fn text<Kind>(value: &str) -> Opaque<Kind> {
    Opaque::new(value.as_bytes().to_vec())
}

const ISSUER: &str = "https://identity.example.com";

/// The `direct_es256` claims of the `wif` profile fixture, under `alg`.
fn direct(alg: &str) -> WifClaims {
    WifClaims {
        typ: ACCESS_TOKEN_TYP.as_bytes().to_vec(),
        alg: alg.as_bytes().to_vec(),
        iss: text(ISSUER),
        sub: text("wld_206f380172eb482783d6dfbe9c0ae418"),
        aud: text("control-plane-api"),
        act: None,
        iat: Seconds(1_794_780_000),
        nbf: Seconds(1_794_780_000),
        exp: Seconds(1_794_780_300),
        jti: text("jti_d8139a27124d4ea3a4835a4cd30a09de"),
        scope: vec![text("deployments.create"), text("workflows.read")],
        tenant: text("ten_018f31a6d2094aa4b28c119be13b0472"),
        grant: text("grant_d50e0a3bd52e4f26a3ad452017d64f09"),
        mode: ExchangeMode::Direct,
        policy_revision: text("polrev_8526ec2d468e4adc94c9343608ee873f"),
        constraints: Allowlist {
            version: 1,
            dimensions: vec![
                Dimension {
                    name: text("projects"),
                    values: vec![text("platform-production")],
                },
                Dimension {
                    name: text("environments"),
                    values: vec![text("production")],
                },
            ],
        },
    }
}

/// The `delegation_es256` claims of the fixture, under `alg`.
fn delegation(alg: &str) -> WifClaims {
    let mut claims = direct(alg);
    claims.sub = text("svc_43738ce105c748278cd73d1b30617fc8");
    claims.act = Some(Actor {
        iss: text(ISSUER),
        sub: text("wld_206f380172eb482783d6dfbe9c0ae418"),
    });
    claims.mode = ExchangeMode::Delegation;
    claims
}

const DIRECT_CLAIMS: &str = concat!(
    r#"{"iss":"https://identity.example.com","#,
    r#""sub":"wld_206f380172eb482783d6dfbe9c0ae418","#,
    r#""aud":"control-plane-api","#,
    r#""scope":"deployments.create workflows.read","#,
    r#""skyoauth_tenant":"ten_018f31a6d2094aa4b28c119be13b0472","#,
    r#""skyoauth_profile":"wif","skyoauth_profile_version":1,"#,
    r#""skyoauth_mode":"direct","#,
    r#""skyoauth_grant":"grant_d50e0a3bd52e4f26a3ad452017d64f09","#,
    r#""skyoauth_policy_revision":"polrev_8526ec2d468e4adc94c9343608ee873f","#,
    r#""skyoauth_constraints":{"version":1,"authorization":"allowlist","#,
    r#""projects":["platform-production"],"environments":["production"]},"#,
    r#""iat":1794780000,"nbf":1794780000,"exp":1794780300,"#,
    r#""jti":"jti_d8139a27124d4ea3a4835a4cd30a09de"}"#,
);

const DELEGATION_CLAIMS: &str = concat!(
    r#"{"iss":"https://identity.example.com","#,
    r#""sub":"svc_43738ce105c748278cd73d1b30617fc8","#,
    r#""act":{"iss":"https://identity.example.com","#,
    r#""sub":"wld_206f380172eb482783d6dfbe9c0ae418"},"#,
    r#""aud":"control-plane-api","#,
    r#""scope":"deployments.create workflows.read","#,
    r#""skyoauth_tenant":"ten_018f31a6d2094aa4b28c119be13b0472","#,
    r#""skyoauth_profile":"wif","skyoauth_profile_version":1,"#,
    r#""skyoauth_mode":"delegation","#,
    r#""skyoauth_grant":"grant_d50e0a3bd52e4f26a3ad452017d64f09","#,
    r#""skyoauth_policy_revision":"polrev_8526ec2d468e4adc94c9343608ee873f","#,
    r#""skyoauth_constraints":{"version":1,"authorization":"allowlist","#,
    r#""projects":["platform-production"],"environments":["production"]},"#,
    r#""iat":1794780000,"nbf":1794780000,"exp":1794780300,"#,
    r#""jti":"jti_d8139a27124d4ea3a4835a4cd30a09de"}"#,
);

/// The decoded parts of a compact JWS.
fn parts(token: &str) -> (String, String, Vec<u8>) {
    let parts: Vec<&str> = token.split('.').collect();
    assert_eq!(parts.len(), 3, "{token}");
    let decode = |part: &str| base64url::decode(part).unwrap();
    (
        String::from_utf8(decode(parts[0])).unwrap(),
        String::from_utf8(decode(parts[1])).unwrap(),
        decode(parts[2]),
    )
}

// Both algorithms, both modes: the exact header and claims, the digest of
// the signing input, and a signature the service's own check verifies,
// over exactly the first two parts.
#[test]
fn a_signed_token_verifies_with_the_services_own_check() {
    for (curve, alg, signature_len) in [(Curve::P256, "ES256", 64), (Curve::P384, "ES384", 96)] {
        let test = generate(curve);
        let key = load(&test, alg).unwrap();
        assert_eq!((key.kid(), key.algorithm().name()), (KID, alg));
        for (claims, expected) in [
            (direct(alg), DIRECT_CLAIMS),
            (delegation(alg), DELEGATION_CLAIMS),
        ] {
            let input = key.input(&claims).unwrap();
            assert_eq!(input.kid(), KID);
            let digest = Sha256::digest(input.text.as_bytes());
            assert_eq!(input.sha256().as_slice(), digest.as_slice());
            let signing_input = input.text.clone();
            let recorded = *input.sha256();
            let token = input.sign(&recorded).unwrap().into_string();
            let (header, payload, signature) = parts(&token);
            assert_eq!(
                header,
                format!(r#"{{"typ":"skyoauth-access+jwt","alg":"{alg}","kid":"issuer-1"}}"#)
            );
            assert_eq!(payload, expected);
            assert_eq!(signature.len(), signature_len);
            assert_eq!(token.rsplit_once('.').unwrap().0, signing_input);
            verify_signature(&test.jwk, signing_input.as_bytes(), &signature).unwrap();
            // A changed claim does not verify.
            let changed = signing_input.replacen('.', ".e", 1);
            assert!(verify_signature(&test.jwk, changed.as_bytes(), &signature).is_err());
        }
    }
}

// Mutant: a key used with another key's public half would verify nothing,
// so check the round trip is not vacuous.
#[test]
fn another_keys_check_refuses_the_signature() {
    let test = generate(Curve::P256);
    let other = generate(Curve::P256);
    let key = load(&test, "ES256").unwrap();
    let token = signed(&key, &direct("ES256"));
    let (signing_input, signature) = token.as_str().rsplit_once('.').unwrap();
    let signature = base64url::decode(signature).unwrap();
    verify_signature(&test.jwk, signing_input.as_bytes(), &signature).unwrap();
    assert!(verify_signature(&other.jwk, signing_input.as_bytes(), &signature).is_err());
}

// The header and claims of the `wif` profile fixture's accepted tokens, read
// as JSON: the signer writes what the fixture accepts.
#[test]
fn the_encoding_is_the_profile_fixtures() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../tests/conformance/fixtures/_profiles/wif.v1.json");
    let catalogue: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let accepted = |name: &str| {
        catalogue["accept"]
            .as_array()
            .unwrap()
            .iter()
            .find(|case| case["name"] == name)
            .unwrap()
            .clone()
    };
    let p256 = generate(Curve::P256);
    let p384 = generate(Curve::P384);
    for (name, test, alg, claims) in [
        ("direct_es256", &p256, "ES256", direct("ES256")),
        ("delegation_es256", &p256, "ES256", delegation("ES256")),
        ("delegation_es384", &p384, "ES384", delegation("ES384")),
        (
            "direct_opaque_policy_revision",
            &p256,
            "ES256",
            WifClaims {
                policy_revision: text("8526ec2d468e4adc94c9343608ee873f"),
                ..direct("ES256")
            },
        ),
        (
            "delegation_nbf_after_iat",
            &p256,
            "ES256",
            WifClaims {
                nbf: Seconds(1_794_780_001),
                ..delegation("ES256")
            },
        ),
    ] {
        let mut case = accepted(name);
        // The fixture's `kid`; the signer writes the registered one.
        case["header"]["kid"] = json!(KID);
        let key = load(test, alg).unwrap();
        let token = signed(&key, &claims);
        let (header, payload, _) = parts(token.as_str());
        let header: Value = serde_json::from_str(&header).unwrap();
        let payload: Value = serde_json::from_str(&payload).unwrap();
        assert_eq!(header, case["header"], "{name}");
        assert_eq!(payload, case["claims"], "{name}");
    }
}

// Strings are escaped (JCS), every byte kept; dimensions and values keep the
// claims' order; the constraints' version is the claims'.
#[test]
fn strings_are_escaped_and_orders_kept() {
    let test = generate(Curve::P256);
    let key = load(&test, "ES256").unwrap();
    let mut claims = direct("ES256");
    claims.sub = text("a\"b\\c\nd\u{1}e é");
    claims.constraints.dimensions = vec![
        Dimension {
            name: text("zones"),
            values: vec![text("z2"), text("z1")],
        },
        Dimension {
            name: text("apps"),
            values: vec![text("x")],
        },
    ];
    let token = signed(&key, &claims);
    let (_, payload, _) = parts(token.as_str());
    assert!(
        payload.contains(r#""sub":"a\"b\\c\nd\u0001e é","#),
        "{payload}"
    );
    assert!(
        payload.contains(
            r#""skyoauth_constraints":{"version":1,"authorization":"allowlist","zones":["z2","z1"],"apps":["x"]},"#
        ),
        "{payload}"
    );
    let parsed: Value = serde_json::from_str(&payload).unwrap();
    assert_eq!(parsed["sub"], "a\"b\\c\nd\u{1}e é");
}

#[test]
fn the_digest_is_of_the_signing_input() {
    let test = generate(Curve::P384);
    let key = load(&test, "ES384").unwrap();
    let first = key.input(&direct("ES384")).unwrap();
    let again = key.input(&direct("ES384")).unwrap();
    let other = key.input(&delegation("ES384")).unwrap();
    assert_eq!(first.sha256(), again.sha256());
    assert_ne!(first.sha256(), other.sha256());
    // ECDSA signs with a fresh nonce: two signatures, one signing input.
    let recorded = *first.sha256();
    let one = first.sign(&recorded).unwrap().into_string();
    let two = again.sign(&recorded).unwrap().into_string();
    assert_eq!(
        one.rsplit_once('.').unwrap().0,
        two.rsplit_once('.').unwrap().0
    );
    // Mutant: the recorded digest not compared.
    let mut off = recorded;
    off[31] ^= 1;
    for wrong in [off, *other.sha256(), [0; 32]] {
        let input = key.input(&direct("ES384")).unwrap();
        assert_eq!(input.sign(&wrong).unwrap_err(), SignError::Digest);
    }
}

/// The token of `claims`, signed against its own digest.
fn signed(key: &SigningKey, claims: &WifClaims) -> SignedToken {
    let input = key.input(claims).unwrap();
    let recorded = *input.sha256();
    input.sign(&recorded).unwrap()
}

/// The decision's proposal that a finalizer makes `claims` of.
fn proposed(claims: WifClaims) -> Proposed {
    let text_of = |bytes: &[u8]| Opaque::new(bytes.to_vec());
    let (workload, service) = match &claims.act {
        Some(act) => (
            text_of(&act.sub.bytes),
            Some(Opaque::new(claims.sub.bytes.clone())),
        ),
        None => (text_of(&claims.sub.bytes), None),
    };
    Proposed {
        tenant: claims.tenant,
        grant: claims.grant,
        mode: claims.mode,
        workload,
        service,
        sub: claims.sub,
        aud: claims.aud,
        iat: claims.iat,
        nbf: claims.nbf,
        exp: claims.exp,
        jti: claims.jti,
        scope: claims.scope,
        constraints: claims.constraints,
    }
}

// The digest previewed from the proposal is the one encoded from the claims
// a finalizer makes of it, in both modes; another policy revision or issuer
// gives another, which does not sign.
#[test]
fn the_preview_is_the_digest_of_the_permits_signing_input() {
    let key = load(&generate(Curve::P256), "ES256").unwrap();
    for claims in [direct as fn(&str) -> WifClaims, delegation] {
        let input = claims("ES256");
        let (issuer, snapshot) = (
            text(ISSUER),
            text("polrev_8526ec2d468e4adc94c9343608ee873f"),
        );
        let preview = key
            .preview_sha256(&proposed(claims("ES256")), &issuer, &snapshot)
            .unwrap();
        assert_eq!(key.input(&input).unwrap().sha256(), &preview);
        key.input(&input).unwrap().sign(&preview).unwrap();
        for (issuer, snapshot) in [
            (issuer, text("polrev_other")),
            (text("https://other.example.com"), snapshot),
        ] {
            let other = key
                .preview_sha256(&proposed(claims("ES256")), &issuer, &snapshot)
                .unwrap();
            assert_eq!(
                key.input(&input).unwrap().sign(&other).unwrap_err(),
                SignError::Digest
            );
        }
    }
    let snapshot = text("polrev_1");
    assert_eq!(
        key.preview_sha256(&proposed(direct("ES256")), &text(""), &snapshot)
            .unwrap_err(),
        EncodeError::EmptyIssuer
    );
    let mut claims = direct("ES256");
    claims.aud = text("");
    assert_eq!(
        key.preview_sha256(&proposed(claims), &text(ISSUER), &snapshot)
            .unwrap_err(),
        EncodeError::EmptyAudience
    );
}

// Mutants: the claims' `alg` not compared with the key's, or compared with
// the configured one only.
#[test]
fn claims_of_another_algorithm_are_refused() {
    let p256 = load(&generate(Curve::P256), "ES256").unwrap();
    let p384 = load(&generate(Curve::P384), "ES384").unwrap();
    for (key, alg) in [
        (&p256, "ES384"),
        (&p384, "ES256"),
        (&p256, "none"),
        (&p256, "es256"),
        (&p256, ""),
        (&p256, "ES256 "),
    ] {
        assert_eq!(
            key.input(&direct(alg)).unwrap_err(),
            EncodeError::Algorithm,
            "{alg}"
        );
    }
}

#[test]
fn an_empty_issuer_or_audience_is_refused() {
    let key = load(&generate(Curve::P256), "ES256").unwrap();
    let mut claims = direct("ES256");
    claims.iss = text("");
    assert_eq!(key.input(&claims).unwrap_err(), EncodeError::EmptyIssuer);
    let mut claims = direct("ES256");
    claims.aud = text("");
    assert_eq!(key.input(&claims).unwrap_err(), EncodeError::EmptyAudience);
}

// Every member of the claims, one at a time, holding bytes that are not
// UTF-8: refused by its claim name, never replaced.
#[test]
fn a_member_that_is_not_utf8_is_refused_by_name() {
    let key = load(&generate(Curve::P256), "ES256").unwrap();
    type Change = fn(&mut WifClaims);
    let changes: [(Change, &str); 13] = [
        (|claims| claims.iss = Opaque::new(b"ok\xff".to_vec()), "iss"),
        (|claims| claims.sub = Opaque::new(b"ok\xff".to_vec()), "sub"),
        (
            |claims| claims.act.as_mut().unwrap().iss = Opaque::new(b"ok\xff".to_vec()),
            "act",
        ),
        (
            |claims| claims.act.as_mut().unwrap().sub = Opaque::new(b"\xc3".to_vec()),
            "act",
        ),
        (|claims| claims.aud = Opaque::new(b"ok\xff".to_vec()), "aud"),
        (
            |claims| claims.scope[1] = Opaque::new(b"ok\xff".to_vec()),
            "scope",
        ),
        (
            |claims| claims.tenant = Opaque::new(b"ok\xff".to_vec()),
            "skyoauth_tenant",
        ),
        (
            |claims| claims.grant = Opaque::new(b"ok\xff".to_vec()),
            "skyoauth_grant",
        ),
        (
            |claims| claims.policy_revision = Opaque::new(b"ok\xff".to_vec()),
            "skyoauth_policy_revision",
        ),
        (
            |claims| claims.constraints.dimensions[1].name = Opaque::new(b"ok\xff".to_vec()),
            "skyoauth_constraints",
        ),
        (
            |claims| claims.constraints.dimensions[0].values[0] = Opaque::new(b"ok\xff".to_vec()),
            "skyoauth_constraints",
        ),
        (|claims| claims.jti = Opaque::new(b"ok\xff".to_vec()), "jti"),
        (
            |claims| claims.sub = Opaque::new(b"\xed\xa0\x80".to_vec()),
            "sub",
        ),
    ];
    for (change, claim) in changes {
        let mut claims = delegation("ES256");
        change(&mut claims);
        assert_eq!(
            key.input(&claims).unwrap_err(),
            EncodeError::NotUtf8(claim),
            "{claim}"
        );
    }
}

#[test]
fn a_registration_with_a_bad_kid_or_algorithm_is_refused() {
    let test = generate(Curve::P256);
    let long = "k".repeat(256);
    for kid in ["", long.as_str()] {
        let registration = KeyRegistration {
            kid,
            ..registration("ES256", &test.spki)
        };
        assert_eq!(
            load_from(&[(NAME, test.pem.as_bytes())], &registration).unwrap_err(),
            SigningKeyError::Kid
        );
    }
    let longest = "k".repeat(255);
    let registration_255 = KeyRegistration {
        kid: &longest,
        ..registration("ES256", &test.spki)
    };
    assert_eq!(
        load_from(&[(NAME, test.pem.as_bytes())], &registration_255)
            .unwrap()
            .kid(),
        longest
    );
    for algorithm in ["ES512", "es256", "p256", "", "EdDSA", "RS256", "ES256 "] {
        assert_eq!(
            load(&test, algorithm).unwrap_err(),
            SigningKeyError::UnsupportedAlgorithm,
            "{algorithm}"
        );
    }
}

// Mutants: a reference that leaves the directory or names it, and a
// relative directory.
#[test]
fn a_reference_that_is_not_a_plain_file_name_is_refused() {
    let test = generate(Curve::P256);
    let long = "k".repeat(256);
    for reference in [
        "",
        ".",
        "..",
        "a/b",
        "/etc/key.pem",
        "key.pem/",
        "../key.pem",
        "a\\b",
        "a\0b",
        long.as_str(),
    ] {
        let registration = KeyRegistration {
            signing_key_reference: reference,
            ..registration("ES256", &test.spki)
        };
        // Every name maps to the key, so only the name check refuses.
        let files = [(reference, test.pem.as_bytes())];
        assert_eq!(
            load_from(&files, &registration).unwrap_err(),
            SigningKeyError::Reference,
            "{reference:?}"
        );
    }
    let longest = "k".repeat(255);
    let registration_255 = KeyRegistration {
        signing_key_reference: &longest,
        ..registration("ES256", &test.spki)
    };
    load_from(
        &[(longest.as_str(), test.pem.as_bytes())],
        &registration_255,
    )
    .unwrap();
    for name in ["..key.pem", ".key", "key..pem"] {
        let registration = KeyRegistration {
            signing_key_reference: name,
            ..registration("ES256", &test.spki)
        };
        load_from(&[(name, test.pem.as_bytes())], &registration).unwrap();
    }
    assert_eq!(
        load_in(
            "run/skyoauth-signing-keys",
            &[(NAME, test.pem.as_bytes())],
            &registration("ES256", &test.spki)
        )
        .unwrap_err(),
        SigningKeyError::DirectoryNotAbsolute
    );
}

#[test]
fn an_unreadable_or_oversized_file_is_refused() {
    let test = generate(Curve::P256);
    assert_eq!(
        load_from(
            &[("other.pem", test.pem.as_bytes())],
            &registration("ES256", &test.spki)
        )
        .unwrap_err(),
        SigningKeyError::Unreadable
    );
    // At the bound the PEM rules apply; one byte past it, the size refuses.
    let mut padded = test.pem.clone().into_bytes();
    padded.resize(MAX_KEY_FILE_BYTES, b'\n');
    load_from(
        &[(NAME, padded.as_slice())],
        &registration("ES256", &test.spki),
    )
    .unwrap();
    padded.push(b'\n');
    assert_eq!(
        load_from(
            &[(NAME, padded.as_slice())],
            &registration("ES256", &test.spki)
        )
        .unwrap_err(),
        SigningKeyError::TooLarge
    );
}

#[test]
fn a_file_that_is_not_one_pkcs8_section_is_refused() {
    let test = generate(Curve::P256);
    let certificate = pem("CERTIFICATE", &test.spki);
    let cases = [
        String::new(),
        "not a key\n".to_owned(),
        // Its DER, as raw bytes: PEM only.
        String::from_utf8_lossy(&test.der).into_owned(),
        pem("EC PRIVATE KEY", &test.der),
        pem("RSA PRIVATE KEY", &test.der),
        pem("ENCRYPTED PRIVATE KEY", &test.der),
        pem("PUBLIC KEY", &test.spki),
        certificate.clone(),
        format!("{}{}", test.pem, test.pem),
        format!("{}{certificate}", test.pem),
        format!("{}{}", pem("ENCRYPTED PRIVATE KEY", &test.der), test.pem),
    ];
    for (index, file) in cases.iter().enumerate() {
        assert_eq!(
            load_from(
                &[(NAME, file.as_bytes())],
                &registration("ES256", &test.spki)
            )
            .unwrap_err(),
            SigningKeyError::NotPkcs8,
            "case {index}"
        );
    }
    // The raw DER bytes themselves.
    assert_eq!(
        load_from(
            &[(NAME, test.der.as_slice())],
            &registration("ES256", &test.spki)
        )
        .unwrap_err(),
        SigningKeyError::NotPkcs8
    );
    // Text around the one section is read past, as the other key files'.
    let commented = format!("a comment\n{}trailing\n", test.pem);
    load_from(
        &[(NAME, commented.as_bytes())],
        &registration("ES256", &test.spki),
    )
    .unwrap();
}

#[test]
fn a_key_of_another_kind_or_curve_is_refused() {
    let p256 = generate(Curve::P256);
    let p384 = generate(Curve::P384);
    assert_eq!(
        load(&p384, "ES256").unwrap_err(),
        SigningKeyError::AlgorithmMismatch
    );
    assert_eq!(
        load(&p256, "ES384").unwrap_err(),
        SigningKeyError::AlgorithmMismatch
    );
    let random = SystemRandom::new();
    let ed25519 = Ed25519KeyPair::generate_pkcs8(&random).unwrap();
    let p521 = EcdsaKeyPair::generate(&ECDSA_P521_SHA512_FIXED_SIGNING)
        .unwrap()
        .to_pkcs8v1()
        .unwrap();
    let mut truncated = p256.der.clone();
    truncated.pop();
    for (name, der) in [
        ("Ed25519", ed25519.as_ref()),
        ("P-521", p521.as_ref()),
        ("truncated", truncated.as_slice()),
        ("not DER", b"\x30\x03\x02\x01\x00".as_slice()),
    ] {
        for algorithm in ["ES256", "ES384"] {
            let file = pem("PRIVATE KEY", der);
            assert_eq!(
                load_from(
                    &[(NAME, file.as_bytes())],
                    &registration(algorithm, &p256.spki)
                )
                .unwrap_err(),
                SigningKeyError::InvalidKey,
                "{name} {algorithm}"
            );
        }
    }
}

// Mutant: the public key not compared, or compared loosely.
#[test]
fn a_key_whose_public_key_is_not_the_registered_one_is_refused() {
    let test = generate(Curve::P256);
    let other = generate(Curve::P256);
    let point = &test.spki[test.spki.len() - 65..];
    let mut trailing = test.spki.clone();
    trailing.push(0);
    for (name, public_key) in [
        ("another key's", other.spki.as_slice()),
        ("empty", &[][..]),
        ("the bare point", point),
        ("trailing bytes", trailing.as_slice()),
    ] {
        assert_eq!(
            load_from(
                &[(NAME, test.pem.as_bytes())],
                &registration("ES256", public_key)
            )
            .unwrap_err(),
            SigningKeyError::PublicKeyMismatch,
            "{name}"
        );
    }
}

// The file system: a key file in a directory, read through the secret file
// reader, and a directory named as the key.
#[test]
fn a_key_file_on_disk_is_loaded() {
    let dir = std::env::temp_dir().join(format!("skyoauth-signer-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("subdir")).unwrap();
    let test = generate(Curve::P384);
    std::fs::write(dir.join(NAME), &test.pem).unwrap();
    let key = SigningKey::load(&dir, &registration("ES384", &test.spki)).unwrap();
    assert_eq!(key.algorithm(), Algorithm::Es384);
    let subdir = KeyRegistration {
        signing_key_reference: "subdir",
        ..registration("ES384", &test.spki)
    };
    assert_eq!(
        SigningKey::load(&dir, &subdir).unwrap_err(),
        SigningKeyError::Unreadable
    );
    let missing = KeyRegistration {
        signing_key_reference: "missing.pem",
        ..registration("ES384", &test.spki)
    };
    assert_eq!(
        SigningKey::load(&dir, &missing).unwrap_err(),
        SigningKeyError::Unreadable
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

// No error and no `Debug` shows the reference, the key, the token or a
// claim's value.
#[test]
fn nothing_secret_is_shown() {
    let test = generate(Curve::P256);
    let registration = registration("ES256", &test.spki);
    let key = load(&test, "ES256").unwrap();
    assert_eq!(
        format!("{key:?}"),
        r#"SigningKey { kid: "issuer-1", algorithm: Es256, .. }"#
    );
    assert_eq!(
        format!("{registration:?}"),
        r#"KeyRegistration { kid: "issuer-1", algorithm: "ES256", .. }"#
    );
    let input = key.input(&delegation("ES256")).unwrap();
    assert_eq!(
        format!("{input:?}"),
        r#"SigningInput { kid: "issuer-1", .. }"#
    );
    let recorded = *input.sha256();
    let token = input.sign(&recorded).unwrap();
    assert_eq!(format!("{token:?}"), "SignedToken(..)");
    let key_errors = [
        SigningKeyError::Kid,
        SigningKeyError::UnsupportedAlgorithm,
        SigningKeyError::DirectoryNotAbsolute,
        SigningKeyError::Reference,
        SigningKeyError::Unreadable,
        SigningKeyError::TooLarge,
        SigningKeyError::NotPkcs8,
        SigningKeyError::InvalidKey,
        SigningKeyError::AlgorithmMismatch,
        SigningKeyError::PublicKeyMismatch,
    ];
    let mut shown: Vec<String> = key_errors
        .iter()
        .flat_map(|error| [error.to_string(), format!("{error:?}")])
        .collect();
    let encode_errors = [
        EncodeError::Algorithm,
        EncodeError::EmptyIssuer,
        EncodeError::EmptyAudience,
        EncodeError::NotUtf8("sub"),
    ];
    shown.extend(
        encode_errors
            .iter()
            .flat_map(|error| [error.to_string(), format!("{error:?}")]),
    );
    for error in [SignError::Digest, SignError::Signature] {
        shown.extend([error.to_string(), format!("{error:?}")]);
    }
    for text in shown {
        for secret in ["secret-marker", "issuer-1", DIR, "wld_", "svc_"] {
            assert!(!text.contains(secret), "{text} shows {secret}");
        }
    }
    assert_eq!(
        EncodeError::NotUtf8("sub").to_string(),
        "claim \"sub\" is not UTF-8"
    );
}
