//! Unit tests of [`super::verify_proof`]: one accepted token per algorithm,
//! signed here with `aws-lc-rs`, and each refusal.

use std::sync::{LazyLock, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::KeySize;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_FIXED_SIGNING,
    ECDSA_P521_SHA512_FIXED_SIGNING, ED25519, EcdsaKeyPair, EcdsaSigningAlgorithm, Ed25519KeyPair,
    KeyPair, RSA_PKCS1_SHA256, RSA_PSS_SHA256, RsaEncoding, RsaKeyPair, UnparsedPublicKey,
};
use serde_json::{Value, json};

use super::*;
use crate::jwk::point::is_ed25519_small_order_encoding;
use crate::jwk::{KNOWN_ALGORITHMS, PublicKey, parse_jwk_set, parse_stored};

const ISSUER: &str = "https://issuer.example/ci";
const AUDIENCE: &str = "https://skyoauth.example";
/// The verification time: 2027-01-15T08:00:00Z.
const NOW: u64 = 1_800_000_000;

static AUDIENCES: LazyLock<Vec<String>> =
    LazyLock::new(|| vec![AUDIENCE.to_owned(), "https://other.example".to_owned()]);

fn now() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(NOW)
}

fn rules() -> ProofRules<'static> {
    ProofRules {
        issuer: ISSUER,
        audiences: &AUDIENCES,
        algorithms: &KNOWN_ALGORITHMS,
        skew: ClockSkew::DEFAULT,
        max_lifetime: MaxProofLifetime::from_seconds(3600).unwrap(),
    }
}

/// A private key of the tests and its validated public JWK.
struct TestKey {
    jwk: PublicJwk,
    signer: Signer,
}

enum Signer {
    Rsa(RsaKeyPair, &'static dyn RsaEncoding),
    Ec(EcdsaKeyPair),
    Ed(Ed25519KeyPair),
}

impl TestKey {
    fn sign(&self, message: &[u8]) -> Vec<u8> {
        match &self.signer {
            Signer::Rsa(pair, encoding) => {
                let mut signature = vec![0; pair.public_modulus_len()];
                pair.sign(*encoding, &SystemRandom::new(), message, &mut signature)
                    .unwrap();
                signature
            }
            Signer::Ec(pair) => pair
                .sign(&SystemRandom::new(), message)
                .unwrap()
                .as_ref()
                .to_vec(),
            Signer::Ed(pair) => pair.sign(message).as_ref().to_vec(),
        }
    }
}

/// The `n` and `e` of a DER `RSAPublicKey` (RFC 8017 appendix A.1.1), as a
/// JWK carries them: big-endian, no leading zero octet.
fn rsa_components(der: &[u8]) -> (Vec<u8>, Vec<u8>) {
    fn length(der: &[u8], at: &mut usize) -> usize {
        let first = der[*at];
        *at += 1;
        if first < 0x80 {
            return usize::from(first);
        }
        let mut length = 0;
        for _ in 0..first & 0x7f {
            length = length << 8 | usize::from(der[*at]);
            *at += 1;
        }
        length
    }
    fn integer(der: &[u8], at: &mut usize) -> Vec<u8> {
        assert_eq!(der[*at], 0x02);
        *at += 1;
        let len = length(der, at);
        let value = &der[*at..*at + len];
        *at += len;
        value
            .iter()
            .skip_while(|&&byte| byte == 0)
            .copied()
            .collect()
    }
    let mut at = 0;
    assert_eq!(der[at], 0x30);
    at += 1;
    length(der, &mut at);
    let n = integer(der, &mut at);
    let e = integer(der, &mut at);
    (n, e)
}

/// The validated JWK of `members`, through the upload parse.
fn parse_key(members: Value) -> PublicJwk {
    parse_jwk_set(&json!({"keys": [members]}), &KNOWN_ALGORITHMS)
        .unwrap()
        .keys()[0]
        .clone()
}

fn ec_key(kid: &str, alg: &'static EcdsaSigningAlgorithm, crv: &str) -> TestKey {
    let pair = EcdsaKeyPair::generate(alg).unwrap();
    let point = pair.public_key().as_ref();
    let len = (point.len() - 1) / 2;
    let jwk = parse_key(json!({
        "kty": "EC", "kid": kid, "crv": crv,
        "x": base64url::encode(&point[1..=len]),
        "y": base64url::encode(&point[1 + len..]),
    }));
    TestKey {
        jwk,
        signer: Signer::Ec(pair),
    }
}

fn generate(alg: Algorithm, kid: &str) -> TestKey {
    match alg {
        Algorithm::Rs256 | Algorithm::Ps256 => {
            let pair = RsaKeyPair::generate(KeySize::Rsa2048).unwrap();
            let (n, e) = rsa_components(pair.public_key().as_ref());
            let jwk = parse_key(json!({
                "kty": "RSA", "kid": kid, "alg": alg.name(),
                "n": base64url::encode(&n), "e": base64url::encode(&e),
            }));
            let encoding: &'static dyn RsaEncoding = if alg == Algorithm::Rs256 {
                &RSA_PKCS1_SHA256
            } else {
                &RSA_PSS_SHA256
            };
            TestKey {
                jwk,
                signer: Signer::Rsa(pair, encoding),
            }
        }
        Algorithm::Es256 => ec_key(kid, &ECDSA_P256_SHA256_FIXED_SIGNING, "P-256"),
        Algorithm::Es384 => ec_key(kid, &ECDSA_P384_SHA384_FIXED_SIGNING, "P-384"),
        Algorithm::Es512 => ec_key(kid, &ECDSA_P521_SHA512_FIXED_SIGNING, "P-521"),
        Algorithm::EdDsa => {
            let pair = Ed25519KeyPair::generate().unwrap();
            let jwk = parse_key(json!({
                "kty": "OKP", "kid": kid, "crv": "Ed25519",
                "x": base64url::encode(pair.public_key().as_ref()),
            }));
            TestKey {
                jwk,
                signer: Signer::Ed(pair),
            }
        }
    }
}

fn kid(alg: Algorithm) -> String {
    format!("k-{}", alg.name().to_ascii_lowercase())
}

/// The key of `alg`, generated once per test binary.
fn key(alg: Algorithm) -> &'static TestKey {
    static KEYS: [OnceLock<TestKey>; 6] = [const { OnceLock::new() }; 6];
    let index = KNOWN_ALGORITHMS.iter().position(|&a| a == alg).unwrap();
    KEYS[index].get_or_init(|| generate(alg, &kid(alg)))
}

/// The JWKs of every algorithm, the selected source's keys.
fn all_keys() -> Vec<&'static PublicJwk> {
    KNOWN_ALGORITHMS.iter().map(|&alg| &key(alg).jwk).collect()
}

fn header(alg: Algorithm) -> String {
    format!(
        r#"{{"alg":"{}","kid":"{}","typ":"JWT"}}"#,
        alg.name(),
        kid(alg)
    )
}

fn claims() -> Value {
    json!({
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": "repo:acme/platform:ref:refs/heads/main",
        "jti": "8d3c2f0e-1b7a-4c55-9e0d-2a6f3b9c1d47",
        "iat": NOW - 10,
        "nbf": NOW - 310,
        "exp": NOW + 290,
        "repository_owner_id": "123456",
        "kubernetes.io": {"namespace": "ci", "pod": {"name": "p", "uid": "u"}},
    })
}

fn with(name: &str, value: Value) -> String {
    let mut claims = claims();
    claims[name] = value;
    claims.to_string()
}

fn without(name: &str) -> String {
    let mut claims = claims();
    claims.as_object_mut().unwrap().remove(name);
    claims.to_string()
}

/// `header` and `payload` as given, signed by `signer`.
fn signed_by(signer: &TestKey, header: &str, payload: &str) -> String {
    let input = format!(
        "{}.{}",
        base64url::encode(header.as_bytes()),
        base64url::encode(payload.as_bytes())
    );
    let signature = signer.sign(input.as_bytes());
    format!("{input}.{}", base64url::encode(&signature))
}

/// `payload` signed by the key of `alg` under its own header.
fn signed(alg: Algorithm, payload: &str) -> String {
    signed_by(key(alg), &header(alg), payload)
}

/// `header` with an ES256 signature.
fn with_header(header: &str) -> String {
    signed_by(key(Algorithm::Es256), header, &claims().to_string())
}

fn verify(token: &str) -> Result<VerifiedProof, JwsError> {
    verify_proof(token, all_keys(), &rules(), now())
}

fn verify_at(token: &str, at: u64) -> Result<VerifiedProof, JwsError> {
    verify_proof(
        token,
        all_keys(),
        &rules(),
        UNIX_EPOCH + Duration::from_secs(at),
    )
}

#[test]
fn accepts_one_token_per_algorithm() {
    for alg in KNOWN_ALGORITHMS {
        let proof = verify(&signed(alg, &claims().to_string()))
            .unwrap_or_else(|err| panic!("{alg}: {err}"));
        assert_eq!(proof.algorithm(), alg);
        assert_eq!(proof.kid().as_str(), kid(alg));
        assert_eq!(proof.thumbprint(), key(alg).jwk.thumbprint());
        assert_eq!(proof.audiences(), [AUDIENCE]);
        assert_eq!(
            proof.subject(),
            Some("repo:acme/platform:ref:refs/heads/main")
        );
        assert_eq!(proof.jti(), Some("8d3c2f0e-1b7a-4c55-9e0d-2a6f3b9c1d47"));
        assert_eq!(
            (proof.issued_at(), proof.not_before(), proof.expires_at()),
            (NOW - 10, Some(NOW - 310), NOW + 290)
        );
        assert_eq!(proof.string_claim("repository_owner_id"), Some("123456"));
        assert_eq!(proof.claims(), claims().as_object().unwrap());
    }
}

#[test]
fn each_signature_verifies_only_with_its_own_algorithm_and_key() {
    // Every key's token, its signature checked under every other key with
    // the header naming that key: the algorithm is the key's or refused.
    for signer in KNOWN_ALGORITHMS {
        for named in KNOWN_ALGORITHMS {
            let token = signed_by(key(signer), &header(named), &claims().to_string());
            let result = verify(&token);
            if signer == named {
                assert!(result.is_ok(), "{signer}");
            } else {
                assert!(
                    matches!(result, Err(JwsError::Signature | JwsError::SignatureLength)),
                    "{signer} as {named}: {result:?}"
                );
            }
        }
    }
}

#[test]
fn accepts_the_optional_forms() {
    let es256 = key(Algorithm::Es256);
    // No typ, the certificate thumbprints, the members in another order.
    let header = format!(
        r#"{{"x5t#S256":"{}","kid":"{}","x5t":"{}","alg":"ES256"}}"#,
        base64url::encode(&[7; 32]),
        kid(Algorithm::Es256),
        base64url::encode(&[9; 20]),
    );
    assert!(verify(&signed_by(es256, &header, &claims().to_string())).is_ok());
    // An array audience, every member the source's; no sub, no jti.
    let payload = with("aud", json!([AUDIENCE, "https://other.example"]));
    let proof = verify(&signed(Algorithm::Es256, &payload)).unwrap();
    assert_eq!(proof.audiences(), [AUDIENCE, "https://other.example"]);
    let mut bare = claims();
    let bare_claims = bare.as_object_mut().unwrap();
    bare_claims.remove("sub");
    bare_claims.remove("jti");
    let proof = verify(&signed(Algorithm::Es256, &bare.to_string())).unwrap();
    assert_eq!((proof.subject(), proof.jti()), (None, None));
    // The same key twice among the candidates (two overlapping versions).
    let token = signed(Algorithm::Es256, &claims().to_string());
    let twice = [&es256.jwk, &es256.jwk];
    assert!(verify_proof(&token, twice, &rules(), now()).is_ok());
}

#[test]
fn refuses_a_token_too_large_before_anything_else() {
    let token = "a".repeat(MAX_TOKEN_BYTES + 1);
    assert_eq!(verify(&token), Err(JwsError::TooLarge(Part::Token)));
    // A padded claim makes an accepted token larger than the limit.
    let padded = with("pad", json!("x".repeat(MAX_TOKEN_BYTES)));
    assert_eq!(
        verify(&signed(Algorithm::Es256, &padded)),
        Err(JwsError::TooLarge(Part::Token))
    );
}

#[test]
fn refuses_parts_over_their_bounds() {
    // Valid JSON padded to exactly a bound and to one octet over it. One
    // octet over is still within the encoded bound, so only the decoded
    // size refuses it.
    let pad = |json: &str, len: usize| format!("{json}{}", " ".repeat(len - json.len()));
    let header = header(Algorithm::Es256);
    let payload = claims().to_string();
    let es256 = key(Algorithm::Es256);
    let at = |header_len, payload_len| {
        verify(&signed_by(
            es256,
            &pad(&header, header_len),
            &pad(&payload, payload_len),
        ))
    };
    assert!(at(MAX_HEADER_BYTES, MAX_PAYLOAD_BYTES).is_ok());
    assert_eq!(
        at(MAX_HEADER_BYTES + 1, MAX_PAYLOAD_BYTES),
        Err(JwsError::TooLarge(Part::Header))
    );
    assert_eq!(
        at(MAX_HEADER_BYTES, MAX_PAYLOAD_BYTES + 1),
        Err(JwsError::TooLarge(Part::Payload))
    );
    // A badly encoded payload is refused as such, not as an unknown key.
    let unknown = signed_by(es256, r#"{"alg":"ES256","kid":"nobody"}"#, &payload);
    assert_eq!(verify(&unknown), Err(JwsError::UnknownKid));
    let parts: Vec<&str> = unknown.split('.').collect();
    assert!(matches!(
        verify(&format!("{}.!.{}", parts[0], parts[2])),
        Err(JwsError::Encoding {
            part: Part::Payload,
            ..
        })
    ));
    // An encoded header longer than any 1 KiB decodes to.
    let long = "A".repeat(encoded_bound(MAX_HEADER_BYTES) + 4);
    assert_eq!(
        verify(&format!("{long}.e30.AA")),
        Err(JwsError::TooLarge(Part::Header))
    );
    // A payload over 8 KiB.
    let payload = with("pad", json!("x".repeat(MAX_PAYLOAD_BYTES)));
    assert_eq!(
        verify(&signed(Algorithm::Es256, &payload)),
        Err(JwsError::TooLarge(Part::Payload))
    );
}

#[test]
fn refuses_what_is_not_three_parts() {
    let token = signed(Algorithm::Es256, &claims().to_string());
    for bad in [
        String::new(),
        "abc".to_owned(),
        token.rsplit_once('.').unwrap().0.to_owned(),
        format!("{token}."),
        format!("{token}.AA"),
        format!("{token}.AA.AA"),
    ] {
        assert_eq!(verify(&bad), Err(JwsError::Malformed), "{bad}");
    }
}

#[test]
fn refuses_noncanonical_base64url_in_each_part() {
    let token = signed(Algorithm::Es256, &claims().to_string());
    let parts: Vec<&str> = token.split('.').collect();
    let join = |h: &str, p: &str, s: &str| format!("{h}.{p}.{s}");
    let cases = [
        (
            join("", parts[1], parts[2]),
            Part::Header,
            Base64urlError::Empty,
        ),
        (
            join(&format!("{}=", parts[0]), parts[1], parts[2]),
            Part::Header,
            Base64urlError::Padding,
        ),
        (
            join(parts[0], &format!("+{}", &parts[1][1..]), parts[2]),
            Part::Payload,
            Base64urlError::Alphabet,
        ),
        (
            join(parts[0], "", parts[2]),
            Part::Payload,
            Base64urlError::Empty,
        ),
        (
            join(parts[0], parts[1], ""),
            Part::Signature,
            Base64urlError::Empty,
        ),
        (
            join(parts[0], parts[1], &format!("{} ", parts[2])),
            Part::Signature,
            Base64urlError::Alphabet,
        ),
        (
            // A P-256 signature is 86 characters; three more make 1 mod 4.
            join(parts[0], parts[1], &format!("{}AAA", parts[2])),
            Part::Signature,
            Base64urlError::Length,
        ),
    ];
    for (bad, part, reason) in cases {
        assert_eq!(
            verify(&bad),
            Err(JwsError::Encoding { part, reason }),
            "{bad}"
        );
    }
    // Nonzero trailing bits: `e30` is `{}`; `e31` is not canonical.
    assert_eq!(
        verify(&format!("e31.{}.{}", parts[1], parts[2])),
        Err(JwsError::Encoding {
            part: Part::Header,
            reason: Base64urlError::TrailingBits
        })
    );
}

#[test]
fn refuses_a_header_that_is_not_strict_json() {
    let kid = kid(Algorithm::Es256);
    let cases = [
        ("{".to_owned(), JwsError::InvalidJson(Part::Header)),
        (
            format!(r#"{{"alg":"ES256","kid":"{kid}"}} x"#),
            JwsError::InvalidJson(Part::Header),
        ),
        // The last `alg` would win in serde_json::Value.
        (
            format!(r#"{{"alg":"none","kid":"{kid}","alg":"ES256"}}"#),
            JwsError::DuplicateMember(Part::Header),
        ),
        (
            format!(r#"{{"alg":"ES256","kid":"{kid}","\u006bid":"other"}}"#),
            JwsError::DuplicateMember(Part::Header),
        ),
        (
            format!(r#"{{"alg":"ES256","kid":"{kid}\u0000"}}"#),
            JwsError::NulCharacter(Part::Header),
        ),
        (
            format!(r#"{{"alg":"ES256","kid":"{kid}","x":[[[[[[[[1]]]]]]]]}}"#),
            JwsError::TooDeep(Part::Header),
        ),
        ("[]".to_owned(), JwsError::NotAnObject(Part::Header)),
        (r#""ES256""#.to_owned(), JwsError::NotAnObject(Part::Header)),
    ];
    for (header, expected) in cases {
        assert_eq!(verify(&with_header(&header)), Err(expected), "{header}");
    }
}

#[test]
fn refuses_a_payload_that_is_not_strict_json_after_its_signature() {
    let cases = [
        ("{".to_owned(), JwsError::InvalidJson(Part::Payload)),
        (
            // The duplicate `iss` would hide the first in serde_json::Value.
            format!(
                r#"{{"iss":"https://evil.example","iss":"{ISSUER}","aud":"{AUDIENCE}","iat":{},"nbf":{},"exp":{}}}"#,
                NOW,
                NOW,
                NOW + 60
            ),
            JwsError::DuplicateMember(Part::Payload),
        ),
        (
            with("kubernetes.io", json!(null)).replacen(
                "\"kubernetes.io\":null",
                r#""kubernetes.io":{"pod":{"name":"a","name":"b"}}"#,
                1,
            ),
            JwsError::DuplicateMember(Part::Payload),
        ),
        (
            with("deep", json!([[[[[[[[1]]]]]]]])),
            JwsError::TooDeep(Part::Payload),
        ),
        (
            with("sub", json!("a\u{0}b")),
            JwsError::NulCharacter(Part::Payload),
        ),
        ("[1]".to_owned(), JwsError::NotAnObject(Part::Payload)),
    ];
    for (payload, expected) in cases {
        assert_eq!(
            verify(&signed(Algorithm::Es256, &payload)),
            Err(expected),
            "{payload}"
        );
    }
    // The same bad payload under a signature that does not verify is a
    // signature refusal: the payload is not parsed first.
    let token = signed(Algorithm::Es256, "{");
    let (input, _) = token.rsplit_once('.').unwrap();
    let forged = format!("{input}.{}", base64url::encode(&[1; 64]));
    assert_eq!(verify(&forged), Err(JwsError::Signature));
}

#[test]
fn refuses_each_key_reference_and_crit_header_member() {
    let kid = kid(Algorithm::Es256);
    // An embedded key the token is signed with: refused before any key
    // is looked at, whatever its value.
    let attacker = generate(Algorithm::Es256, &kid);
    let embedded =
        json!({"kty": "OKP", "crv": "Ed25519", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"});
    for (member, value) in [
        ("jku", json!("https://evil.example/jwks")),
        ("x5u", json!("https://evil.example/cert.pem")),
        ("jwk", embedded),
        ("x5c", json!(["MIIB"])),
        ("crit", json!([])),
        ("crit", json!(["b64"])),
    ] {
        let mut header = json!({"alg": "ES256", "kid": kid});
        header[member] = value;
        let token = signed_by(&attacker, &header.to_string(), &claims().to_string());
        assert_eq!(
            verify(&token),
            Err(JwsError::RefusedHeaderMember(
                REFUSED_HEADER_MEMBERS
                    .into_iter()
                    .find(|m| *m == member)
                    .unwrap()
            )),
            "{member}"
        );
    }
}

#[test]
fn refuses_a_header_member_outside_the_allowlist() {
    let kid = kid(Algorithm::Es256);
    for member in ["cty", "b64", "zip", "enc", "nonce", "Alg", "MARKER_NAME"] {
        let header = json!({"alg": "ES256", "kid": kid, member: "JWT"});
        let result = verify(&with_header(&header.to_string()));
        assert_eq!(result, Err(JwsError::UnexpectedHeaderMember), "{member}");
    }
}

#[test]
fn refuses_missing_or_mistyped_header_members() {
    let kid = kid(Algorithm::Es256);
    let cases = [
        (json!({"kid": kid}), JwsError::MissingHeaderMember("alg")),
        (
            json!({"alg": "ES256"}),
            JwsError::MissingHeaderMember("kid"),
        ),
        (
            json!({"alg": ["ES256"], "kid": kid}),
            JwsError::HeaderMemberType("alg"),
        ),
        (
            json!({"alg": "ES256", "kid": 7}),
            JwsError::HeaderMemberType("kid"),
        ),
        (
            json!({"alg": "ES256", "kid": kid, "typ": null}),
            JwsError::HeaderMemberType("typ"),
        ),
        (
            json!({"alg": "ES256", "kid": kid, "x5t": base64url::encode(&[1; 32])}),
            JwsError::HeaderMemberForm("x5t"),
        ),
        (
            json!({"alg": "ES256", "kid": kid, "x5t#S256": format!("{}=", base64url::encode(&[1; 32]))}),
            JwsError::HeaderMemberForm("x5t#S256"),
        ),
        (
            json!({"alg": "ES256", "kid": kid, "x5t": 1}),
            JwsError::HeaderMemberType("x5t"),
        ),
    ];
    for (header, expected) in cases {
        assert_eq!(
            verify(&with_header(&header.to_string())),
            Err(expected),
            "{header}"
        );
    }
}

#[test]
fn refuses_none_symmetric_and_unknown_algorithms() {
    let kid = kid(Algorithm::Es256);
    let cases = [
        ("none", JwsError::AlgorithmNone),
        ("HS256", JwsError::SymmetricAlgorithm),
        ("HS512", JwsError::SymmetricAlgorithm),
        ("None", JwsError::UnsupportedAlgorithm),
        ("es256", JwsError::UnsupportedAlgorithm),
        ("RS512", JwsError::UnsupportedAlgorithm),
        ("Ed25519", JwsError::UnsupportedAlgorithm),
        ("ML-DSA-65", JwsError::UnsupportedAlgorithm),
        ("", JwsError::UnsupportedAlgorithm),
    ];
    for (alg, expected) in cases {
        let header = json!({"alg": alg, "kid": kid});
        assert_eq!(
            verify(&with_header(&header.to_string())),
            Err(expected),
            "{alg}"
        );
    }
    // `alg: none` with an empty signature, the classic forgery, is refused
    // at the shape check, before its header is read.
    let header = base64url::encode(json!({"alg": "none", "kid": kid}).to_string().as_bytes());
    let payload = base64url::encode(claims().to_string().as_bytes());
    assert_eq!(
        verify(&format!("{header}.{payload}.")),
        Err(JwsError::Encoding {
            part: Part::Signature,
            reason: Base64urlError::Empty,
        })
    );
}

#[test]
fn refuses_an_algorithm_outside_the_sources_list() {
    let token = signed(Algorithm::Es256, &claims().to_string());
    let only = [Algorithm::Es384, Algorithm::EdDsa];
    let rules = ProofRules {
        algorithms: &only,
        ..rules()
    };
    assert_eq!(
        verify_proof(&token, all_keys(), &rules, now()),
        Err(JwsError::AlgorithmNotAllowed(Algorithm::Es256))
    );
    let rules = ProofRules {
        algorithms: &[],
        ..rules
    };
    assert_eq!(
        verify_proof(&token, all_keys(), &rules, now()),
        Err(JwsError::AlgorithmNotAllowed(Algorithm::Es256))
    );
}

#[test]
fn refuses_a_typ_other_than_jwt() {
    let kid = kid(Algorithm::Es256);
    for typ in [
        "at+jwt",
        "jwt",
        "JWS",
        "application/jwt",
        "skyoauth-access+jwt",
        "skyoauth-internal+jwt",
        "",
    ] {
        let header = json!({"alg": "ES256", "kid": kid, "typ": typ});
        assert_eq!(
            verify(&with_header(&header.to_string())),
            Err(JwsError::Type),
            "{typ}"
        );
    }
}

#[test]
fn an_unknown_kid_refuses_and_changes_no_trust() {
    let es256 = key(Algorithm::Es256);
    for other in ["K-ES256", "k-es256 ", "k-es2560", "", "SECRET_KID_MARKER"] {
        let header = json!({"alg": "ES256", "kid": other});
        let token = signed_by(es256, &header.to_string(), &claims().to_string());
        let result = verify(&token);
        assert_eq!(result, Err(JwsError::UnknownKid), "{other}");
    }
    // No candidate key at all.
    let token = signed(Algorithm::Es256, &claims().to_string());
    assert_eq!(
        verify_proof(&token, [] as [&PublicJwk; 0], &rules(), now()),
        Err(JwsError::UnknownKid)
    );
    // The right key in another source's set is never searched for: only
    // the candidates passed count.
    let others = [&key(Algorithm::Es384).jwk, &key(Algorithm::EdDsa).jwk];
    assert_eq!(
        verify_proof(&token, others, &rules(), now()),
        Err(JwsError::UnknownKid)
    );
}

#[test]
fn one_key_under_two_algorithms_is_a_conflicting_kid() {
    // The same RSA material, so the same thumbprint, as `RS256` and `PS256`.
    let rsa = key(Algorithm::Rs256);
    let PublicKey::Rsa { n, e } = rsa.jwk.key() else {
        panic!("an RSA key")
    };
    let as_ps256 = parse_key(json!({"kty": "RSA", "alg": "PS256",
        "kid": kid(Algorithm::Rs256), "n": base64url::encode(n), "e": base64url::encode(e)}));
    assert_eq!(rsa.jwk.thumbprint(), as_ps256.thumbprint());
    let token = signed(Algorithm::Rs256, &claims().to_string());
    for keys in [[&rsa.jwk, &as_ps256], [&as_ps256, &rsa.jwk]] {
        assert_eq!(
            verify_proof(&token, keys, &rules(), now()),
            Err(JwsError::ConflictingKid)
        );
    }
}

#[test]
fn a_conflicting_kid_refuses_whichever_key_signed() {
    let es256 = key(Algorithm::Es256);
    let other = generate(Algorithm::Es256, &kid(Algorithm::Es256));
    for signer in [es256, &other] {
        let token = signed_by(signer, &header(Algorithm::Es256), &claims().to_string());
        for keys in [[&es256.jwk, &other.jwk], [&other.jwk, &es256.jwk]] {
            assert_eq!(
                verify_proof(&token, keys, &rules(), now()),
                Err(JwsError::ConflictingKid)
            );
        }
    }
}

#[test]
fn refuses_an_alg_that_is_not_the_keys() {
    // ES384 named for the P-256 key, RS256 for the PS256 key (both RSA),
    // EdDSA for an ECDSA key: each header algorithm is allowed and known.
    for (alg, keyed) in [
        (Algorithm::Es384, Algorithm::Es256),
        (Algorithm::Rs256, Algorithm::Ps256),
        (Algorithm::Ps256, Algorithm::Rs256),
        (Algorithm::EdDsa, Algorithm::Es256),
        (Algorithm::Es256, Algorithm::EdDsa),
    ] {
        let header = json!({"alg": alg.name(), "kid": kid(keyed)});
        let token = signed_by(key(keyed), &header.to_string(), &claims().to_string());
        assert_eq!(
            verify(&token),
            Err(JwsError::AlgorithmKeyMismatch(alg)),
            "{alg} for {keyed}"
        );
    }
}

#[test]
fn refuses_a_signature_of_the_wrong_length() {
    for alg in KNOWN_ALGORITHMS {
        let token = signed(alg, &claims().to_string());
        let (input, signature) = token.rsplit_once('.').unwrap();
        let mut octets = base64url::decode(signature).unwrap();
        octets.pop();
        let short = format!("{input}.{}", base64url::encode(&octets));
        assert_eq!(verify(&short), Err(JwsError::SignatureLength), "{alg}");
        octets.extend([0, 0]);
        let long = format!("{input}.{}", base64url::encode(&octets));
        assert_eq!(verify(&long), Err(JwsError::SignatureLength), "{alg}");
    }
}

#[test]
fn refuses_a_signature_that_does_not_verify() {
    for alg in KNOWN_ALGORITHMS {
        let token = signed(alg, &claims().to_string());
        let (input, signature) = token.rsplit_once('.').unwrap();
        // A changed claim under the original signature.
        let (encoded_header, _) = input.split_once('.').unwrap();
        let payload = base64url::encode(with("sub", json!("repo:evil/x")).as_bytes());
        assert_eq!(
            verify(&format!("{encoded_header}.{payload}.{signature}")),
            Err(JwsError::Signature),
            "{alg}"
        );
        // A flipped signature bit.
        let mut octets = base64url::decode(signature).unwrap();
        let middle = octets.len() / 2;
        octets[middle] ^= 1;
        let flipped = format!("{input}.{}", base64url::encode(&octets));
        assert_eq!(verify(&flipped), Err(JwsError::Signature), "{alg}");
        // A fake key: another key of the algorithm under the same kid.
        let fake = generate(alg, &kid(alg));
        let forged = signed_by(&fake, &header(alg), &claims().to_string());
        assert_eq!(verify(&forged), Err(JwsError::Signature), "{alg}");
    }
}

#[test]
fn refuses_an_ed25519_signature_with_a_small_order_r() {
    // The identity (y = 1) and the point of order 2 (y = p - 1).
    let identity: Vec<u8> = std::iter::once(1).chain([0; 31]).collect();
    let mut order_two = vec![0xec];
    order_two.extend([0xff; 30]);
    order_two.push(0x7f);
    assert!(is_ed25519_small_order_encoding(&identity));
    assert!(is_ed25519_small_order_encoding(&order_two));
    // With the sign bit set, `y` is still of a small-order point.
    let mut signed_identity = identity.clone();
    signed_identity[31] |= 0x80;
    assert!(is_ed25519_small_order_encoding(&signed_identity));
    // A noncanonical `y` (`p + 1`) is not decoded as one.
    let mut p_plus_one = vec![0xee];
    p_plus_one.extend([0xff; 30]);
    p_plus_one.push(0x7f);
    assert!(!is_ed25519_small_order_encoding(&p_plus_one));
    // An honest signature's `R` is not of small order.
    let token = signed(Algorithm::EdDsa, &claims().to_string());
    let (input, signature) = token.rsplit_once('.').unwrap();
    let mut octets = base64url::decode(signature).unwrap();
    assert!(!is_ed25519_small_order_encoding(&octets[..32]));
    octets[..32].copy_from_slice(&identity);
    let forged = format!("{input}.{}", base64url::encode(&octets));
    assert_eq!(verify(&forged), Err(JwsError::Signature));

    // A signature `aws-lc-rs` alone accepts, so only the `R` rule refuses
    // it: made offline with the private scalar `a` of this key, `R` the
    // identity and `S = SHA-512(R || A || M) a mod L`.
    let x = "6kpsY-KcUgq-9VB7Ey7F-ZVHdq6-vnuSQh7qaRRG0iw";
    let token = "eyJhbGciOiJFZERTQSIsImtpZCI6IndlYWstciJ9.\
        eyJpc3MiOiJodHRwczovL2lzc3Vlci5leGFtcGxlL2NpIiwiYXVkIjoiaHR0cHM6Ly9za3lvYXV0aC5leGFtcGxl\
        IiwiaWF0IjoxODAwMDAwMDAwLCJleHAiOjE4MDAwMDAzMDB9.\
        AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB3yHcyV7Vk5tfby6IjTkNzD5SMelAlRQ4jjdp662EuAg";
    let jwk = parse_key(json!({"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA",
        "kid": "weak-r", "x": x}));
    let (input, signature) = token.rsplit_once('.').unwrap();
    assert!(provider_accepts(x, input, signature));
    assert_eq!(
        verify_proof(token, [&jwk], &rules(), now()),
        Err(JwsError::Signature)
    );
}

/// What `aws-lc-rs` itself says of an Ed25519 signature.
fn provider_accepts(x: &str, input: &str, signature: &str) -> bool {
    UnparsedPublicKey::new(&ED25519, base64url::decode(x).unwrap())
        .verify(input.as_bytes(), &base64url::decode(signature).unwrap())
        .is_ok()
}

#[test]
fn refuses_a_weak_ed25519_key_that_skipped_the_point_checks() {
    // The identity (y = 1), and the same y written as p + 1.
    let identity: Vec<u8> = std::iter::once(1).chain([0; 31]).collect();
    let mut p_plus_one = vec![0xee];
    p_plus_one.extend([0xff; 30]);
    p_plus_one.push(0x7f);
    // Under the identity key `S B = R` for every message: `R = B`, `S = 1`
    // signs anything.
    let mut base_point = vec![0x58];
    base_point.extend([0x66; 31]);
    let signature: Vec<u8> = base_point
        .into_iter()
        .chain(std::iter::once(1))
        .chain([0; 31])
        .collect();
    let signature = base64url::encode(&signature);
    let input = format!(
        "{}.{}",
        base64url::encode(header(Algorithm::EdDsa).as_bytes()),
        base64url::encode(claims().to_string().as_bytes())
    );
    let token = format!("{input}.{signature}");
    assert!(provider_accepts(
        &base64url::encode(&identity),
        &input,
        &signature
    ));
    for x in [identity, p_plus_one] {
        let set = json!({"keys": [{"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA",
            "kid": kid(Algorithm::EdDsa), "x": base64url::encode(&x)}]});
        let stored = parse_stored(set.to_string()).unwrap();
        assert_eq!(
            verify_proof(&token, stored.keys(), &rules(), now()),
            Err(JwsError::Signature)
        );
    }
}

#[test]
fn refuses_missing_and_mistyped_claims() {
    // `nbf` alone may be missing.
    let no_nbf = verify(&signed(Algorithm::Es256, &without("nbf"))).unwrap();
    assert_eq!(no_nbf.not_before(), None);
    for name in ["iss", "aud", "exp", "iat"] {
        assert_eq!(
            verify(&signed(Algorithm::Es256, &without(name))),
            Err(JwsError::MissingClaim(name)),
            "{name}"
        );
    }
    let cases = [
        ("iss", json!(7), JwsError::ClaimType("iss")),
        ("iss", json!([ISSUER]), JwsError::ClaimType("iss")),
        ("aud", json!(7), JwsError::ClaimType("aud")),
        ("aud", json!({"a": AUDIENCE}), JwsError::ClaimType("aud")),
        ("aud", json!([AUDIENCE, 7]), JwsError::ClaimType("aud")),
        ("aud", json!([]), JwsError::ClaimValue("aud")),
        (
            "aud",
            json!([AUDIENCE, AUDIENCE]),
            JwsError::ClaimValue("aud"),
        ),
        ("sub", json!(7), JwsError::ClaimType("sub")),
        ("sub", json!(""), JwsError::ClaimValue("sub")),
        ("jti", json!(7), JwsError::ClaimType("jti")),
        ("jti", json!(null), JwsError::ClaimType("jti")),
        ("jti", json!(""), JwsError::ClaimValue("jti")),
        ("exp", json!("1800000290"), JwsError::ClaimType("exp")),
        ("exp", json!(1_800_000_290.5), JwsError::ClaimType("exp")),
        ("nbf", json!(-1), JwsError::ClaimType("nbf")),
        ("iat", json!(true), JwsError::ClaimType("iat")),
        (
            "exp",
            json!(MAX_NUMERIC_DATE + 1),
            JwsError::ClaimValue("exp"),
        ),
    ];
    for (name, value, expected) in cases {
        let payload = with(name, value.clone());
        assert_eq!(
            verify(&signed(Algorithm::Es256, &payload)),
            Err(expected),
            "{name}: {value}"
        );
    }
    // An integer written with an exponent or a fraction is a float to the
    // parser, and refused.
    for exp in ["1.80000029e9", "1800000290.0"] {
        let payload = with("exp", json!(0)).replacen("\"exp\":0", &format!("\"exp\":{exp}"), 1);
        assert_eq!(
            verify(&signed(Algorithm::Es256, &payload)),
            Err(JwsError::ClaimType("exp")),
            "{exp}"
        );
    }
}

#[test]
fn refuses_another_issuer_exactly() {
    for issuer in [
        "https://issuer.example/ci/",
        "https://issuer.example/CI",
        "https://issuer.example",
        "",
    ] {
        assert_eq!(
            verify(&signed(Algorithm::Es256, &with("iss", json!(issuer)))),
            Err(JwsError::Issuer),
            "{issuer}"
        );
    }
}

#[test]
fn refuses_an_audience_that_is_not_the_sources() {
    for aud in [
        json!("https://skyoauth.example/"),
        json!("https://evil.example"),
        json!([AUDIENCE, "https://evil.example"]),
        json!(["https://evil.example"]),
    ] {
        assert_eq!(
            verify(&signed(Algorithm::Es256, &with("aud", aud.clone()))),
            Err(JwsError::Audience),
            "{aud}"
        );
    }
    // An empty audience list accepts nothing.
    let token = signed(Algorithm::Es256, &claims().to_string());
    let rules = ProofRules {
        audiences: &[],
        ..rules()
    };
    assert_eq!(
        verify_proof(&token, all_keys(), &rules, now()),
        Err(JwsError::Audience)
    );
}

/// The claims with these times.
fn timed(iat: u64, nbf: u64, exp: u64) -> String {
    let mut claims = claims();
    claims["iat"] = json!(iat);
    claims["nbf"] = json!(nbf);
    claims["exp"] = json!(exp);
    claims.to_string()
}

#[test]
fn refuses_an_empty_or_overlong_lifetime() {
    let es256 = |payload: &str| verify(&signed(Algorithm::Es256, payload));
    assert_eq!(
        es256(&timed(NOW, NOW - 1, NOW)),
        Err(JwsError::EmptyLifetime)
    );
    assert_eq!(
        es256(&timed(NOW, NOW + 10, NOW - 5)),
        Err(JwsError::EmptyLifetime)
    );
    assert_eq!(
        es256(&timed(NOW - 10, NOW + 30, NOW + 30)),
        Err(JwsError::EmptyLifetime)
    );
    // Exactly the maximum lifetime is accepted; one second more is not.
    assert!(es256(&timed(NOW - 100, NOW - 100, NOW + 3500)).is_ok());
    assert_eq!(
        es256(&timed(NOW - 100, NOW - 100, NOW + 3501)),
        Err(JwsError::LifetimeTooLong)
    );
    // `nbf` before `iat` (as GitHub sets it) and after it are both fine.
    assert!(es256(&timed(NOW, NOW - 600, NOW + 300)).is_ok());
    assert!(es256(&timed(NOW - 60, NOW, NOW + 300)).is_ok());
}

#[test]
fn applies_the_skew_at_each_time_bound() {
    let token = signed(Algorithm::Es256, &timed(NOW - 100, NOW - 100, NOW + 200));
    let skew = ClockSkew::DEFAULT.seconds();
    // `exp` is exclusive, widened by the skew.
    assert!(verify_at(&token, NOW + 200 + skew - 1).is_ok());
    assert_eq!(verify_at(&token, NOW + 200 + skew), Err(JwsError::Expired));
    // A fraction of a second before the bound is still before it.
    let just_before = UNIX_EPOCH + Duration::from_secs(NOW + 200 + skew) - Duration::from_nanos(1);
    assert!(verify_proof(&token, all_keys(), &rules(), just_before).is_ok());
    // `nbf` and `iat` are inclusive, narrowed by the skew.
    let future = signed(Algorithm::Es256, &timed(NOW, NOW + 50, NOW + 300));
    assert!(verify_at(&future, NOW + 50 - skew).is_ok());
    assert_eq!(
        verify_at(&future, NOW + 50 - skew - 1),
        Err(JwsError::NotYetValid)
    );
    let issued_later = signed(Algorithm::Es256, &timed(NOW + 50, NOW, NOW + 300));
    assert!(verify_at(&issued_later, NOW + 50 - skew).is_ok());
    assert_eq!(
        verify_at(&issued_later, NOW + 50 - skew - 1),
        Err(JwsError::IssuedInFuture)
    );
    // A smaller configured skew narrows the window.
    let rules = ProofRules {
        skew: ClockSkew::from_seconds(1).unwrap(),
        ..rules()
    };
    let at = |seconds| UNIX_EPOCH + Duration::from_secs(seconds);
    assert!(verify_proof(&token, all_keys(), &rules, at(NOW + 200)).is_ok());
    assert_eq!(
        verify_proof(&token, all_keys(), &rules, at(NOW + 201)),
        Err(JwsError::Expired)
    );
}

#[test]
fn refuses_a_time_before_the_epoch() {
    let token = signed(Algorithm::Es256, &claims().to_string());
    let before = UNIX_EPOCH - Duration::from_secs(1);
    assert_eq!(
        verify_proof(&token, all_keys(), &rules(), before),
        Err(JwsError::Clock)
    );
}

#[test]
fn bounds_the_rules() {
    assert_eq!(ClockSkew::default(), ClockSkew::DEFAULT);
    assert_eq!(ClockSkew::DEFAULT.seconds(), 60);
    assert_eq!(ClockSkew::from_seconds(120).unwrap().seconds(), 120);
    assert_eq!(ClockSkew::from_seconds(0), Err(RulesError::Skew));
    assert_eq!(ClockSkew::from_seconds(121), Err(RulesError::Skew));
    assert_eq!(MaxProofLifetime::from_seconds(1).unwrap().seconds(), 1);
    assert_eq!(
        MaxProofLifetime::from_seconds(86_400).unwrap().seconds(),
        86_400
    );
    assert_eq!(MaxProofLifetime::from_seconds(0), Err(RulesError::Lifetime));
    assert_eq!(
        MaxProofLifetime::from_seconds(86_401),
        Err(RulesError::Lifetime)
    );
}

#[test]
fn errors_and_debug_name_no_token_content() {
    const MARKER: &str = "TOKEN_TEXT_MARKER";
    let es256 = key(Algorithm::Es256);
    let mut tokens = vec![
        signed_by(
            es256,
            &json!({"alg": "ES256", "kid": MARKER}).to_string(),
            &claims().to_string(),
        ),
        signed_by(
            es256,
            &json!({"alg": "ES256", "kid": kid(Algorithm::Es256), MARKER: 1}).to_string(),
            &claims().to_string(),
        ),
        signed_by(
            es256,
            &json!({"alg": MARKER, "kid": kid(Algorithm::Es256)}).to_string(),
            &claims().to_string(),
        ),
        signed_by(
            es256,
            &json!({"alg": "ES256", "kid": kid(Algorithm::Es256), "typ": MARKER}).to_string(),
            &claims().to_string(),
        ),
        format!("{{\"{MARKER}\":1"),
    ];
    for (name, value) in [
        ("iss", json!(MARKER)),
        ("aud", json!(MARKER)),
        ("sub", json!({MARKER: 1})),
        ("exp", json!(MARKER)),
    ] {
        tokens.push(signed(Algorithm::Es256, &with(name, value)));
    }
    for token in tokens {
        let err = verify(&token).unwrap_err();
        for text in [err.to_string(), format!("{err:?}")] {
            assert!(!text.contains(MARKER), "{text}");
        }
    }
    let proof = verify(&signed(Algorithm::Es256, &with("sub", json!(MARKER)))).unwrap();
    let debug = format!("{proof:?}");
    assert!(!debug.contains(MARKER), "{debug}");
    assert!(!debug.contains(ISSUER), "{debug}");
    // The times are claims too.
    let times = [
        Some(proof.issued_at()),
        proof.not_before(),
        Some(proof.expires_at()),
    ];
    for time in times.into_iter().flatten() {
        assert!(!debug.contains(&time.to_string()), "{debug}");
    }
}
