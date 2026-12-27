//! A scan of bytes for secrets in the encodings a leak would take: raw,
//! lowercase and uppercase hexadecimal, and base64 (RFC 4648 sections 4
//! and 5: standard and URL-safe, padded and not). Shared by A64's tests:
//! `cli::a64` of the `operator` target (the request bytes the operator
//! sends) and `secrets` of the `recovery_offline` target (`#[path]`: the
//! dumped database, the chain's artifacts and the served binary's log);
//! also declared by the `pg` target of `skyoauth-scenarios` (`#[path]`, as
//! `harness::secret_scan`), for its tests of what a log or an answer may
//! hold.
//!
//! The secrets a scan looks for come from the constructors below, each a
//! list of (name, bytes): an Ed25519 seed and its PKCS #8 DER
//! ([`seed_and_pkcs8`]), a P-256 private scalar and its PKCS #8 DER
//! ([`p256_scalar_and_pkcs8`]), a compact JWS and its signature
//! ([`compact_jws`]) and the private members of a JWK
//! ([`jwk_private_members`]). The tests at the end pin each to published
//! vectors or to bytes computed outside this file, so a wrong constructor
//! fails here, not as a scan that finds nothing.

const STANDARD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const URL_SAFE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// The DER of an Ed25519 PKCS #8 private key before its 32-byte seed
/// (RFC 8410 sections 7 and 10.3).
const ED25519_PKCS8_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

/// The secrets of the Ed25519 key `name` with the seed `seed`: the seed,
/// and its PKCS #8 DER. The DER's base64, a PEM section's body, does not
/// hold the seed's base64: the seed is at byte 16, not at a multiple of 3.
pub fn seed_and_pkcs8(name: &str, seed: &[u8]) -> [(String, Vec<u8>); 2] {
    let der = [&ED25519_PKCS8_PREFIX[..], seed].concat();
    [
        (name.to_owned(), seed.to_vec()),
        (format!("{name} PKCS#8"), der),
    ]
}

/// The DER of a P-256 PKCS #8 private key before its 32-byte scalar: a
/// `OneAsymmetricKey` of version 0 (RFC 5958 section 2), the algorithm
/// `id-ecPublicKey` with the curve `secp256r1` (RFC 5480 section 2.1.1),
/// and an `ECPrivateKey` of version 1 (RFC 5915 section 3) without its
/// curve and with its `[1] publicKey`: the form OpenSSL, ring and
/// aws-lc-rs write.
const P256_PKCS8_PREFIX: [u8; 36] = [
    0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02,
    0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x04, 0x6d, 0x30, 0x6b, 0x02,
    0x01, 0x01, 0x04, 0x20,
];

/// The DER between [`P256_PKCS8_PREFIX`]'s scalar and the uncompressed
/// public point: the `[1] publicKey`, a BIT STRING of 66 octets with no
/// unused bits.
const P256_PKCS8_PUBLIC: [u8; 5] = [0xa1, 0x44, 0x03, 0x42, 0x00];

/// The secrets of the P-256 key `name` with the private scalar `scalar`
/// and the uncompressed public point `public` (`0x04`, then x and y; SEC 1
/// section 2.3.3): the scalar, and its PKCS #8 DER in the form of
/// [`P256_PKCS8_PREFIX`]. The DER's base64, a PEM section's body, does
/// not hold the scalar's base64: the scalar's last two octets share a
/// base64 group with the `[1]` after them. A DER of another form (with the
/// curve in the `ECPrivateKey`, or without the public key) is found by its
/// scalar raw and in hexadecimal only.
pub fn p256_scalar_and_pkcs8(
    name: &str,
    scalar: &[u8; 32],
    public: &[u8; 65],
) -> [(String, Vec<u8>); 2] {
    assert_eq!(public[0], 0x04, "{name}: not an uncompressed point");
    let der = [&P256_PKCS8_PREFIX[..], scalar, &P256_PKCS8_PUBLIC, public].concat();
    [
        (name.to_owned(), scalar.to_vec()),
        (format!("{name} PKCS#8"), der),
    ]
}

/// The secrets of the compact JWS `token` (RFC 7515 section 7.1) named
/// `name`: the whole token, and its signature, the third segment decoded.
/// The signature's unpadded base64url is that segment, so text that keeps
/// the signature but drops the header and payload is found too. Panics
/// unless `token` is three segments of unpadded base64url, the last not
/// empty, each as RFC 7515 section 2 encodes (no stray bits).
pub fn compact_jws(name: &str, token: &str) -> [(String, Vec<u8>); 2] {
    let segments: Vec<&str> = token.split('.').collect();
    assert_eq!(segments.len(), 3, "{name}: not a compact JWS");
    let decoded: Vec<Vec<u8>> = (segments.iter())
        .map(|segment| decode_base64url(name, segment))
        .collect();
    assert!(!decoded[2].is_empty(), "{name}: an unsigned JWS");
    [
        (name.to_owned(), token.as_bytes().to_vec()),
        (format!("{name} signature"), decoded[2].clone()),
    ]
}

/// The private members of a JWK, in this order: `d`, `p`, `q`, `dp`,
/// `dq` and `qi` of an EC or RSA key (RFC 7518 sections 6.2.2 and 6.3.2)
/// or `d` of an OKP key (RFC 8037 section 2), `k` of an `oct` key (RFC 7518
/// section 6.4.1), and `r`, `d` and `t` of each `oth` entry (RFC 7518
/// section 6.3.2.7).
const JWK_PRIVATE: [&str; 7] = ["d", "p", "q", "dp", "dq", "qi", "k"];

/// The secrets of the JWK `jwk` named `name`: each private member it has
/// ([`JWK_PRIVATE`] and `oth`), decoded, named "<name> <member>" (an
/// `oth` entry's "<name> oth[<i>].<member>"). The members are found raw,
/// in hexadecimal and in each base64, the member's own text included.
/// Panics if `jwk` has none, or one that is not unpadded base64url.
pub fn jwk_private_members(name: &str, jwk: &serde_json::Value) -> Vec<(String, Vec<u8>)> {
    let member = |label: String, value: &serde_json::Value| {
        let text = (value.as_str()).unwrap_or_else(|| panic!("{label}: not a string: {value}"));
        let bytes = decode_base64url(&label, text);
        (label, bytes)
    };
    let mut secrets: Vec<(String, Vec<u8>)> = (JWK_PRIVATE.iter())
        .filter_map(|m| jwk.get(m).map(|value| member(format!("{name} {m}"), value)))
        .collect();
    if let Some(oth) = jwk.get("oth") {
        let entries = (oth.as_array()).unwrap_or_else(|| panic!("{name} oth: not an array"));
        for (i, entry) in entries.iter().enumerate() {
            for m in ["r", "d", "t"] {
                if let Some(value) = entry.get(m) {
                    secrets.push(member(format!("{name} oth[{i}].{m}"), value));
                }
            }
        }
    }
    assert!(!secrets.is_empty(), "{name}: no private member in {jwk}");
    secrets
}

/// `bytes` in base64 with `alphabet`, padded with `=` when `pad`.
fn base64(bytes: &[u8], alphabet: &[u8; 64], pad: bool) -> String {
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n =
            (chunk.iter().enumerate()).fold(0u32, |n, (i, b)| n | u32::from(*b) << (16 - 8 * i));
        for i in 0..=chunk.len() {
            out.push(char::from(alphabet[(n >> (18 - 6 * i) & 63) as usize]));
        }
        if pad {
            out.push_str(&"=="[..3 - chunk.len()]);
        }
    }
    out
}

/// Standard base64, padded or not (a PEM section's body), decoded;
/// characters of no alphabet (line breaks) are skipped.
pub fn decode_base64(text: &str) -> Vec<u8> {
    decode(text, STANDARD)
}

/// `text`, unpadded base64url (RFC 7515 section 2), decoded; panics,
/// naming `name`, unless `text` is exactly the encoding of what it decodes
/// to: no character of another alphabet, no padding and no stray bits.
fn decode_base64url(name: &str, text: &str) -> Vec<u8> {
    let bytes = decode(text, URL_SAFE);
    assert_eq!(
        base64(&bytes, URL_SAFE, false),
        text,
        "{name}: not unpadded base64url"
    );
    bytes
}

/// Base64 in `alphabet`, decoded; characters of no alphabet are skipped.
fn decode(text: &str, alphabet: &[u8; 64]) -> Vec<u8> {
    let values: Vec<u32> = (text.bytes())
        .filter_map(|c| alphabet.iter().position(|a| *a == c))
        .map(|v| u32::try_from(v).unwrap())
        .collect();
    let mut out = Vec::new();
    for chunk in values.chunks(4) {
        let n = (chunk.iter().enumerate()).fold(0u32, |n, (i, v)| n | v << (18 - 6 * i));
        for i in 0..chunk.len() - 1 {
            out.push(u8::try_from(n >> (16 - 8 * i) & 0xff).unwrap());
        }
    }
    out
}

/// Each encoding of `secret` the scan looks for: (its name, its bytes).
pub fn encodings(secret: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
    let hex: String = secret.iter().map(|b| format!("{b:02x}")).collect();
    vec![
        ("raw", secret.to_vec()),
        ("lowercase hex", hex.clone().into_bytes()),
        ("uppercase hex", hex.to_uppercase().into_bytes()),
        ("base64", base64(secret, STANDARD, true).into_bytes()),
        (
            "unpadded base64",
            base64(secret, STANDARD, false).into_bytes(),
        ),
        ("base64url", base64(secret, URL_SAFE, true).into_bytes()),
        (
            "unpadded base64url",
            base64(secret, URL_SAFE, false).into_bytes(),
        ),
    ]
}

/// Whether `haystack` holds `needle`.
pub fn holds(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// Which of `secrets` (name, bytes) `bytes` holds, in which encoding:
/// "<name> as <encoding>" each.
pub fn found(bytes: &[u8], secrets: &[(String, Vec<u8>)]) -> Vec<String> {
    let mut found = Vec::new();
    for (name, secret) in secrets {
        for (encoding, needle) in encodings(secret) {
            if holds(bytes, &needle) {
                found.push(format!("{name} as {encoding}"));
            }
        }
    }
    found
}

// The encodings are RFC 4648's (its section 10 vectors), so a wrong
// encoder fails here, not as a scan that finds nothing; the decoder
// inverts the encoder.
#[test]
fn the_scans_encodings_are_rfc_4648s() {
    for (input, standard) in [
        ("", ""),
        ("f", "Zg=="),
        ("fo", "Zm8="),
        ("foo", "Zm9v"),
        ("foob", "Zm9vYg=="),
        ("fooba", "Zm9vYmE="),
        ("foobar", "Zm9vYmFy"),
    ] {
        assert_eq!(base64(input.as_bytes(), STANDARD, true), standard);
        let unpadded = standard.trim_end_matches('=');
        assert_eq!(base64(input.as_bytes(), STANDARD, false), unpadded);
        assert_eq!(decode_base64(standard), input.as_bytes());
        assert_eq!(decode_base64(unpadded), input.as_bytes());
    }
    assert_eq!(base64(&[0xfb, 0xff], STANDARD, true), "+/8=");
    assert_eq!(base64(&[0xfb, 0xff], URL_SAFE, false), "-_8");
    let all: Vec<u8> = (0..=255).collect();
    assert_eq!(decode_base64(&base64(&all, STANDARD, true)), all);
}

/// The bytes of `text`, lowercase hexadecimal, for the tests below.
fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

/// Whether `f` panics.
fn panics(f: impl FnOnce() + std::panic::UnwindSafe) -> bool {
    std::panic::catch_unwind(f).is_err()
}

// RFC 8410 section 10.3's example: the PKCS #8 of an Ed25519 seed. Its
// PEM body holds the DER's base64, not the seed's.
#[test]
fn an_ed25519_seeds_pkcs8_is_rfc_8410s() {
    let pem = "MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC";
    let seed = unhex("d4ee72dbf913584ad5b6d8f1f769f8ad3afe7c28cbf1d4fbe097a88f44755842");
    let secrets = seed_and_pkcs8("k", &seed);
    assert_eq!(secrets[0], ("k".to_owned(), seed));
    assert_eq!(secrets[1], ("k PKCS#8".to_owned(), decode_base64(pem)));
    assert_eq!(
        found(pem.as_bytes(), &secrets),
        ["k PKCS#8 as base64", "k PKCS#8 as unpadded base64"]
    );
}

// RFC 7517 appendix A.2's P-256 key: its scalar (the decoded `d`) and its
// public point (appendix A.1's `x` and `y`). The DER is OpenSSL's PKCS #8
// of that key (Python's `cryptography`, `private_bytes(DER, PKCS8)`),
// which also derived the point from the scalar. Its PEM body holds the
// DER's base64, not the scalar's.
#[test]
fn a_p256_scalars_pkcs8_is_openssls() {
    let scalar = unhex("f3bd0c07a81fb932781ed52752f60cc89a6be5e51934fe01938ddb55d8f77801");
    let public = unhex(
        &[
            "0430a0424cd21c2944838a2d75c92b37e76ea20d9f00893a3b4eee8a3c0aafec3e",
            "e04b65e92456d9888b52b379bdfbd51ee869ef1f0fc65b6659695b6cce081723",
        ]
        .concat(),
    );
    let der = unhex(
        &[
            "308187020100301306072a8648ce3d020106082a8648ce3d030107046d306b02",
            "01010420f3bd0c07a81fb932781ed52752f60cc89a6be5e51934fe01938ddb55",
            "d8f77801a1440342000430a0424cd21c2944838a2d75c92b37e76ea20d9f0089",
            "3a3b4eee8a3c0aafec3ee04b65e92456d9888b52b379bdfbd51ee869ef1f0fc6",
            "5b6659695b6cce081723",
        ]
        .concat(),
    );
    let secrets = p256_scalar_and_pkcs8(
        "k",
        &scalar.clone().try_into().unwrap(),
        &public.clone().try_into().unwrap(),
    );
    assert_eq!(secrets[0], ("k".to_owned(), scalar));
    assert_eq!(secrets[1], ("k PKCS#8".to_owned(), der.clone()));
    let pem = base64(&der, STANDARD, true);
    assert_eq!(
        found(pem.as_bytes(), &secrets),
        ["k PKCS#8 as base64", "k PKCS#8 as unpadded base64"]
    );
    let mut compressed = public.clone();
    compressed[0] = 0x02;
    assert!(panics(|| {
        p256_scalar_and_pkcs8("k", &[1; 32], &compressed.try_into().unwrap());
    }));
}

// RFC 7515 appendix A.1's HS256 JWS and its signature's octets (appendix
// A.1.1; Python's `hmac` gave the same octets from the appendix's key).
#[test]
fn a_compact_jws_and_its_signature_are_rfc_7515s() {
    let token = [
        "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9",
        ".eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ",
        ".dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
    ]
    .concat();
    let signature = [
        116, 24, 223, 180, 151, 153, 224, 37, 79, 250, 96, 125, 216, 173, 187, 186, 22, 212, 37,
        77, 105, 214, 191, 240, 91, 88, 5, 88, 83, 132, 141, 121,
    ];
    let secrets = compact_jws("t", &token);
    assert_eq!(secrets[0], ("t".to_owned(), token.as_bytes().to_vec()));
    assert_eq!(secrets[1], ("t signature".to_owned(), signature.to_vec()));
    let header = format!("authorization: Bearer {token}\n");
    assert_eq!(
        found(header.as_bytes(), &secrets),
        ["t as raw", "t signature as unpadded base64url"]
    );
    let (signing_input, segment) = token.rsplit_once('.').unwrap();
    assert_eq!(
        found(segment.as_bytes(), &secrets),
        ["t signature as unpadded base64url"]
    );
    assert!(found(signing_input.as_bytes(), &secrets).is_empty());
    for malformed in [
        signing_input.to_owned(),
        format!("{token}.e30"),
        format!("{signing_input}."),
        format!("{token}="),
        format!("{signing_input}.dBjftJeZ4CVP+mB92K27uhbUJU1p1r/wW1gFWFOEjXk"),
        // "Xl" leaves a set bit after the signature's last octet.
        format!("{signing_input}.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXl"),
    ] {
        assert!(panics(|| drop(compact_jws("t", &malformed))), "{malformed}");
    }
}

// The private members of RFC 7517 appendix A.2's EC key (its `d`, the
// scalar above), of RFC 8037 appendix A.1's Ed25519 key (its `d`, RFC 8032
// section 7.1 TEST 1's secret key), of RFC 7515 appendix A.1's HMAC key
// (its `k`, decoded by Python's `base64`, whose HMAC with it gave the JWS
// above), and of an RSA key with every member, in their order.
#[test]
fn a_jwks_private_members_are_its_decoded_d_k_and_crt_members() {
    let ec = serde_json::json!({
        "kty": "EC", "crv": "P-256", "use": "enc", "kid": "1",
        "x": "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
        "y": "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM",
        "d": "870MB6gfuTJ4HtUnUvYMyJpr5eUZNP4Bk43bVdj3eAE",
    });
    let scalar = unhex("f3bd0c07a81fb932781ed52752f60cc89a6be5e51934fe01938ddb55d8f77801");
    assert_eq!(
        jwk_private_members("ec", &ec),
        [("ec d".to_owned(), scalar)]
    );
    let okp = serde_json::json!({
        "kty": "OKP", "crv": "Ed25519",
        "d": "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A",
        "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
    });
    let seed = unhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    assert_eq!(
        jwk_private_members("okp", &okp),
        [("okp d".to_owned(), seed)]
    );
    let oct = serde_json::json!({
        "kty": "oct",
        "k": "AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow",
    });
    let k = unhex(
        &[
            "0323354b2b0fa5bc837e0665777ba68f5ab328e6f054c928a90f84b2d2502ebf",
            "d3fb5a92d20647ef968ab4c377623d223d2e2172052e4f08c0cd9af567d080a3",
        ]
        .concat(),
    );
    assert_eq!(jwk_private_members("oct", &oct), [("oct k".to_owned(), k)]);
    let rsa = serde_json::json!({
        "kty": "RSA", "n": "AQAB", "e": "AQAB",
        "oth": [{"r": "Bw", "d": "CA", "t": "CQ"}, {"t": "Cg"}],
        "qi": "Bg", "dq": "BQ", "dp": "BA", "q": "Aw", "p": "Ag", "d": "AQ",
    });
    let named = |pairs: &[(&str, u8)]| -> Vec<(String, Vec<u8>)> {
        (pairs.iter())
            .map(|(name, byte)| ((*name).to_owned(), vec![*byte]))
            .collect()
    };
    assert_eq!(
        jwk_private_members("rsa", &rsa),
        named(&[
            ("rsa d", 1),
            ("rsa p", 2),
            ("rsa q", 3),
            ("rsa dp", 4),
            ("rsa dq", 5),
            ("rsa qi", 6),
            ("rsa oth[0].r", 7),
            ("rsa oth[0].d", 8),
            ("rsa oth[0].t", 9),
            ("rsa oth[1].t", 10),
        ])
    );
    let public = serde_json::json!({"kty": "OKP", "crv": "Ed25519", "x": okp["x"]});
    let padded = serde_json::json!({"kty": "oct", "k": "AQ=="});
    let number = serde_json::json!({"kty": "oct", "k": 1});
    for jwk in [public, padded, number] {
        assert!(panics(|| drop(jwk_private_members("j", &jwk))), "{jwk}");
    }
}
