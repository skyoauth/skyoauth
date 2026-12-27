//! A05, hermetic half: the upload rejection of unsafe JWK Sets, with no
//! database and no network, run on x86_64 and on aarch64 by the
//! `scenarios-hermetic` job. Expected (tasks §8 row A05, "Private-key upload
//! or token-directed key URL: Rejected"; registry: "+ public-only JWK; −
//! private members, jku, x5u, embedded jwk, unsafe key URL"; T11.3: "reject
//! private parameters"; ADR-005 items 1 and 8 and design §5.4: private-key
//! uploads and token `jku`/`x5u`/embedded-key trust are rejected): a
//! public-only set is accepted as its public projection; a key with a
//! private or symmetric member, a key URL or certificate reference, or an
//! embedded `jwk` refuses the whole upload, its good keys included.
//!
//! **A05 partial: the upload rejection of the M1a stage ("upload and
//! egress-allowlist rejection") only, on its
//! `scenarios-hermetic` legs; the stage stays `planned`, with no stamp.**
//! These tests are registered on A05's planned M1a stage beside the `pg`
//! target's (`security::a05`, `security::a05_wire`, `security::a05_binary`,
//! `security::a05_binary_sources`), so they are no evidence for it: the
//! reporter lists their results as not counted, and they are no claim.
//!
//! Pure: no database, no socket, no clock and no process environment. Each
//! set is checked through every surface that sees an upload or a stored set
//! without a database, and each must give the same verdict:
//!
//! - `jwk::parse_jwk_set` and `jwk::validate_keyset`, the validator itself,
//!   with the default allowed algorithms;
//! - `trust::validate_upload`, Stage A of the keyset version write (the
//!   validator on its bounded blocking pool), which the keyset version
//!   create route (`admin_http::keysets`) calls before the gated create
//!   and the approval of a pending create runs again on its plan's
//!   projection (`operation::prepare_approval`); its refusal is
//!   `KeysetWriteError::Upload`;
//! - `jwk::parse_stored`, the read-back of a stored version's
//!   `public_jwks` (no point checks), so that a row written outside the
//!   write path with such a key is refused when read too.
//!
//! Every refusal is compared by its typed fields (variant, key index,
//! member), never by message text; neither its `Display` nor its `Debug`
//! may show the private value or the reference's target (`jwk`, "Errors").
//!
//! - **Positive.** The RFC 7517 appendix A.1 P-256 key alone, and a
//!   three-key set (the RFC 7638 RSA key with `use` and `key_ops`, a P-256
//!   key with `alg`, the RFC 8037 Ed25519 key with `use`), are accepted by
//!   every surface as their projection and fingerprint, written out here
//!   (the same values as `security::a05`, the fingerprints computed with
//!   Python's `hashlib`, never by the library): the keys sorted by `kid`,
//!   only `alg` where uploaded, `kid`, `kty` and the type's public members
//!   (`a05_pos_a_public_only_set_is_accepted_as_its_public_projection`).
//! - **Negative, private members.** Each of the eight private or symmetric
//!   members `d`, `p`, `q`, `dp`, `dq`, `qi`, `oth` and `k` (RFC 7518
//!   section 6, RFC 8037 section 2; written out here, not taken from
//!   `jwk::PRIVATE_MEMBERS`) on an EC, an RSA and an Ed25519 public key,
//!   alone or before or after a good key, is `Key { index,
//!   PrivateMember(member) }` with the bad key's index; so is each member
//!   with any JSON value (an empty string, `null`, a number, a boolean, an
//!   empty array or object). The RFC 7517 appendix A.2 EC and RFC 8037
//!   appendix A.1 Ed25519 private keys and an RSA key with every private
//!   and CRT member are refused as a private member; an `oct` key is
//!   refused with its `k` as a private member and without it as a
//!   symmetric key type
//!   (`a05_neg_a_private_member_refuses_the_whole_upload_whatever_its_value`).
//! - **Negative, key URLs and certificate references.** `x5u`, `jku` and
//!   `x5c` on each key type, in each placement, are `Key { index,
//!   KeyReference(member) }`, whatever the target: a listed-looking `https`
//!   URL, plain `http`, the link-local metadata address, loopback over IPv4
//!   and IPv6, `file:`, a scheme-relative URL, an empty string, `null` and
//!   a number; `x5c` with a complete certificate of the key it is on, a
//!   truncated one, an empty chain, a bare string or `null`. The upload
//!   carries no key URL at all, safe or not, so no later reader can take
//!   one as a source of keys
//!   (`a05_neg_a_key_url_or_certificate_reference_refuses_the_whole_upload_whatever_its_target`).
//! - **Negative, embedded keys and header members.** An EC, RSA or Ed25519
//!   key with an embedded `jwk` (a public key, or a private one with `d`), in each
//!   placement, is `Key { index, UnexpectedMember }`; a set with a `jwk`,
//!   `jku`, `x5u` or `x5c` member beside its `keys` is the set's
//!   `UnexpectedMember`
//!   (`a05_neg_an_embedded_jwk_or_a_header_member_refuses_the_whole_upload`).
//!
//! Each test first checks its good set as the control: accepted by every
//! surface as the written-out projection.
//!
//! # Spec and registry picks
//!
//! The spec's rules pinned here: private parameters and private-key
//! uploads are rejected (T11.3; ADR-005 items 1 and 8; design §5.4). The
//! registry's (`jwk`, "Rules", inferred there), not the spec's: that a set
//! with one bad key is refused whole and the error names its index; that
//! a private member is refused whatever its value; that `x5u`, `x5c` and
//! `jku` are refused in an uploaded key whatever their target (the spec
//! speaks of them in a token); that a key's `jwk` member and a set's
//! members other than `keys` are refused by the allowlists, with an
//! `UnexpectedMember` that does not name them; that a case variant of a
//! private member (`D`, `K`, `Qi`) is refused by the same allowlist; that
//! an `oct` key without `k` is `SymmetricKeyType`; and the error shapes.
//! For a key with several private members (the RSA private key) only the
//! variant is pinned, not which member the error names.
//!
//! # Not tested here, and what stays open
//!
//! - **The registry floor and the write.** The `0004` check
//!   (`trust_keyset_version_public_jwks_check`), the gated create writing
//!   nothing, a private member in the provenance and the audit chain need
//!   a database: `security::a05` (the `pg` target), and over the routes
//!   and the binary, `security::a05_wire`, `security::a05_binary`.
//! - **Token headers.** A token whose header carries `jku`, `x5u` or an
//!   embedded `jwk` is not trusted (T11.5, T11.7, T24.3): the verifier
//!   does not exist.
//! - **Unsafe key URL at fetch, discovered `jwks_uri`, disabled entry at
//!   fetch** (T11.2, T11.8, IR-152): no fetcher exists. The write-time
//!   egress refusals of a trust source need a database (`security::a05`).
//! - **A05's M2 stage** ("generic issuer keysets, token-header and fetch
//!   rejection"), with the three items above.
//!
//! # Overlap
//!
//! `service/tests/jwk.rs` pins each refusal of `jwk` on single keys, and
//! `security::a05` the same private and reference members through Stage A
//! and the floor. This module adds the hermetic legs' view: every member
//! of each family on each key type, any value or target, the embedded and
//! set-level members, and the stored read-back.

use serde_json::{Value, json};
use skyoauth_service::jwk::{
    DEFAULT_ALLOWED_ALGORITHMS, JwkError, JwkSetError, parse_jwk_set, parse_stored, validate_keyset,
};
use skyoauth_service::trust::{KeysetWriteError, validate_upload};

// Key vectors, the same as `security::a05` and `service/tests/jwk.rs`:
// RFC 7517 appendix A.1 / RFC 7638 section 3.1 (the RSA key); RFC 7517
// appendices A.1 and A.2 (the P-256 key and its private `d`); RFC 8037
// appendices A.1 and A.2 (the Ed25519 key and its private `d`); the P-256
// points 1G and 2G.
const RSA_N: &str = "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw";
const P256_X: &str = "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4";
const P256_Y: &str = "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM";
const P256_D: &str = "870MB6gfuTJ4HtUnUvYMyJpr5eUZNP4Bk43bVdj3eAE";
const ED25519_X: &str = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";
const ED25519_D: &str = "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A";
const P256_1G: (&str, &str) = (
    "axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY",
    "T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU",
);
const P256_2G: (&str, &str) = (
    "fPJ7GI0DT36KUjgDBLUaw8CJaeJ38hs1pgtI_EdmmXg",
    "B3dVENuO0EApPZrGn3Qw27p9reY86YIpngS3nSJ4c9E",
);

/// The private and symmetric key members (RFC 7518 section 6, RFC 8037
/// section 2), written out here so that a member dropped from the
/// library's list fails a case.
const PRIVATE: [&str; 8] = ["d", "p", "q", "dp", "dq", "qi", "oth", "k"];

/// The members referring to keys or certificates outside the upload
/// (RFC 7517 sections 4.6 and 4.7; RFC 7515 section 4.1.2).
const KEY_REFERENCE: [&str; 3] = ["x5u", "x5c", "jku"];

/// A complete self-signed certificate (DER, base64), generated for this
/// test; its private key was never written.
const CERT: &str = concat!(
    "MIIBjDCCATGgAwIBAgIUTn70WZOILj1mmIlNECFY4tPTMjkwCgYIKoZIzj0EAwIw",
    "GjEYMBYGA1UEAwwPYTA1LXg1Yy1maXh0dXJlMCAXDTI2MTIyNjE2MDcwOFoYDzIx",
    "MjYxMjAyMTYwNzA4WjAaMRgwFgYDVQQDDA9hMDUteDVjLWZpeHR1cmUwWTATBgcq",
    "hkjOPQIBBggqhkjOPQMBBwNCAAQJQZxlzm1M7E12jZBuIVQjk7ar9h0i9xD+aPqX",
    "K+zDR8Nj5AWnl39APa2xr0iuVZ35jzd0Q4ICPESv4+EkE2Z4o1MwUTAdBgNVHQ4E",
    "FgQU6kWtKcdzmWOyLrc7SIk4Tap9LtkwHwYDVR0jBBgwFoAU6kWtKcdzmWOyLrc7",
    "SIk4Tap9LtkwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNJADBGAiEA+306",
    "VXC9XnLogZQvu8L7mxjqBWwIIshipPdCxBXt5JQCIQDsfrIqiFR9BIB9HCt06/Nf",
    "VN1CXoaGpJqyYApBWoRSxw==",
);
/// The public key [`CERT`] certifies.
const CERT_X: &str = "CUGcZc5tTOxNdo2QbiFUI5O2q_YdIvcQ_mj6lyvsw0c";
const CERT_Y: &str = "w2PkBaeXf0A9rbGvSK5VnfmPN3RDggI8RK_j4SQTZng";

/// The one-key set's projection and fingerprint (`security::a05`).
const GOOD_FINGERPRINT: &str = "QaEpbe93pWl7PXKJD4lsM55i9Xh0IzQquiGvQYGrsRo";

fn p256(kid: &str, (x, y): (&str, &str)) -> Value {
    json!({"kty": "EC", "crv": "P-256", "kid": kid, "x": x, "y": y})
}

fn rsa(kid: &str) -> Value {
    json!({"kty": "RSA", "alg": "RS256", "kid": kid, "n": RSA_N, "e": "AQAB"})
}

fn ed25519(kid: &str) -> Value {
    json!({"kty": "OKP", "crv": "Ed25519", "kid": kid, "x": ED25519_X})
}

/// `key` with `member` set to `value`.
fn with(mut key: Value, member: &str, value: Value) -> Value {
    key.as_object_mut()
        .expect("a key is an object")
        .insert(member.to_owned(), value);
    key
}

fn set(keys: Vec<Value>) -> Value {
    json!({ "keys": keys })
}

/// The good key every negative set is built around: the RFC 7517 appendix
/// A.1 P-256 public key.
fn good_key() -> Value {
    p256("good", (P256_X, P256_Y))
}

/// The one-key set's projection, written out from [`good_key`].
fn good_projection() -> String {
    format!(
        r#"{{"keys":[{{"crv":"P-256","kid":"good","kty":"EC","x":"{P256_X}","y":"{P256_Y}"}}]}}"#
    )
}

/// The public keys a bad member is put on, one per key type. The EC key is
/// not [`good_key`], so the two never share a `kid` or a thumbprint.
fn public_keys() -> [(&'static str, Value); 3] {
    [
        ("EC", p256("bad", P256_2G)),
        ("RSA", rsa("bad")),
        ("Ed25519", ed25519("bad")),
    ]
}

/// A plausible value of `member`: the shape it has in a real private key
/// or a real header. The `oth` entries keep `r` and `t` and leave out
/// their `d` (RFC 7518 section 6.3.2.7).
fn member_value(member: &str) -> Value {
    match member {
        "oth" => json!([{"r": P256_D, "t": P256_D}]),
        "x5u" => json!("https://keys.a.example/cert.pem"),
        "jku" => json!("https://keys.a.example/jwks.json"),
        "x5c" => json!(["MIIBszCCAVmgAwIBAgIUQ2VydGlmaWNhdGU"]),
        _ => json!(P256_D),
    }
}

/// The three placements of a bad key: alone, after the good key, before
/// it. Each is the set and the index of the bad key in it.
fn placements(bad: &Value) -> [(&'static str, Value, usize); 3] {
    [
        ("alone", set(vec![bad.clone()]), 0),
        ("after a good key", set(vec![good_key(), bad.clone()]), 1),
        ("before a good key", set(vec![bad.clone(), good_key()]), 0),
    ]
}

/// What a surface accepted: the projection and, where the surface gives
/// one, the fingerprint.
type Accepted = (String, Option<String>);

/// The verdict of each pure surface on `value`, by name: the validator
/// (`parse_jwk_set`, `validate_keyset`), Stage A (`validate_upload`) and
/// the stored read-back (`parse_stored`, of `value`'s JSON text).
async fn verdicts(value: &Value) -> Vec<(&'static str, Result<Accepted, JwkSetError>)> {
    let stage_a = match validate_upload(value.clone(), DEFAULT_ALLOWED_ALGORITHMS).await {
        Ok(keys) => Ok((
            keys.public_json().to_owned(),
            Some(keys.fingerprint().as_str().to_owned()),
        )),
        Err(KeysetWriteError::Upload(err)) => Err(err),
        Err(other) => panic!("expected KeysetWriteError::Upload: {other:?}"),
    };
    vec![
        (
            "parse_jwk_set",
            parse_jwk_set(value, DEFAULT_ALLOWED_ALGORITHMS)
                .map(|set| (set.to_public_json(), None)),
        ),
        (
            "validate_keyset",
            validate_keyset(value, DEFAULT_ALLOWED_ALGORITHMS).map(|keys| {
                (
                    keys.public_json().to_owned(),
                    Some(keys.fingerprint().as_str().to_owned()),
                )
            }),
        ),
        ("validate_upload", stage_a),
        (
            "parse_stored",
            parse_stored(value.to_string()).map(|keys| {
                (
                    keys.public_json().to_owned(),
                    Some(keys.fingerprint().as_str().to_owned()),
                )
            }),
        ),
    ]
}

/// Every surface accepts `value` as `projection`, with `fingerprint` where
/// the surface gives one.
async fn assert_accepted(label: &str, value: &Value, projection: &str, fingerprint: &str) {
    for (surface, verdict) in verdicts(value).await {
        let (public_json, print) =
            verdict.unwrap_or_else(|err| panic!("{label}, {surface}: refused: {err:?}"));
        assert_eq!(public_json, projection, "{label}, {surface}");
        if let Some(print) = print {
            assert_eq!(print, fingerprint, "{label}, {surface}");
        }
    }
}

/// Every surface refuses `value`: the refusals, by surface. None may show
/// any of `hidden` (the private value or the reference's target) in its
/// `Display` or its `Debug`.
async fn refusals(label: &str, value: &Value, hidden: &[&str]) -> Vec<(&'static str, JwkSetError)> {
    let mut refused = Vec::new();
    for (surface, verdict) in verdicts(value).await {
        let err = match verdict {
            Err(err) => err,
            Ok((public_json, _)) => panic!("{label}, {surface}: accepted as {public_json}"),
        };
        let shown = format!("{err} {err:?}");
        for text in hidden.iter().filter(|text| text.len() > 4) {
            assert!(!shown.contains(text), "{label}, {surface}: shows {text}");
        }
        refused.push((surface, err));
    }
    refused
}

/// Every surface refuses `value` with exactly `expected`.
async fn assert_refused(label: &str, value: &Value, hidden: &[&str], expected: &JwkSetError) {
    for (surface, err) in refusals(label, value, hidden).await {
        assert_eq!(&err, expected, "{label}, {surface}");
    }
}

/// The good set, the control of every test: accepted by every surface as
/// its written-out projection.
async fn control() {
    assert_accepted(
        "the good key alone",
        &set(vec![good_key()]),
        &good_projection(),
        GOOD_FINGERPRINT,
    )
    .await;
}

#[tokio::test]
async fn a05_pos_a_public_only_set_is_accepted_as_its_public_projection() {
    control().await;
    // The three-key set: its projection drops `use` and `key_ops`, keeps
    // `alg` where uploaded, and lists the keys by `kid` (the input order is
    // `rsa`, `ec`, `ed`).
    let (ec_x, ec_y) = P256_1G;
    let three = set(vec![
        with(
            with(rsa("rsa"), "use", json!("sig")),
            "key_ops",
            json!(["verify"]),
        ),
        with(p256("ec", P256_1G), "alg", json!("ES256")),
        with(ed25519("ed"), "use", json!("sig")),
    ]);
    let projection = format!(
        concat!(
            r#"{{"keys":["#,
            r#"{{"alg":"ES256","crv":"P-256","kid":"ec","kty":"EC","x":"{ec_x}","y":"{ec_y}"}},"#,
            r#"{{"crv":"Ed25519","kid":"ed","kty":"OKP","x":"{ed_x}"}},"#,
            r#"{{"alg":"RS256","e":"AQAB","kid":"rsa","kty":"RSA","n":"{rsa_n}"}}"#,
            r#"]}}"#,
        ),
        ec_x = ec_x,
        ec_y = ec_y,
        ed_x = ED25519_X,
        rsa_n = RSA_N,
    );
    assert_accepted(
        "three keys",
        &three,
        &projection,
        "2uCIdszkdVr_uAuweJyNtxnWIgVdhYmC6AZKS5bMJXs",
    )
    .await;
}

#[tokio::test]
async fn a05_neg_a_private_member_refuses_the_whole_upload_whatever_its_value() {
    control().await;

    // Each member on a public key of each type, in each placement.
    for member in PRIVATE {
        for (kty, key) in public_keys() {
            let bad = with(key, member, member_value(member));
            for (placement, value, index) in placements(&bad) {
                assert_refused(
                    &format!("{member} on {kty}, {placement}"),
                    &value,
                    &[P256_D],
                    &JwkSetError::Key {
                        index,
                        error: JwkError::PrivateMember(member),
                    },
                )
                .await;
            }
        }
    }

    // Each member with any JSON value: the member's presence is refused.
    let values = [
        json!(""),
        Value::Null,
        json!(0),
        json!(false),
        json!([]),
        json!({}),
    ];
    for member in PRIVATE {
        for value in &values {
            let bad = with(p256("bad", P256_2G), member, value.clone());
            assert_refused(
                &format!("{member} = {value}"),
                &set(vec![good_key(), bad]),
                &[],
                &JwkSetError::Key {
                    index: 1,
                    error: JwkError::PrivateMember(member),
                },
            )
            .await;
        }
    }

    // Real private keys and a symmetric key, in each placement.
    let rsa_private = ["d", "p", "q", "dp", "dq", "qi"]
        .into_iter()
        .fold(rsa("bad"), |key, member| {
            with(key, member, member_value(member))
        });
    for (label, bad, expected) in [
        (
            "RFC 7517 appendix A.2 EC private key",
            with(p256("bad", (P256_X, P256_Y)), "d", json!(P256_D)),
            Some(JwkError::PrivateMember("d")),
        ),
        (
            "RFC 8037 appendix A.1 Ed25519 private key",
            with(ed25519("bad"), "d", json!(ED25519_D)),
            Some(JwkError::PrivateMember("d")),
        ),
        ("RSA private key with its CRT members", rsa_private, None),
        (
            "oct key",
            json!({"kty": "oct", "kid": "bad", "k": P256_D}),
            Some(JwkError::PrivateMember("k")),
        ),
        (
            "oct key without k",
            json!({"kty": "oct", "kid": "bad"}),
            Some(JwkError::SymmetricKeyType),
        ),
    ] {
        for (placement, value, index) in placements(&bad) {
            let label = format!("{label}, {placement}");
            for (surface, err) in refusals(&label, &value, &[P256_D, ED25519_D]).await {
                match expected {
                    Some(error) => {
                        assert_eq!(err, JwkSetError::Key { index, error }, "{label}, {surface}");
                    }
                    // Several private members: one of them is named.
                    None => assert!(
                        matches!(err, JwkSetError::Key {
                            index: i,
                            error: JwkError::PrivateMember(member),
                        } if i == index && ["d", "p", "q", "dp", "dq", "qi"].contains(&member)),
                        "{label}, {surface}: {err:?}"
                    ),
                }
            }
        }
    }

    // A case variant is not the member, and is refused by the allowlist.
    for member in ["D", "K", "Qi"] {
        let bad = with(p256("bad", P256_2G), member, json!(P256_D));
        assert_refused(
            &format!("{member} on EC"),
            &set(vec![good_key(), bad]),
            &[P256_D],
            &JwkSetError::Key {
                index: 1,
                error: JwkError::UnexpectedMember,
            },
        )
        .await;
    }
}

#[tokio::test]
async fn a05_neg_a_key_url_or_certificate_reference_refuses_the_whole_upload_whatever_its_target() {
    control().await;

    // Each member on a public key of each type, in each placement.
    for member in KEY_REFERENCE {
        for (kty, key) in public_keys() {
            let bad = with(key, member, member_value(member));
            for (placement, value, index) in placements(&bad) {
                assert_refused(
                    &format!("{member} on {kty}, {placement}"),
                    &value,
                    &["keys.a.example", "MIIBszCCAVmgAwIBAgIUQ2VydGlmaWNhdGU"],
                    &JwkSetError::Key {
                        index,
                        error: JwkError::KeyReference(member),
                    },
                )
                .await;
            }
        }
    }

    // A complete certificate on the key it certifies, which is accepted
    // without it.
    let certified = p256("bad", (CERT_X, CERT_Y));
    let value = set(vec![good_key(), certified.clone()]);
    for (surface, verdict) in verdicts(&value).await {
        assert!(verdict.is_ok(), "certified key, {surface}: {verdict:?}");
    }
    assert_refused(
        "x5c = a complete certificate of the key",
        &set(vec![good_key(), with(certified, "x5c", json!([CERT]))]),
        &[CERT],
        &JwkSetError::Key {
            index: 1,
            error: JwkError::KeyReference("x5c"),
        },
    )
    .await;

    // Any target: safe-looking or not, well-formed or not.
    let urls = [
        json!("https://keys.a.example/jwks.json"),
        json!("http://keys.a.example/jwks.json"),
        json!("http://169.254.169.254/latest/meta-data/"),
        json!("https://127.0.0.1:8443/jwks.json"),
        json!("https://[::1]/jwks.json"),
        json!("file:///etc/ssl/private/key.pem"),
        json!("//keys.a.example/jwks.json"),
        json!(""),
        Value::Null,
        json!(443),
    ];
    let chains = [
        json!(["MIIBszCCAVmgAwIBAgIUQ2VydGlmaWNhdGU"]),
        json!([]),
        json!("MIIBszCCAVmgAwIBAgIUQ2VydGlmaWNhdGU"),
        Value::Null,
    ];
    let targets = [("x5u", &urls[..]), ("jku", &urls[..]), ("x5c", &chains[..])];
    for (member, values) in targets {
        for target in values {
            let hidden: Vec<String> = target.as_str().into_iter().map(str::to_owned).collect();
            let hidden: Vec<&str> = hidden.iter().map(String::as_str).collect();
            let bad = with(p256("bad", P256_2G), member, target.clone());
            assert_refused(
                &format!("{member} = {target}"),
                &set(vec![good_key(), bad]),
                &hidden,
                &JwkSetError::Key {
                    index: 1,
                    error: JwkError::KeyReference(member),
                },
            )
            .await;
        }
    }
}

#[tokio::test]
async fn a05_neg_an_embedded_jwk_or_a_header_member_refuses_the_whole_upload() {
    control().await;

    // A key of each type embedding another key, public or private, in each
    // placement.
    for (label, embedded) in [
        ("a public key", p256("inner", P256_1G)),
        (
            "a private key",
            with(p256("inner", (P256_X, P256_Y)), "d", json!(P256_D)),
        ),
    ] {
        for (kty, key) in public_keys() {
            let bad = with(key, "jwk", embedded.clone());
            for (placement, value, index) in placements(&bad) {
                assert_refused(
                    &format!("jwk embedding {label} on {kty}, {placement}"),
                    &value,
                    &[P256_D],
                    &JwkSetError::Key {
                        index,
                        error: JwkError::UnexpectedMember,
                    },
                )
                .await;
            }
        }
    }

    // A set carrying a header member beside its keys.
    for (member, value) in [
        ("jwk", p256("inner", P256_1G)),
        ("jku", member_value("jku")),
        ("x5u", member_value("x5u")),
        ("x5c", member_value("x5c")),
    ] {
        let mut upload = set(vec![good_key()]);
        upload
            .as_object_mut()
            .expect("a set is an object")
            .insert(member.to_owned(), value);
        assert_refused(
            &format!("a set with {member}"),
            &upload,
            &["keys.a.example"],
            &JwkSetError::UnexpectedMember,
        )
        .await;
    }
}
