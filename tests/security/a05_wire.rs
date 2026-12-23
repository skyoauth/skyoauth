//! A05 over the admin write routes: the trust-source and keyset-upload
//! write refusals of the admin router, each case sent through two legs
//! from one table: the router in process with an already-verified peer
//! (`admin_http::test_support::with_admin_peer`, the wire tests' fake
//! acceptor; [`Leg::Router`]), and the real admin listener over mutual TLS,
//! through the service's serve entry point (`admin_http::AdminListener`;
//! [`Leg::Tls`]), where [`super::a05`] drives the library paths. The routes:
//! the egress allowlist create (`POST /admin/v1/egress-allowlist`, by the
//! instance `security_admin`), the keyset version create (`POST
//! .../tenants/ten_a/keysets/ks_a1/versions`), and the trust source create
//! and change (`POST .../tenants/ten_a/trust-sources`, `PATCH
//! .../trust-sources/{source}`), each by `ten_a`'s `trust_admin`.
//!
//! **The fixture** is the stage of [`super::a22_tls_write_refusals`]
//! (`stage`, one fresh database per test, its router and its listener on the
//! same state): tenants `ten_a` and `ten_b`, the instance `security_admin`
//! `adm_first` ([`SEC`]), `ten_a`'s `trust_admin` `adm_trust_a`
//! ([`TRUST_A`]), the keyset `ks_a1` of `ten_a` with its version `kv_a1`
//! (`a49_wire`'s `seed_keysets`) and the enabled `oidc_discovery` entry
//! `egr_x` of [`EGRESS_DESTINATION`]. The trust source tests add four
//! entries with the registry's bare writer, as the stage adds `egr_x`
//! ([`seed_entries`]): an enabled `oidc_discovery` entry of a second
//! destination, a disabled `oidc_discovery` entry, an enabled `jwks` entry
//! and an enabled `token_review` entry. The stage runs with the instance's
//! `widening_second_approver` gate **off** (the bootstrapped policy), so an
//! acknowledged valid write applies at once (201 or 200 `applied`) and
//! every refusal here is the write's own validator's, not the gate's.
//!
//! **What is asserted.** Every refusal is the catalogue's error (status,
//! `Content-Type`, `Cache-Control`, body bytes; `wire_fixture`'s
//! `assert_wire_error`), with the code the contract gives the route
//! (`docs/contracts/public-api.md`, the rows of the four routes, and the
//! error catalogue): 400 `invalid_request` for a destination the IR-152
//! rule refuses and an upload the upload checks refuse or a private member
//! in `provenance`, 422 `widening_not_acknowledged` without the
//! acknowledgement, 409 `conflict` for a trust source destination with no
//! enabled egress entry of its purpose. After each refusal the shared
//! ledger (every table and the audit chain's head, `security::ledger`) is
//! as before, and the route's read (the entries, the versions, the sources,
//! or the changed source) answers as before; over TLS that read is the
//! next request on the refused request's connection, so it is served after
//! the 4xx. Each route has a positive control on the same route and
//! credential, run before the refusals and again after them, which changes
//! exactly the write's own table and the audit chain (`audit_event` and
//! `audit_chain_head`; `changed_tables`) and is read back. No answer and no read-back of these tests names a JWK
//! private member at any depth ([`PRIVATE`]), and the control version's
//! stored key set has none either.
//!
//! **Not covered.** A discovered `jwks_uri` with no enabled `jwks` entry is
//! not fetched, and no fetch goes through a disabled entry: the write routes
//! fetch nothing (the discovery fetcher's and the service tests'). A05's M2
//! rows (the issuer keysets a verifier fetches). The gate-on variants (a
//! pending create or change, its approval). The registry's reasons: the
//! wire carries codes only, so one 409 `conflict` is a missing entry, a
//! disabled entry and an entry of another purpose alike, and one 400
//! `invalid_request` every refused key or destination; [`super::a05`]
//! pins the reasons. The operator client (`skyoauth-operator`).
//!
//! [`Leg`], [`assert_refused`], [`source_applied`], [`seed_entries`], [`rows`]
//! and the trust source bodies and requests ([`oidc_body`], [`k8s_body`],
//! [`source_create`], [`source_change`]) are also the A54 write route tests'
//! (`security::a54_wire`).
//!
//! **A05 partial: no claim.** Registered (by the test session) on A05's
//! planned M1a stage, these count for nothing until it says otherwise.

use std::{collections::BTreeSet, time::UNIX_EPOCH};

use axum::http::{Method, StatusCode};
use serde_json::{Value, json};
use skyoauth_service::{
    admin_http::{
        EGRESS_ALLOWLIST, EGRESS_ENTRY, KEYSET_VERSION, KEYSET_VERSIONS, TRUST_SOURCE,
        TRUST_SOURCES,
    },
    persistence::registry::{self, EgressPurpose, NewEgressAllowlistEntry, Status},
};

use super::a22_tls_write_refusals::{
    Case, EGRESS_DESTINATION, EGRESS_ID, SEC, Stage, TRUST_A, stage,
};
use super::a49_wire::source_writes;
use super::ledger::{Ledger, assert_unchanged, changed_tables, ledger};
use super::wire_fixture::{Answer, assert_wire_error, at, get_with, wire_error};
use crate::harness::admin_tls::Request;

// ---------------------------------------------------------------------------
// The legs

/// How a request reaches the admin router.
#[derive(Debug, Clone, Copy)]
pub(super) enum Leg {
    /// The router in process, with the sender's identity as the verified
    /// peer (`Stage::oneshot`).
    Router,
    /// The real admin listener over mutual TLS, presenting the sender's
    /// fixture leaf (`Stage::over_tls`).
    Tls,
}

impl Leg {
    /// `case` sent by `leaf`, then `GET read` by `leaf` (over TLS on the
    /// same connection): both answers, every JSON body checked for a
    /// private member.
    async fn send_then_read(
        self,
        stage: &Stage,
        leaf: &'static str,
        case: &Case,
        read: &str,
    ) -> (Answer, Answer) {
        let (answer, read_answer) = match self {
            Leg::Router => {
                let peer = stage.identity(leaf);
                let answer = stage.oneshot(Some(&peer), case, &[]).await;
                (
                    answer,
                    get_with(&stage.router, Some(&peer), read, &[]).await,
                )
            }
            Leg::Tls => {
                let requests = vec![case.request(&[]), Request::get(read)];
                let mut answers = stage.over_tls(leaf, requests).await;
                let answer = answers.remove(0);
                (answer, answers.remove(0))
            }
        };
        assert_no_private_member_in(&answer, &case.what());
        assert_no_private_member_in(&read_answer, read);
        (answer, read_answer)
    }

    /// `case` sent by `leaf`, alone.
    pub(super) async fn send(self, stage: &Stage, leaf: &'static str, case: &Case) -> Answer {
        let answer = match self {
            Leg::Router => {
                let peer = stage.identity(leaf);
                stage.oneshot(Some(&peer), case, &[]).await
            }
            Leg::Tls => stage
                .over_tls(leaf, vec![case.request(&[])])
                .await
                .remove(0),
        };
        assert_no_private_member_in(&answer, &case.what());
        answer
    }

    /// `GET uri` by `leaf`: 200, its JSON, with no private member.
    pub(super) async fn read(self, stage: &Stage, leaf: &'static str, uri: &str) -> Value {
        let answer = match self {
            Leg::Router => get_with(&stage.router, Some(&stage.identity(leaf)), uri, &[]).await,
            Leg::Tls => stage
                .over_tls(leaf, vec![Request::get(uri)])
                .await
                .remove(0),
        };
        assert_no_private_member_in(&answer, uri);
        assert_eq!(
            answer.status,
            StatusCode::OK,
            "GET {uri}: {:?}",
            answer.body
        );
        answer.json()
    }
}

/// The private and symmetric JWK members (RFC 7518 section 6, RFC 8037
/// section 2), written out here as `security::a05` writes them.
const PRIVATE: [&str; 8] = ["d", "p", "q", "dp", "dq", "qi", "oth", "k"];

/// Panics if `value` has a member named in [`PRIVATE`], at any depth.
#[track_caller]
pub(super) fn assert_no_private_member(value: &Value, what: &str) {
    match value {
        Value::Object(members) => {
            for (name, member) in members {
                assert!(
                    !PRIVATE.contains(&name.as_str()),
                    "{what}: a private member {name}: {value}"
                );
                assert_no_private_member(member, what);
            }
        }
        Value::Array(items) => items
            .iter()
            .for_each(|item| assert_no_private_member(item, what)),
        _ => {}
    }
}

/// [`assert_no_private_member`] of `answer`'s body when it is JSON.
#[track_caller]
fn assert_no_private_member_in(answer: &Answer, what: &str) {
    if let Ok(json) = serde_json::from_slice::<Value>(&answer.body) {
        assert_no_private_member(&json, what);
    }
}

// ---------------------------------------------------------------------------
// Refusals and controls

/// One refused request of a table: what it is, the request, its code.
pub(super) struct Refusal {
    what: String,
    case: Case,
    code: &'static str,
}

pub(super) fn refusal(what: impl Into<String>, case: Case, code: &'static str) -> Refusal {
    Refusal {
        what: what.into(),
        case,
        code,
    }
}

/// `leaf`'s `refusal` over `leg` is the catalogue's error of its code and
/// writes nothing: the ledger after it is the one before, and `GET read`,
/// sent after it (over TLS on its connection), answers as before it.
pub(super) async fn assert_refused(
    stage: &Stage,
    leg: Leg,
    leaf: &'static str,
    refusal: &Refusal,
    read: &str,
) {
    let what = format!("{} ({leg:?})", refusal.what);
    let read_before = leg.read(stage, leaf, read).await;
    let before = ledger(&stage.pool).await;
    let (answer, read_after) = leg.send_then_read(stage, leaf, &refusal.case, read).await;
    assert_wire_error(&answer, &wire_error(refusal.code), &what);
    assert_unchanged(&what, &before, &ledger(&stage.pool).await);
    assert_eq!(
        read_after.status,
        StatusCode::OK,
        "{what}: the read after it"
    );
    assert_eq!(read_after.json(), read_before, "{what}: the read after it");
}

/// Every refusal of `table` by `leaf` over `leg`, `read` the route's read.
async fn assert_all_refused(
    stage: &Stage,
    leg: Leg,
    leaf: &'static str,
    table: &[Refusal],
    read: &str,
) {
    for refusal in table {
        assert_refused(stage, leg, leaf, refusal, read).await;
    }
}

/// The rows of `table` in `ledger`.
pub(super) fn rows(ledger: &Ledger, table: &str) -> i64 {
    ledger
        .tables
        .iter()
        .find(|(name, _, _)| name == table)
        .unwrap_or_else(|| panic!("no table {table}"))
        .1
}

/// `leaf`'s `case` over `leg` applies at once with `status`: the answer is
/// `{"result":"applied","object":...}`, the write changed exactly `table`
/// (by `added` rows) and the audit chain (`audit_event`, whose head moved,
/// and `audit_chain_head`), and the object is returned.
async fn assert_applied(
    stage: &Stage,
    leg: Leg,
    leaf: &'static str,
    case: &Case,
    (status, table, added): (StatusCode, &str, i64),
    what: &str,
) -> Value {
    let what = format!("{what} ({leg:?})");
    let before = ledger(&stage.pool).await;
    let answer = leg.send(stage, leaf, case).await;
    assert_eq!(answer.status, status, "{what}: {:?}", answer.body);
    let json = answer.json();
    assert_eq!(json["result"], "applied", "{what}: {json}");
    let after = ledger(&stage.pool).await;
    let mut expected = vec!["audit_chain_head", "audit_event", table];
    expected.sort_unstable();
    assert_eq!(changed_tables(&before, &after), expected, "{what}");
    assert!(after.head > before.head, "{what}: no audit event");
    assert_eq!(rows(&after, table) - rows(&before, table), added, "{what}");
    json["object"].clone()
}

fn post(route: &'static str, uri: String, body: &Value) -> Case {
    Case {
        method: Method::POST,
        route,
        uri,
        body: body.to_string(),
    }
}

fn patch(route: &'static str, uri: String, body: &Value) -> Case {
    Case {
        method: Method::PATCH,
        route,
        uri,
        body: body.to_string(),
    }
}

/// `body` without its `acknowledge_widening`, and with it `false`.
fn unacknowledged(body: &Value) -> [(&'static str, Value); 2] {
    let mut absent = body.clone();
    absent
        .as_object_mut()
        .unwrap()
        .remove("acknowledge_widening");
    let mut no = body.clone();
    no["acknowledge_widening"] = json!(false);
    [
        ("without acknowledge_widening", absent),
        ("with acknowledge_widening false", no),
    ]
}

// ---------------------------------------------------------------------------
// Destinations

/// Destinations the IR-152 destination rule refuses (the canonical-form
/// rule of `trust::source` that the egress writer applies too, module docs
/// of `skyoauth_service::admin`), chosen from the service tests'
/// `invalid_destinations` (`service/tests/admin_egress.rs`).
pub(super) const UNSAFE: [(&str, &str); 6] = [
    (
        "an http destination",
        "http://issuer.example/.well-known/openid-configuration",
    ),
    (
        "a destination with userinfo",
        "https://user@issuer.example/.well-known/openid-configuration",
    ),
    (
        "a destination with a fragment",
        "https://issuer.example/.well-known/openid-configuration#jwks",
    ),
    ("a destination with no path", "https://issuer.example"),
    ("a hex IPv4 host", "https://0x7f.0.0.1/"),
    (
        "an upper-case host",
        "https://ISSUER.example/.well-known/openid-configuration",
    ),
];

/// A host with a `*`, which only the egress writer refuses (a bound of its
/// own; a source's syntax rule takes it, and its entry check decides).
pub(super) const WILDCARD: &str = "https://*.issuer.example/";

/// The enabled `oidc_discovery` entry [`seed_entries`] adds.
pub(super) const SECOND_DISCOVERY: &str =
    "https://second-issuer.example/.well-known/openid-configuration";
/// The disabled `oidc_discovery` entry [`seed_entries`] adds.
pub(super) const DISABLED_DISCOVERY: &str =
    "https://disabled-issuer.example/.well-known/openid-configuration";
/// The enabled `jwks` entry [`seed_entries`] adds.
pub(super) const JWKS_ONLY: &str = "https://jwks-issuer.example/.well-known/openid-configuration";
/// The enabled `token_review` entry [`seed_entries`] adds.
pub(super) const TOKEN_REVIEW: &str = "https://k8s.a05.example:6443/";
/// Canonical destinations no entry lists.
pub(super) const UNLISTED: &str =
    "https://unlisted-issuer.example/.well-known/openid-configuration";
pub(super) const UNLISTED_TOKEN_REVIEW: &str = "https://k8s-unlisted.a05.example:6443/";

/// The egress entries of the trust source tests, by the registry's bare
/// writer, as the stage writes `egr_x`.
pub(super) async fn seed_entries(stage: &Stage) {
    for (id, purpose, destination, status) in [
        (
            "egr_second",
            EgressPurpose::OidcDiscovery,
            SECOND_DISCOVERY,
            Status::Enabled,
        ),
        (
            "egr_disabled",
            EgressPurpose::OidcDiscovery,
            DISABLED_DISCOVERY,
            Status::Disabled,
        ),
        ("egr_jwks", EgressPurpose::Jwks, JWKS_ONLY, Status::Enabled),
        (
            "egr_review",
            EgressPurpose::TokenReview,
            TOKEN_REVIEW,
            Status::Enabled,
        ),
    ] {
        registry::test_support::create_egress_allowlist_entry(
            &stage.pool,
            &NewEgressAllowlistEntry {
                id: id.into(),
                purpose,
                exact_destination: destination.into(),
                status,
            },
        )
        .await
        .unwrap();
    }
}

// ---------------------------------------------------------------------------
// The egress allowlist create

/// An acknowledged create of an enabled `oidc_discovery` entry.
fn entry_body(destination: &str) -> Value {
    json!({
        "purpose": "oidc_discovery",
        "exact_destination": destination,
        "status": "enabled",
        "acknowledge_widening": true,
    })
}

fn entry_create(body: &Value) -> Case {
    post(EGRESS_ALLOWLIST, EGRESS_ALLOWLIST.to_owned(), body)
}

/// The egress create's refusals: each unsafe destination acknowledged,
/// 400; a valid one without the acknowledgement, 422.
fn egress_refusals() -> Vec<Refusal> {
    let mut table: Vec<Refusal> = UNSAFE
        .iter()
        .chain([&("a wildcard host", WILDCARD)])
        .map(|(what, destination)| {
            let case = entry_create(&entry_body(destination));
            refusal(
                format!("the egress create of {what}"),
                case,
                "invalid_request",
            )
        })
        .collect();
    for (what, body) in unacknowledged(&entry_body("https://a05-unacknowledged.example/")) {
        let case = entry_create(&body);
        let what = format!("the egress create {what}");
        table.push(refusal(what, case, "widening_not_acknowledged"));
    }
    table
}

/// The control: [`SEC`]'s acknowledged create of `destination` is 201
/// applied, one new entry, read back as answered.
async fn egress_control(stage: &Stage, leg: Leg, destination: &str, what: &str) {
    let case = entry_create(&entry_body(destination));
    let created = (StatusCode::CREATED, "egress_allowlist_entry", 1);
    let object = assert_applied(stage, leg, SEC, &case, created, what).await;
    assert_eq!(object["exact_destination"], destination, "{what}");
    assert_eq!(object["status"], "enabled", "{what}");
    let id = object["id"].as_str().unwrap();
    let read = leg
        .read(stage, SEC, &EGRESS_ENTRY.replace("{entry}", id))
        .await;
    assert_eq!(read, object, "{what}: read back");
}

async fn egress_create(leg: Leg) {
    let stage = stage(None).await;
    let table = egress_refusals();
    egress_control(
        &stage,
        leg,
        "https://a05-before.example/",
        "the control before",
    )
    .await;
    assert_all_refused(&stage, leg, SEC, &table, EGRESS_ALLOWLIST).await;
    egress_control(
        &stage,
        leg,
        "https://a05-after.example/",
        "the control after",
    )
    .await;
    stage.finish().await;
}

/// The egress allowlist create over the router: the control (an
/// acknowledged `https` `oidc_discovery` destination, 201 applied) before
/// and after; each of [`UNSAFE`] and [`WILDCARD`], acknowledged, is 400
/// `invalid_request` (the contract: a destination the IR-152 rule refuses,
/// after the 403 and the 422); a valid destination without the
/// acknowledgement, or with it `false`, is 422
/// `widening_not_acknowledged`. Each writes nothing.
#[tokio::test]
async fn a05_neg_egress_create_of_an_unsafe_or_unacknowledged_destination_is_refused_over_the_router()
 {
    egress_create(Leg::Router).await;
}

/// [`a05_neg_egress_create_of_an_unsafe_or_unacknowledged_destination_is_refused_over_the_router`]
/// over mutual TLS.
#[tokio::test]
async fn a05_neg_egress_create_of_an_unsafe_or_unacknowledged_destination_is_refused_over_tls() {
    egress_create(Leg::Tls).await;
}

// ---------------------------------------------------------------------------
// The keyset version create

// RFC 8037 appendix A (the Ed25519 key and its private `d`), RFC 7517
// appendix A (the P-256 key and its `d`), RFC 7638 section 3.1 (the RSA
// modulus): `security::a05`'s vectors.
const ED25519_X: &str = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";
pub(super) const ED25519_D: &str = "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A";
// The P-256 key is RFC 7517 A.1's matching pair, under the stage's seeded
// `kv_a1` kid and with its seeded public key: the overlap rule permits the
// same key and algorithm under the same ID (public-api.md, the keyset
// version create), so its public upload is accepted (the control) and its
// private upload is refused on the `d` alone, an otherwise valid key.
pub(super) const P256_X: &str = "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4";
pub(super) const P256_Y: &str = "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM";
pub(super) const P256_D: &str = "870MB6gfuTJ4HtUnUvYMyJpr5eUZNP4Bk43bVdj3eAE";
pub(super) const RSA_N: &str = "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw";

const DAY: u64 = 86_400;

/// The public Ed25519 key of every upload here and of
/// [`super::a05_binary`]'s.
pub(super) fn ed25519() -> Value {
    json!({"kty": "OKP", "crv": "Ed25519", "kid": "a05-ed25519", "x": ED25519_X})
}

fn p256() -> Value {
    json!({"kty": "EC", "crv": "P-256", "kid": "kv_a1", "x": P256_X, "y": P256_Y})
}

/// The public RSA key of the uploads here and of [`super::a05_binary`]'s.
pub(super) fn rsa() -> Value {
    json!({"kty": "RSA", "alg": "RS256", "kid": "a05-rsa", "n": RSA_N, "e": "AQAB"})
}

/// `key` with `member` set to `value`.
pub(super) fn with(mut key: Value, member: &str, value: Value) -> Value {
    key[member] = value;
    key
}

/// One refused keyset version upload, valid but for its one fault: what it
/// is, its keys and its `provenance`. The table of [`refused_uploads`] is
/// shared by the router and TLS tests here and the binary's
/// ([`super::a05_binary`]); each transport builds its own request from it
/// and checks its own answer.
pub(super) struct RefusedUpload {
    pub(super) what: String,
    pub(super) keys: Vec<Value>,
    pub(super) provenance: Value,
}

/// The code every [`RefusedUpload`] is refused with, whatever the gate
/// (the contract: "a refused upload, a private member in `provenance` ...
/// is 400 `invalid_request`").
pub(super) const UPLOAD_REFUSED: &str = "invalid_request";

/// The refused uploads, `p256` the transport's public P-256 key (its
/// stage decides the `kid`): a key with a private member (`OKP` `d`, `EC`
/// `d`, `RSA` `d`, `p`, `q`, `dp`, `dq`, `qi`, `oth`, an `oct` `k`); the
/// Ed25519 key with `jku`, `x5u`, `x5c` or an embedded `jwk`, or with `jku`
/// or `x5u` naming an unsafe URL (`http`, `file`, userinfo); the Ed25519
/// key before and after `p256` with its private `d` (the whole upload is
/// refused); a public set whose `provenance` names `d` inside an array.
pub(super) fn refused_uploads(p256: &Value) -> Vec<RefusedUpload> {
    let provenance = json!({"supplied_by": "a05"});
    let mut bad_keys: Vec<(String, Value)> = vec![
        (
            "the RFC 8037 Ed25519 private key (OKP d)".into(),
            with(ed25519(), "d", json!(ED25519_D)),
        ),
        (
            "the RFC 7517 P-256 private key (EC d)".into(),
            with(p256.clone(), "d", json!(P256_D)),
        ),
        (
            "an oct key (k)".into(),
            json!({"kty": "oct", "kid": "a05-oct", "k": P256_D}),
        ),
    ];
    for member in ["d", "p", "q", "dp", "dq", "qi"] {
        bad_keys.push((
            format!("an RSA key with {member}"),
            with(rsa(), member, json!(P256_D)),
        ));
    }
    // `oth` as RFC 7518 section 6.3.2.7 shapes it, without its own `d`.
    let oth = json!([{"r": P256_D, "t": P256_D}]);
    bad_keys.push(("an RSA key with oth".into(), with(rsa(), "oth", oth)));
    for (what, member, value) in [
        ("jku", "jku", json!("https://keys.a05.example/jwks.json")),
        ("x5u", "x5u", json!("https://keys.a05.example/cert.pem")),
        ("x5c", "x5c", json!(["MIIBszCCAVmgAwIBAgIUQ2VydGlmaWNhdGU"])),
        ("an embedded jwk", "jwk", ed25519()),
        (
            "jku of an http metadata URL",
            "jku",
            json!("http://169.254.169.254/latest/meta-data/"),
        ),
        (
            "x5u of a file URL",
            "x5u",
            json!("file:///etc/skyoauth/keys.pem"),
        ),
        (
            "jku with userinfo",
            "jku",
            json!("https://user:pw@keys.a05.example/jwks.json"),
        ),
    ] {
        bad_keys.push((
            format!("the Ed25519 key with {what}"),
            with(ed25519(), member, value),
        ));
    }
    let upload = |what: String, keys: Vec<Value>, provenance: &Value| RefusedUpload {
        what,
        keys,
        provenance: provenance.clone(),
    };
    let mut table: Vec<RefusedUpload> = bad_keys
        .into_iter()
        .map(|(what, key)| upload(format!("an upload of {what}"), vec![key], &provenance))
        .collect();
    // The good key next to a bad one, before and after it: the whole
    // upload is refused.
    let bad = with(p256.clone(), "d", json!(P256_D));
    for (what, keys) in [
        ("before", vec![ed25519(), bad.clone()]),
        ("after", vec![bad, ed25519()]),
    ] {
        let what = format!("an upload of the Ed25519 key {what} a P-256 private key");
        table.push(upload(what, keys, &provenance));
    }
    table.push(upload(
        "a public upload whose provenance holds a private member in an array".into(),
        vec![ed25519()],
        &json!({"supplied_by": "a05", "material": [{"d": ED25519_D}]}),
    ));
    table
}

/// `seconds` after the stage's bootstrap, in microseconds since the epoch.
fn micros(seconds: u64) -> i64 {
    let since = at(seconds).duration_since(UNIX_EPOCH).unwrap();
    i64::try_from(since.as_micros()).unwrap()
}

/// An acknowledged create of an enabled version of `keys`, valid for 30
/// days from the bootstrap, with `provenance`.
fn version_body(keys: Vec<Value>, provenance: Value) -> Value {
    json!({
        "public_jwks": {"keys": keys},
        "effective_at": micros(0),
        "expires_at": micros(30 * DAY),
        "status": "enabled",
        "provenance": provenance,
        "acknowledge_widening": true,
    })
}

fn versions_uri() -> String {
    KEYSET_VERSIONS
        .replace("{tenant}", "ten_a")
        .replace("{keyset}", "ks_a1")
}

fn version_create(body: &Value) -> Case {
    post(KEYSET_VERSIONS, versions_uri(), body)
}

/// The keyset version create's refusals, each acknowledged: the
/// [`refused_uploads`] (400); and the control's body without the
/// acknowledgement (422).
fn keyset_refusals() -> Vec<Refusal> {
    let mut table: Vec<Refusal> = refused_uploads(&p256())
        .into_iter()
        .map(|upload| {
            let case = version_create(&version_body(upload.keys, upload.provenance));
            refusal(upload.what, case, UPLOAD_REFUSED)
        })
        .collect();
    for (what, body) in unacknowledged(&control_version_body()) {
        let case = version_create(&body);
        let what = format!("the control's upload {what}");
        table.push(refusal(what, case, "widening_not_acknowledged"));
    }
    table
}

fn control_version_body() -> Value {
    version_body(
        vec![ed25519(), p256(), rsa()],
        json!({"supplied_by": "a05"}),
    )
}

/// The control: `ten_a`'s `trust_admin` uploads the public Ed25519, P-256
/// and RSA keys (the keys the refusals add a private or reference member
/// to), 201 applied, one new version, its object exactly the contract's
/// members (no key set) and read back as answered; its stored key set is
/// exactly those keys in byte-wise `kid` order, with no private member.
async fn keyset_control(stage: &Stage, leg: Leg, what: &str) {
    let case = version_create(&control_version_body());
    let created = (StatusCode::CREATED, "trust_keyset_version", 1);
    let object = assert_applied(stage, leg, TRUST_A, &case, created, what).await;
    let members: BTreeSet<&str> = object
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    let expected = [
        "id",
        "tenant_id",
        "keyset_id",
        "fingerprint",
        "effective_at",
        "expires_at",
        "status",
        "provenance",
        "revision",
    ];
    assert_eq!(members, BTreeSet::from(expected), "{what}: {object}");
    let id = object["id"].as_str().unwrap();
    let uri = KEYSET_VERSION
        .replace("{tenant}", "ten_a")
        .replace("{keyset}", "ks_a1")
        .replace("{version}", id);
    assert_eq!(
        leg.read(stage, TRUST_A, &uri).await,
        object,
        "{what}: read back"
    );
    let stored: String =
        sqlx::query_scalar("SELECT public_jwks::text FROM trust_keyset_version WHERE id = $1")
            .bind(id)
            .fetch_one(&stage.pool)
            .await
            .unwrap();
    let stored: Value = serde_json::from_str(&stored).unwrap();
    assert_no_private_member(&stored, what);
    assert_eq!(
        stored["keys"],
        json!([ed25519(), rsa(), p256()]),
        "{what}: {stored}"
    );
}

async fn keyset_create(leg: Leg) {
    let stage = stage(None).await;
    let table = keyset_refusals();
    keyset_control(&stage, leg, "the control before").await;
    assert_all_refused(&stage, leg, TRUST_A, &table, &versions_uri()).await;
    keyset_control(&stage, leg, "the control after").await;
    stage.finish().await;
}

/// The keyset version create over the router. The control: a public-only
/// Ed25519 (`OKP`), P-256 (`EC`) and RSA set with a 30-day window, acknowledged, 201 applied, its
/// object without the key set and read back so, before and after. Each
/// refused, 400 `invalid_request`, writing nothing (the contract: a refused
/// upload or a private member in `provenance`): a key with a private
/// member (`OKP` `d`, `EC` `d`, `RSA` `d`, `p`, `q`, `dp`, `dq`, `qi`,
/// `oth`, an `oct` `k`), alone or before or after the good key; the Ed25519 key with `jku`,
/// `x5u`, `x5c` or an embedded `jwk`, or with `jku` or `x5u` naming an
/// unsafe URL (`http`, `file`, userinfo); a public set whose `provenance`
/// names `d` inside an array. The control's body without the
/// acknowledgement, or with it `false`, is 422 `widening_not_acknowledged`.
#[tokio::test]
async fn a05_neg_keyset_upload_with_a_private_member_or_key_reference_is_refused_over_the_router() {
    keyset_create(Leg::Router).await;
}

/// [`a05_neg_keyset_upload_with_a_private_member_or_key_reference_is_refused_over_the_router`]
/// over mutual TLS.
#[tokio::test]
async fn a05_neg_keyset_upload_with_a_private_member_or_key_reference_is_refused_over_tls() {
    keyset_create(Leg::Tls).await;
}

// ---------------------------------------------------------------------------
// The trust source create and change

/// An acknowledged create of an enabled `oidc_discovery` source `name` on
/// `discovery_url`: `a49_wire`'s `source_writes` create body, renamed.
pub(super) fn oidc_body(name: &str, discovery_url: &str) -> Value {
    let [(_, _, create), _] = source_writes("ten_a", "");
    let mut body: Value = serde_json::from_str(&create).unwrap();
    assert_eq!(body["acknowledge_widening"], true);
    body["name"] = json!(name);
    body["discovery_url"] = json!(discovery_url);
    body
}

/// An acknowledged create of a `kubernetes_token_review` source `name` on
/// `endpoint` (the kind's members as the service tests set them).
pub(super) fn k8s_body(name: &str, endpoint: &str) -> Value {
    let mut body = oidc_body(name, UNLISTED);
    for (member, value) in [
        ("kind", json!("kubernetes_token_review")),
        ("exact_issuer", json!("https://kubernetes.default.svc")),
        ("discovery_url", Value::Null),
        ("token_review_endpoint", json!(endpoint)),
        ("ca_bundle_ref", json!("ca_k3s")),
        ("ca_fingerprint", json!("sha256:ca")),
        ("reviewer_credential_ref", json!("reviewer_k3s")),
        ("review_timeout_ms", json!(5000)),
        ("algorithms", Value::Null),
        ("assertion_profile", json!("projected_service_account")),
        ("replay_mode", json!("reusable")),
    ] {
        body[member] = value;
    }
    body
}

pub(super) fn sources_uri() -> String {
    TRUST_SOURCES.replace("{tenant}", "ten_a")
}

pub(super) fn source_uri(id: &str) -> String {
    TRUST_SOURCE
        .replace("{tenant}", "ten_a")
        .replace("{source}", id)
}

pub(super) fn source_create(body: &Value) -> Case {
    post(TRUST_SOURCES, sources_uri(), body)
}

/// The fifteen mutable members of a source (the contract's `PATCH` body).
const MUTABLE: [&str; 15] = [
    "name",
    "exact_issuer",
    "discovery_url",
    "token_review_endpoint",
    "ca_bundle_ref",
    "ca_fingerprint",
    "reviewer_credential_ref",
    "review_timeout_ms",
    "audiences",
    "algorithms",
    "proof_bounds",
    "assertion_profile",
    "stale_revocation_acknowledged",
    "replay_mode",
    "status",
];

/// The update of `stored` (a source as read) with `changes`, at its
/// revision, acknowledged when `acknowledged`.
fn update_body(stored: &Value, changes: &[(&str, Value)], acknowledged: bool) -> Value {
    let mut body = json!({"expected_revision": stored["revision"]});
    for member in MUTABLE {
        body[member] = stored[member].clone();
    }
    for (member, value) in changes {
        assert!(MUTABLE.contains(member), "{member}");
        body[*member] = value.clone();
    }
    if acknowledged {
        body["acknowledge_widening"] = json!(true);
    }
    body
}

pub(super) fn source_change(stored: &Value, changes: &[(&str, Value)], acknowledged: bool) -> Case {
    let id = stored["id"].as_str().unwrap();
    patch(
        TRUST_SOURCE,
        source_uri(id),
        &update_body(stored, changes, acknowledged),
    )
}

/// `ten_a`'s `trust_admin`'s `case` applies with `status`, changing one
/// source (`added` new rows) and the audit events: the source, read back as
/// answered.
pub(super) async fn source_applied(
    stage: &Stage,
    leg: Leg,
    case: &Case,
    (status, added): (StatusCode, i64),
    what: &str,
) -> Value {
    let applied = (status, "trust_source", added);
    let object = assert_applied(stage, leg, TRUST_A, case, applied, what).await;
    let id = object["id"].as_str().unwrap();
    let read = leg.read(stage, TRUST_A, &source_uri(id)).await;
    assert_eq!(read, object, "{what}: read back");
    object
}

/// The trust source create's refusals, each acknowledged and valid but for
/// its one fault (one name, which no source has).
fn source_create_refusals() -> Vec<Refusal> {
    let name = "a05-refused";
    let mut table = Vec::new();
    for (what, discovery_url) in [
        ("no entry", UNLISTED),
        ("only a disabled entry", DISABLED_DISCOVERY),
        ("only an enabled jwks entry", JWKS_ONLY),
        ("only an enabled token_review entry", TOKEN_REVIEW),
    ] {
        let case = source_create(&oidc_body(name, discovery_url));
        let what = format!("an oidc_discovery create whose discovery_url has {what}");
        table.push(refusal(what, case, "conflict"));
    }
    for (what, endpoint) in [
        ("no entry", UNLISTED_TOKEN_REVIEW),
        ("only an enabled oidc_discovery entry", EGRESS_DESTINATION),
    ] {
        let case = source_create(&k8s_body(name, endpoint));
        let what = format!("a kubernetes_token_review create whose endpoint has {what}");
        table.push(refusal(what, case, "conflict"));
    }
    // The contract orders the egress entries before the database's checks
    // (the create row: "... the names, the egress entries and the
    // database's checks"), so a create that also sets a member of another
    // kind, which the database refuses with 400, is the entry's 409.
    let mut body = oidc_body(name, UNLISTED);
    body["review_timeout_ms"] = json!(5000);
    let what = "an unlisted discovery_url and a member of another kind";
    table.push(refusal(what, source_create(&body), "conflict"));
    for (what, destination) in UNSAFE {
        let case = source_create(&oidc_body(name, destination));
        table.push(refusal(
            format!("a create on {what}"),
            case,
            "invalid_request",
        ));
        let case = source_create(&k8s_body(name, destination));
        let what = format!("a kubernetes_token_review create on {what}");
        table.push(refusal(what, case, "invalid_request"));
    }
    for (what, body) in unacknowledged(&oidc_body(name, EGRESS_DESTINATION)) {
        let what = format!("a create on egr_x's destination {what}");
        table.push(refusal(
            what,
            source_create(&body),
            "widening_not_acknowledged",
        ));
    }
    table
}

/// The controls of the create: an `oidc_discovery` source on egr_x's
/// destination and a `kubernetes_token_review` source on the enabled
/// `token_review` entry's, each 201 applied, read back as answered.
async fn source_create_controls(stage: &Stage, leg: Leg, tag: &str) -> Value {
    let what = format!("the oidc_discovery control {tag}");
    let case = source_create(&oidc_body(&format!("a05-oidc-{tag}"), EGRESS_DESTINATION));
    let oidc = source_applied(stage, leg, &case, (StatusCode::CREATED, 1), &what).await;
    assert_eq!(oidc["discovery_url"], EGRESS_DESTINATION, "{what}");
    let what = format!("the kubernetes_token_review control {tag}");
    let case = source_create(&k8s_body(&format!("a05-k8s-{tag}"), TOKEN_REVIEW));
    let k8s = source_applied(stage, leg, &case, (StatusCode::CREATED, 1), &what).await;
    assert_eq!(k8s["token_review_endpoint"], TOKEN_REVIEW, "{what}");
    oidc
}

async fn source_create_route(leg: Leg) {
    let stage = stage(None).await;
    seed_entries(&stage).await;
    let table = source_create_refusals();
    source_create_controls(&stage, leg, "before").await;
    assert_all_refused(&stage, leg, TRUST_A, &table, &sources_uri()).await;
    source_create_controls(&stage, leg, "after").await;
    stage.finish().await;
}

/// The trust source create over the router. The controls, before and
/// after: an `oidc_discovery` source whose `discovery_url` is the enabled
/// `oidc_discovery` entry `egr_x`'s destination, and a
/// `kubernetes_token_review` source on an enabled `token_review` entry, each
/// 201 applied and read back so. Each refused, writing nothing (the
/// contract: "a destination with no enabled egress allowlist entry of its
/// purpose 409 `conflict`"; IR-152): a `discovery_url` with no entry, with
/// only a disabled `oidc_discovery` entry, with only an enabled `jwks` or
/// `token_review` entry; a `token_review_endpoint` with no entry or only an
/// `oidc_discovery` one; and a `discovery_url` with no entry on a create
/// that also sets `review_timeout_ms`, a member of another kind, 409 too,
/// the egress entries coming before the database's checks. Each of
/// [`UNSAFE`] as either member is 400 `invalid_request`; egr_x's create
/// without the acknowledgement, or with it `false`, is 422.
#[tokio::test]
async fn a05_neg_trust_source_create_without_an_enabled_matching_egress_entry_is_refused_over_the_router()
 {
    source_create_route(Leg::Router).await;
}

/// [`a05_neg_trust_source_create_without_an_enabled_matching_egress_entry_is_refused_over_the_router`]
/// over mutual TLS.
#[tokio::test]
async fn a05_neg_trust_source_create_without_an_enabled_matching_egress_entry_is_refused_over_tls()
{
    source_create_route(Leg::Tls).await;
}

/// The change's refusals of `stored` (an enabled `oidc_discovery` source on
/// [`SECOND_DISCOVERY`]), each acknowledged and valid but for its one fault.
fn source_change_refusals(stored: &Value) -> Vec<Refusal> {
    let mut table = Vec::new();
    for (what, destination) in [
        ("no entry", UNLISTED),
        ("only a disabled entry", DISABLED_DISCOVERY),
        ("only an enabled jwks entry", JWKS_ONLY),
        ("only an enabled token_review entry", TOKEN_REVIEW),
    ] {
        let case = source_change(stored, &[("discovery_url", json!(destination))], true);
        table.push(refusal(
            format!("a change to a discovery_url with {what}"),
            case,
            "conflict",
        ));
    }
    // As for the create ("the other errors are the create's"): the entries
    // before the database's check of a member of another kind.
    let changes = [
        ("discovery_url", json!(UNLISTED)),
        ("review_timeout_ms", json!(5000)),
    ];
    let case = source_change(stored, &changes, true);
    let what = "a change to an unlisted discovery_url and a member of another kind";
    table.push(refusal(what, case, "conflict"));
    for (what, destination) in UNSAFE {
        let case = source_change(stored, &[("discovery_url", json!(destination))], true);
        table.push(refusal(
            format!("a change to {what}"),
            case,
            "invalid_request",
        ));
    }
    let changes = [("discovery_url", json!(EGRESS_DESTINATION))];
    let case = source_change(stored, &changes, false);
    let what = "a change to egr_x's destination without acknowledge_widening";
    table.push(refusal(what, case, "widening_not_acknowledged"));
    table
}

/// The change of `stored` to `destination`, acknowledged: 200 applied, the
/// revision one more, read back so.
async fn source_moved(
    stage: &Stage,
    leg: Leg,
    stored: &Value,
    destination: &str,
    what: &str,
) -> Value {
    let case = source_change(stored, &[("discovery_url", json!(destination))], true);
    let moved = source_applied(stage, leg, &case, (StatusCode::OK, 0), what).await;
    assert_eq!(moved["discovery_url"], destination, "{what}");
    assert_eq!(moved["revision"], stored["revision"].as_i64().unwrap() + 1);
    moved
}

async fn source_change_route(leg: Leg) {
    let stage = stage(None).await;
    seed_entries(&stage).await;
    let created = source_create_controls(&stage, leg, "created").await;
    let moved = source_moved(
        &stage,
        leg,
        &created,
        SECOND_DISCOVERY,
        "the control before",
    )
    .await;
    let id = moved["id"].as_str().unwrap();
    let table = source_change_refusals(&moved);
    assert_all_refused(&stage, leg, TRUST_A, &table, &source_uri(id)).await;
    assert_eq!(leg.read(&stage, TRUST_A, &source_uri(id)).await, moved);
    let back = source_moved(&stage, leg, &moved, EGRESS_DESTINATION, "the control after").await;

    // egr_x disabled by the instance security_admin (never gated): a
    // rename that leaves discovery_url unchanged, then a disable-only
    // update, each 200 applied (IR-152: "A disable, or a write that leaves
    // both fields unchanged, MUST NOT be rejected for a missing or disabled
    // entry").
    let entry = Case {
        method: Method::PATCH,
        route: EGRESS_ENTRY,
        uri: EGRESS_ENTRY.replace("{entry}", EGRESS_ID),
        body: json!({"status": "disabled", "expected_revision": 1}).to_string(),
    };
    let disabled = (StatusCode::OK, "egress_allowlist_entry", 0);
    let object = assert_applied(&stage, leg, SEC, &entry, disabled, "egr_x's disable").await;
    assert_eq!(object["status"], "disabled");
    let case = source_change(&back, &[("name", json!("a05-renamed"))], true);
    let what = "a rename through the disabled egr_x";
    let renamed = source_applied(&stage, leg, &case, (StatusCode::OK, 0), what).await;
    assert_eq!(renamed["name"], "a05-renamed", "{what}");
    assert_eq!(
        renamed["revision"],
        back["revision"].as_i64().unwrap() + 1,
        "{what}"
    );
    assert_eq!(renamed["discovery_url"], EGRESS_DESTINATION);
    let case = source_change(&renamed, &[("status", json!("disabled"))], false);
    let what = "a disable-only update through the disabled egr_x";
    let off = source_applied(&stage, leg, &case, (StatusCode::OK, 0), what).await;
    assert_eq!(off["status"], "disabled");
    assert_eq!(off["revision"], renamed["revision"].as_i64().unwrap() + 1);
    stage.finish().await;
}

/// The trust source change over the router, on the source the create
/// control wrote (on egr_x's destination). The control before: its
/// `discovery_url` moved to a second enabled `oidc_discovery` entry's
/// destination, 200 applied; the control after: moved back, 200 applied.
/// Between them, each refused, writing nothing, the source read back
/// exactly as before: a `discovery_url` changed to one with no entry, only
/// a disabled entry, or only a `jwks` or `token_review` entry, 409
/// `conflict` (also when the change sets `review_timeout_ms`, a member of
/// another kind, too); each of [`UNSAFE`], 400 `invalid_request`; a change
/// without the acknowledgement, 422. Then, egr_x disabled by the instance
/// `security_admin`, a rename that leaves `discovery_url` unchanged and a
/// disable-only update are each 200 applied (IR-152).
#[tokio::test]
async fn a05_neg_trust_source_change_without_an_enabled_matching_egress_entry_is_refused_over_the_router()
 {
    source_change_route(Leg::Router).await;
}

/// [`a05_neg_trust_source_change_without_an_enabled_matching_egress_entry_is_refused_over_the_router`]
/// over mutual TLS.
#[tokio::test]
async fn a05_neg_trust_source_change_without_an_enabled_matching_egress_entry_is_refused_over_tls()
{
    source_change_route(Leg::Tls).await;
}
