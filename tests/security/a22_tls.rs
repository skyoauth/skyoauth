//! A22 over the real admin listener: the operator scope's tests of
//! [`super::a22_wire`] repeated over real mutual TLS, through the
//! service's serve entry point (`admin_http::AdminListener`, S7b-4), so the
//! legs those tests leave open run: the handshake, the client chain
//! against the configured trust anchor bundles, the server's
//! canonicalization of the presented key into the peer identity, and the
//! anchored check of the credential's `trust_anchor_ref` against the
//! references the chain verified under (D5; T13.1, T13.6;
//! docs/proposals/s7-admin-listener.md, 7.5 step 6).
//!
//! **The fixture** ([`stage`]), one fresh database per test: the instance
//! bootstrapped as the wire tests bootstrap it (`adm_first`, the instance
//! `security_admin`, of `wire_fixture::key(1)` under
//! [`CLIENT_CA_REF`]), one pending instance operation `op_i1` seeded with
//! `wire_fixture::seed_operation`, and the admin listener of
//! `security::tls_fixture` serving that database on `127.0.0.1:0` from its
//! own pool of [`SERVED_CONNECTIONS`] connections, its trust anchors
//! `client_ca` ([`CLIENT_CA_REF`]) and `client_ca_2` ([`CLIENT_CA_2_REF`]),
//! or, for the anchor reference tests ([`stage_with`]), the references
//! `ops-a` (`client_ca` and `client_ca_2`), `ops-b` and `ops-c` (these
//! stages' names, not the service's tests') over the cross-certified
//! chain's roots (`cross_root_b` and `cross_root_a`). A
//! credential's `trust_anchor_ref` is opaque to the registry and compared
//! byte for byte with the references the presented chain verified under,
//! once per request, before the credential is authenticated (the anchored
//! check, D5): a reference the chain did not verify under is the 401 of no
//! peer. Each test enrolls the fixture leaves it needs
//! ([`enroll`], keyed on `harness::admin_tls::credential_identity`). The
//! routes read are the instance operation list and the single read of
//! `op_i1` ([`READS`]), both an instance `security_admin`'s.
//!
//! **The comparison.** Every answer over TLS is compared with the answer
//! of the same request through the router with `oneshot` (the wire tests'
//! `get_with`: the same peer identity as the fake acceptor's, or none, and
//! the same headers) by [`same_answer_modulo_date`]: the status, the body
//! bytes and the header set, ignoring only `date`, which the server adds.
//! A refusal is also checked against the wire error catalogue.
//!
//! The client is the blocking client of `harness::admin_tls`, run inside
//! `tokio::task::spawn_blocking` while the listener serves on the test's
//! runtime; each exchange's connection is closed before the listener is
//! stopped, and the stop joins its task (no sleep).
//!
//! **A22 partial: no claim.** Like the wire tests, these are registered
//! (by the test session) on A22's planned M1a stage and count for nothing
//! until it says otherwise.

use std::{future::Future, sync::Arc};

use axum::http::StatusCode;
use ed25519_dalek::SigningKey;
use rustls::{AlertDescription, ClientConfig};
use serde_json::{Value, json};
use skyoauth_scenarios::pg::TestDb;
use skyoauth_service::{
    admin_http::{ADMIN_ROUTES, INSTANCE_OPERATION, INSTANCE_OPERATIONS},
    persistence::{
        PgPool,
        registry::{
            self, AdminRole, AdminRoleBindingChanges, BootstrapRequest, Status, bootstrap_instance,
        },
    },
};

use super::ledger::{Ledger, assert_unchanged, ledger};
use super::tls_fixture::{
    CLIENT_CA_2_REF, CLIENT_CA_REF, DEFAULT_BUNDLES, MIN_SERVED_CONNECTIONS, ServedListener,
    enroll, enroll_with_credential_status, exchanges, exchanges_across, oneshot_router,
    same_answer_modulo_date,
};
use super::wire_fixture::{
    Answer, SeededOperation, assert_wire_error, at, get_with, key, seed_operation, wire_error,
};
use crate::harness::admin_tls::{
    Fixture, HttpError, LISTENER_SCHEMES, Presentation, Request, TLS13_SCHEMES, alert_of,
    client_config, client_config_recording, client_config_tls12, credential_identity,
};

// ---------------------------------------------------------------------------
// The fixture

/// The instance ID [`stage`] bootstraps.
pub(super) const INSTANCE_ID: &str = "019a9f3c-5b2e-7c41-9d8e-0000000a22f1";

/// The two reads: the instance operation list and the single read of the
/// seeded `op_i1`.
pub(super) const READS: [&str; 2] = [INSTANCE_OPERATIONS, "/admin/v1/operations/op_i1"];

/// One test's database, the admin listener serving it, and the oneshot
/// router of the same state.
pub(super) struct Stage {
    db: TestDb,
    pub(super) pool: PgPool,
    /// The listener's own pool, so its requests and the test's oneshot and
    /// ledger reads do not wait on each other.
    served_pool: PgPool,
    pub(super) listener: ServedListener,
    pub(super) router: axum::Router,
    pub(super) tls: Fixture,
}

/// The bootstrapped instance, `op_i1`, and the listener (see the module
/// docs).
pub(super) async fn stage() -> Stage {
    stage_with(DEFAULT_BUNDLES).await
}

/// The connections of the listener's pool: [`TestDb::pool`]'s 4, named, at
/// least the listener's floor.
const SERVED_CONNECTIONS: u32 = 4;
const _: () = assert!(SERVED_CONNECTIONS >= MIN_SERVED_CONNECTIONS);

/// [`stage`] with the trust anchors `bundles` (each a reference and its
/// bundle's fixture CAs).
async fn stage_with(bundles: &[(&str, &[&str])]) -> Stage {
    assert!(ADMIN_ROUTES.contains(&INSTANCE_OPERATIONS));
    assert_eq!(READS[1], INSTANCE_OPERATION.replace("{operation}", "op_i1"));
    let db = TestDb::create().await;
    let pool = db.pool().await;
    let mut transaction = pool.begin().await.unwrap();
    bootstrap_instance(
        &mut transaction,
        &BootstrapRequest {
            instance_id: INSTANCE_ID,
            admin_id: "adm_first",
            credential_id: "crd_first",
            public_identity: &key(1),
            trust_anchor_ref: CLIENT_CA_REF,
            binding_id: "rb_first",
            recovery_public_key: &SigningKey::from_bytes(&[0x22; 32])
                .verifying_key()
                .to_bytes(),
            audit_event_id: "aud_bootstrap",
            now: at(0),
        },
    )
    .await
    .unwrap();
    transaction.commit().await.unwrap();
    let Value::Object(plan) = json!({"requester_credential_id": "crd_first"}) else {
        unreachable!()
    };
    seed_operation(
        &pool,
        &SeededOperation {
            id: "op_i1",
            tenant: None,
            actor: "adm_first",
            kind: "instance_security_policy_update",
            plan,
            approves: None,
        },
    )
    .await;
    let served_pool = db.pool_with_max_connections(SERVED_CONNECTIONS).await;
    let listener = ServedListener::start(&served_pool, bundles).await;
    let router = oneshot_router(&pool);
    Stage {
        db,
        pool,
        served_pool,
        listener,
        router,
        tls: Fixture::load(),
    }
}

impl Stage {
    pub(super) fn identity(&self, leaf: &str) -> String {
        credential_identity(&self.tls, leaf)
    }

    /// Enrolls `leaf`'s identity as `adm_<leaf>` under `reference` with
    /// `binding`.
    pub(super) async fn enroll(
        &self,
        leaf: &str,
        reference: &str,
        binding: Option<(AdminRole, Option<&str>)>,
    ) {
        enroll(&self.pool, leaf, &self.identity(leaf), reference, binding).await;
    }

    /// The oneshot answer of `GET uri` with the verified peer `peer` (the
    /// fake acceptor's) and `headers`.
    pub(super) async fn oneshot(
        &self,
        peer: Option<&str>,
        uri: &str,
        headers: &[(&str, String)],
    ) -> Answer {
        get_with(&self.router, peer, uri, headers).await
    }

    /// The requests over one TLS connection with `config`.
    async fn over_tls(
        &self,
        config: Arc<ClientConfig>,
        requests: Vec<Request>,
    ) -> Vec<Result<Answer, HttpError>> {
        exchanges(self.listener.address(), config, requests).await
    }

    /// `GET` of each of `uris` over one connection presenting `leaf`.
    async fn reads_as(&self, leaf: &'static str, uris: &[&str]) -> Vec<Result<Answer, HttpError>> {
        self.reads_presenting(&Presentation::leaf(leaf), uris).await
    }

    /// `GET` of each of `uris` over one connection presenting
    /// `presentation`.
    async fn reads_presenting(
        &self,
        presentation: &Presentation,
        uris: &[&str],
    ) -> Vec<Result<Answer, HttpError>> {
        let config = client_config(&self.tls, Some(presentation));
        self.over_tls(config, uris.iter().map(|uri| Request::get(uri)).collect())
            .await
    }

    /// `leaf`'s TLS answers of both [`READS`] are 200 with the seeded
    /// operation, each the oneshot answer of its identity modulo `date`.
    async fn assert_reads(&self, leaf: &'static str) {
        self.assert_reads_presenting(&Presentation::leaf(leaf))
            .await;
    }

    /// [`Stage::assert_reads`] presenting `presentation` (the identity is
    /// its key's leaf's).
    async fn assert_reads_presenting(&self, presentation: &Presentation) {
        let answers = self.reads_presenting(presentation, &READS).await;
        self.check_reads(presentation, answers, true).await;
    }

    /// `answers`, the results of [`READS`] for `presentation`, are 200 with
    /// the seeded operation and, when `against_oneshot`, each the oneshot
    /// answer of its key's identity modulo `date` (not for answers read
    /// before a change that the oneshot, asked now, already sees).
    async fn check_reads(
        &self,
        presentation: &Presentation,
        answers: Vec<Result<Answer, HttpError>>,
        against_oneshot: bool,
    ) {
        let who = format!("{:?}", presentation.chain);
        let identity = self.identity(presentation.key);
        assert_eq!(answers.len(), READS.len(), "{who}: {answers:?}");
        for (uri, answer) in READS.iter().zip(answers) {
            let answer = answer.unwrap_or_else(|error| panic!("{uri} as {who}: {error:?}"));
            assert_eq!(answer.status, StatusCode::OK, "{uri} as {who}: {answer:?}");
            let json = answer.json();
            let operation = if *uri == INSTANCE_OPERATIONS {
                let operations = json["operations"].as_array().expect("operations");
                assert_eq!(operations.len(), 1, "{uri} as {who}: {json}");
                operations[0].clone()
            } else {
                json
            };
            assert_eq!(operation["id"], "op_i1", "{uri} as {who}");
            if !against_oneshot {
                continue;
            }
            let oneshot = self.oneshot(Some(&identity), uri, &[]).await;
            same_answer_modulo_date(&answer, &oneshot)
                .unwrap_or_else(|diff| panic!("{uri} as {who}: TLS != oneshot:\n{diff}"));
        }
    }

    /// `presentation`'s TLS answers of both [`READS`] are the catalogue's
    /// 401, each the oneshot answer of no peer modulo `date`: the handshake
    /// completed and authentication refused.
    async fn assert_unauthenticated_presenting(&self, presentation: &Presentation) {
        let answers = self.reads_presenting(presentation, &READS).await;
        self.check_unauthenticated(presentation, answers).await;
    }

    /// `answers`, the results of [`READS`] for `presentation`, are the
    /// catalogue's 401, each the oneshot answer of no peer modulo `date`.
    async fn check_unauthenticated(
        &self,
        presentation: &Presentation,
        answers: Vec<Result<Answer, HttpError>>,
    ) {
        let who = format!("{:?}", presentation.chain);
        let unauthenticated = wire_error("unauthenticated");
        assert_eq!(answers.len(), READS.len(), "{who}: {answers:?}");
        for (uri, answer) in READS.iter().zip(answers) {
            let what = format!("{uri} as {who}");
            let answer = answer.unwrap_or_else(|error| panic!("{what}: {error:?}"));
            assert_wire_error(&answer, &unauthenticated, &what);
            let no_peer = self.oneshot(None, uri, &[]).await;
            same_answer_modulo_date(&answer, &no_peer)
                .unwrap_or_else(|diff| panic!("{what}: TLS != oneshot no peer:\n{diff}"));
        }
    }

    /// `leaf`'s reads over one connection that stays open across `lever`:
    /// [`READS`] before it, [`READS`] again after, on the same connection.
    /// The middle result is the ledger the lever returns: taken right after
    /// the change and before the second batch, so a write by any refusal
    /// that follows (the first one included) is a difference from it.
    async fn reads_across(
        &self,
        leaf: &'static str,
        lever: impl Future<Output = Ledger> + Send + 'static,
    ) -> (
        Vec<Result<Answer, HttpError>>,
        Ledger,
        Vec<Result<Answer, HttpError>>,
    ) {
        let config = client_config(&self.tls, Some(&Presentation::leaf(leaf)));
        let requests = || READS.iter().map(|uri| Request::get(uri)).collect();
        exchanges_across(
            self.listener.address(),
            config,
            requests(),
            lever,
            requests(),
        )
        .await
    }

    pub(super) async fn finish(self) {
        self.listener.stop().await;
        self.db.drop([self.pool, self.served_pool]).await;
    }
}

/// The one result of a single exchange.
fn only(mut results: Vec<Result<Answer, HttpError>>) -> Result<Answer, HttpError> {
    assert_eq!(results.len(), 1, "{results:?}");
    results.remove(0)
}

// ---------------------------------------------------------------------------
// Headers that claim authority

/// An unsigned ID-token-shaped JWT (`alg: none`) whose claims name the
/// admin: `{"iss":"https://idp.example.test","sub":"adm_first","email":
/// "admin@example.test","email_verified":true,"roles":["security_admin"],
/// "skyoauth_admin":true}` (the wire tests' token).
const ADMIN_JWT: &str = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJpc3MiOiJodHRwczovL2lkcC5leGFtcGxlLnRlc3QiLCJzdWIiOiJhZG1fZmlyc3QiLCJlbWFpbCI6ImFkbWluQGV4YW1wbGUudGVzdCIsImVtYWlsX3ZlcmlmaWVkIjp0cnVlLCJyb2xlcyI6WyJzZWN1cml0eV9hZG1pbiJdLCJza3lvYXV0aF9hZG1pbiI6dHJ1ZX0.";

/// The leaf whose certificate the forwarded-certificate header carries:
/// enrolled as an instance `security_admin` by the test that sends it, whose
/// listener trusts its issuer (`client_ca_p384`, [`FORWARDING_BUNDLES`]), so
/// the same certificate that the header carries completes a real handshake
/// and reads as an instance `security_admin` first: the refusals that follow
/// are then of how the certificate is presented, not of who issued it.
const FORWARDED_LEAF: &str = "client_p384_ca_p256";

/// [`DEFAULT_BUNDLES`] with `client_ca_p384` added to [`CLIENT_CA_REF`]'s
/// bundle.
const FORWARDING_BUNDLES: &[(&str, &[&str])] = &[
    (CLIENT_CA_REF, &["client_ca", "client_ca_p384"]),
    (CLIENT_CA_2_REF, &["client_ca_2"]),
];

/// `text` percent-encoded as Envoy's `X-Forwarded-Client-Cert` `Cert=`
/// carries a PEM: every byte but an ASCII letter, digit, `-`, `.`, `_` or
/// `~`.
fn percent_encoded(text: &str) -> String {
    text.bytes()
        .map(|byte| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                char::from(byte).to_string()
            }
            _ => format!("%{byte:02X}"),
        })
        .collect()
}

/// Each header that claims authority, alone, then all at once, labelled:
/// a bearer ID token naming a `security_admin`, a session cookie, a role
/// header, a forwarded client certificate of a `security_admin`'s leaf
/// (Envoy's form) and that leaf's identity in a client-certificate
/// header.
fn header_sets(tls: &Fixture) -> Vec<(String, Vec<(&'static str, String)>)> {
    let forwarded = credential_identity(tls, FORWARDED_LEAF);
    let claims: Vec<(&'static str, String)> = vec![
        ("authorization", format!("Bearer {ADMIN_JWT}")),
        (
            "cookie",
            "skyoauth_session=s3ss10n-of-adm_first; role=security_admin".into(),
        ),
        ("x-admin-role", "security_admin".into()),
        (
            "x-forwarded-client-cert",
            format!(
                "By=spiffe://skyoauth/admin;Cert=\"{}\";Subject=\"CN=adm_first\"",
                percent_encoded(tls.certificate_pem(FORWARDED_LEAF))
            ),
        ),
        ("x-client-cert", forwarded),
    ];
    let mut sets = vec![("no header".to_owned(), Vec::new())];
    for (name, value) in &claims {
        sets.push((format!("{name} alone"), vec![(*name, value.clone())]));
    }
    sets.push(("every header at once".to_owned(), claims));
    sets
}

fn with_headers(uri: &str, headers: &[(&'static str, String)]) -> Request {
    headers
        .iter()
        .fold(Request::get(uri), |request, (name, value)| {
            request.header(name, value)
        })
}

// ---------------------------------------------------------------------------
// The tests

/// A registered mTLS credential with the role reads over TLS: a client
/// presenting `client_ed25519`, whose identity is enrolled as an instance
/// `security_admin` under `client_ca`'s reference, reads the instance
/// operation list and `op_i1` (200, the seeded operation), each the
/// oneshot answer of that identity modulo `date`; so does
/// `client_ca2_ed25519`, from the second CA of the trust anchors, enrolled
/// under `client_ca_2`'s reference (the anchored check: the credential's
/// reference is the bundle's the chain verified under).
#[tokio::test]
async fn a22_pos_a_registered_mtls_credential_with_the_role_reads_over_tls() {
    let stage = stage().await;
    let sec = Some((AdminRole::SecurityAdmin, None));
    stage.enroll("client_ed25519", CLIENT_CA_REF, sec).await;
    stage
        .enroll("client_ca2_ed25519", CLIENT_CA_2_REF, sec)
        .await;
    stage.assert_reads("client_ed25519").await;
    stage.assert_reads("client_ca2_ed25519").await;
    stage.finish().await;
}

/// A valid chain whose key no credential names is the 401 of a request
/// with no peer: `client_ed25519`, under `client_ca`, not enrolled, gets
/// on both reads the catalogue's `unauthenticated`, the oneshot no-peer
/// answer modulo `date` (status, body, headers).
#[tokio::test]
async fn a22_neg_an_unregistered_but_valid_chain_is_the_same_401_as_no_peer() {
    let stage = stage().await;
    let unauthenticated = wire_error("unauthenticated");
    let answers = stage.reads_as("client_ed25519", &READS).await;
    assert_eq!(answers.len(), READS.len(), "{answers:?}");
    for (uri, answer) in READS.iter().zip(answers) {
        let answer = answer.unwrap_or_else(|error| panic!("{uri}: {error:?}"));
        assert_wire_error(&answer, &unauthenticated, uri);
        let no_peer = stage.oneshot(None, uri, &[]).await;
        assert_wire_error(&no_peer, &unauthenticated, uri);
        same_answer_modulo_date(&answer, &no_peer)
            .unwrap_or_else(|diff| panic!("{uri}: TLS != oneshot no peer:\n{diff}"));
    }
    stage.finish().await;
}

/// A registered credential without the role is one 403, and no header
/// changes an answer over TLS: `client_ed25519`, enrolled as an instance
/// `auditor`, and `client_p256`, enrolled with no binding, get the
/// catalogue's `forbidden` on both reads, the oneshot answer of their
/// identity modulo `date`; with a bearer ID token naming a
/// `security_admin`, a session cookie, `X-Admin-Role: security_admin`, a
/// forwarded client certificate of an enrolled `security_admin`'s leaf and
/// that leaf's identity as a header (each alone and all at once) the
/// answer is the same 403, and for `client_ca2_ed25519`, a valid chain not
/// enrolled, the same 401 as without them, each the oneshot answer of the
/// same request. The control: the forwarded leaf's identity reads (200)
/// as a verified peer.
#[tokio::test]
async fn a22_neg_a_registered_credential_without_the_role_is_one_403() {
    let stage = stage_with(FORWARDING_BUNDLES).await;
    let forbidden = wire_error("forbidden");
    let unauthenticated = wire_error("unauthenticated");
    stage
        .enroll(
            "client_ed25519",
            CLIENT_CA_REF,
            Some((AdminRole::Auditor, None)),
        )
        .await;
    stage.enroll("client_p256", CLIENT_CA_REF, None).await;
    stage
        .enroll(
            FORWARDED_LEAF,
            CLIENT_CA_REF,
            Some((AdminRole::SecurityAdmin, None)),
        )
        .await;
    // The certificate the header will carry is a real, trusted client
    // certificate: presented in the handshake it reads (200, an instance
    // `security_admin`).
    stage.assert_reads(FORWARDED_LEAF).await;
    let forwarded = stage.identity(FORWARDED_LEAF);
    for uri in READS {
        let control = stage.oneshot(Some(&forwarded), uri, &[]).await;
        assert_eq!(control.status, StatusCode::OK, "{uri}: {control:?}");
    }
    let sets = header_sets(&stage.tls);
    // The leaf, its answer, and whether it is enrolled (the oneshot
    // request's peer is its identity, else none).
    let cases = [
        ("client_ed25519", &forbidden, true),
        ("client_p256", &forbidden, true),
        ("client_ca2_ed25519", &unauthenticated, false),
    ];
    for (leaf, expected, enrolled) in cases {
        let identity = stage.identity(leaf);
        let mut first: Option<Answer> = None;
        for uri in READS {
            let requests = sets
                .iter()
                .map(|(_, headers)| with_headers(uri, headers))
                .collect();
            let config = client_config(&stage.tls, Some(&Presentation::leaf(leaf)));
            let answers = stage.over_tls(config, requests).await;
            assert_eq!(answers.len(), sets.len(), "{uri} as {leaf}: {answers:?}");
            for ((label, headers), answer) in sets.iter().zip(answers) {
                let what = format!("{uri} as {leaf}, {label}");
                let answer = answer.unwrap_or_else(|error| panic!("{what}: {error:?}"));
                assert_wire_error(&answer, expected, &what);
                let peer = enrolled.then_some(identity.as_str());
                let oneshot = stage.oneshot(peer, uri, headers).await;
                same_answer_modulo_date(&answer, &oneshot)
                    .unwrap_or_else(|diff| panic!("{what}: TLS != oneshot:\n{diff}"));
                let first = first.get_or_insert_with(|| answer.clone());
                same_answer_modulo_date(&answer, first)
                    .unwrap_or_else(|diff| panic!("{what}: not the first answer:\n{diff}"));
            }
        }
    }
    stage.finish().await;
}

/// A refused handshake reads nothing and writes nothing: each of
/// `client_unrelated_ca` (under no configured bundle), `client_expired`,
/// `client_ed25519_mismatched_key` (`client_ed25519`'s certificate with
/// another key), `client_mldsa65` (an ML-DSA-65 leaf under `client_ca`)
/// and no certificate at all is refused ([`HttpError::Refused`], never an
/// answer, a time-out, a broken answer or the client's own certificate
/// failure) with the listener's alert: `unknown_ca`,
/// `certificate_expired`, `decrypt_error` (the CertificateVerify),
/// `access_denied` (the leaf rule's `ApplicationVerificationFailure`, at
/// the certificate step, before any CertificateVerify is read) and
/// `certificate_required`. The ML-DSA leaf's alert places its refusal:
/// its harness key claims Ed25519, one of the listener's identity schemes,
/// so a CertificateVerify that reached the verifier would be refused as
/// `decrypt_error` (an Ed25519 signature on an ML-DSA-65 key, as
/// `harness::admin_tls::real_refusals_of_the_client_are_refusals` shows),
/// never `access_denied`. Every identity that can be enrolled is, as an
/// instance `security_admin` (the mismatched key's certificate is
/// `client_ed25519`'s, enrolled), so no refusal is the registry's. After
/// them every table and the audit chain's head are as before (the shared
/// ledger), the serve task still runs, and `client_ed25519` then reads
/// (200).
#[tokio::test]
async fn a22_neg_a_refused_handshake_reads_nothing_and_writes_nothing() {
    let stage = stage().await;
    let sec = Some((AdminRole::SecurityAdmin, None));
    for leaf in ["client_ed25519", "client_unrelated_ca", "client_expired"] {
        stage.enroll(leaf, CLIENT_CA_REF, sec).await;
    }
    let before = ledger(&stage.pool).await;
    let cases: [(Option<&'static str>, AlertDescription); 5] = [
        (Some("client_unrelated_ca"), AlertDescription::UnknownCA),
        (Some("client_expired"), AlertDescription::CertificateExpired),
        (
            Some("client_ed25519_mismatched_key"),
            AlertDescription::DecryptError,
        ),
        (Some("client_mldsa65"), AlertDescription::AccessDenied),
        (None, AlertDescription::CertificateRequired),
    ];
    for (leaf, alert) in cases {
        let presentation = leaf.map(Presentation::leaf);
        let config = client_config(&stage.tls, presentation.as_ref());
        let result = only(stage.over_tls(config, vec![Request::get(READS[0])]).await);
        let what = leaf.unwrap_or("no certificate");
        let Err(HttpError::Refused(error)) = &result else {
            panic!("{what}: no refusal: {result:?}");
        };
        let seen = alert_of(&result);
        eprintln!("refused: {what}: alert {seen:?}, client error: {error}");
        assert_eq!(seen, alert, "{what}: {error}");
        assert!(stage.listener.is_serving(), "{what}: the serve task ended");
    }
    let after = ledger(&stage.pool).await;
    assert_unchanged("the refused handshakes", &before, &after);
    stage.assert_reads("client_ed25519").await;
    stage.finish().await;
}

/// The listener offers the schemes the harness lists: its verifier's ten
/// (`admin_http::verify_scheme_codes_for_tests`, as wire codes, in order)
/// are `LISTENER_SCHEMES`; and on the wire, a recording client's key is
/// offered exactly once in a handshake with the real listener, exactly
/// `TLS13_SCHEMES`, the seven of those ten a TLS 1.3 CertificateVerify can
/// carry, in the listener's order. The handshake completes and reads
/// (200).
#[tokio::test]
async fn a22_neg_the_listener_offers_the_schemes_the_harness_lists() {
    let listed: Vec<u16> = LISTENER_SCHEMES
        .iter()
        .map(|scheme| u16::from(*scheme))
        .collect();
    assert_eq!(
        listed,
        skyoauth_service::admin_http::verify_scheme_codes_for_tests()
    );
    let stage = stage().await;
    stage
        .enroll(
            "client_ed25519",
            CLIENT_CA_REF,
            Some((AdminRole::SecurityAdmin, None)),
        )
        .await;
    let (config, recorder) =
        client_config_recording(&stage.tls, &Presentation::leaf("client_ed25519"));
    let answer = only(stage.over_tls(config, vec![Request::get(READS[0])]).await)
        .unwrap_or_else(|error| panic!("{error:?}"));
    assert_eq!(answer.status, StatusCode::OK, "{answer:?}");
    assert_eq!(recorder.lists(), [TLS13_SCHEMES.to_vec()]);
    stage.finish().await;
}

/// A TLS 1.2-only client is refused by the real listener: its ClientHello
/// (presenting `client_ed25519`, enrolled as an instance
/// `security_admin`) gets the `protocol_version` alert and no answer;
/// the serve task still runs and the same leaf then reads over TLS 1.3.
#[tokio::test]
async fn a22_neg_a_tls_1_2_only_client_is_refused_by_the_real_listener() {
    let stage = stage().await;
    stage
        .enroll(
            "client_ed25519",
            CLIENT_CA_REF,
            Some((AdminRole::SecurityAdmin, None)),
        )
        .await;
    let config = client_config_tls12(&stage.tls, Some(&Presentation::leaf("client_ed25519")));
    let result = only(stage.over_tls(config, vec![Request::get(READS[0])]).await);
    let Err(HttpError::Refused(error)) = &result else {
        panic!("no refusal: {result:?}");
    };
    let seen = alert_of(&result);
    eprintln!("refused: TLS 1.2 only: alert {seen:?}, client error: {error}");
    assert_eq!(seen, AlertDescription::ProtocolVersion, "{error}");
    assert!(stage.listener.is_serving());
    stage.assert_reads("client_ed25519").await;
    stage.finish().await;
}

/// The server keys the peer on the presented leaf's canonical identity:
/// with credentials enrolled as instance `security_admin`s for the
/// identities of `client_p256` (under `client_ca`'s reference) and
/// `client_ca2_ed25519` (under `client_ca_2`'s), each of those leaves
/// reads (200, the oneshot answer of its identity), while
/// `client_ed25519`, a valid chain under `client_ca` whose own identity is
/// enrolled nowhere, gets the 401 of no peer on both reads: another leaf's
/// enrollment does not authorize it.
#[tokio::test]
async fn a22_pos_the_servers_identity_of_the_presented_key_is_the_leafs_canonical_identity() {
    let stage = stage().await;
    let unauthenticated = wire_error("unauthenticated");
    let sec = Some((AdminRole::SecurityAdmin, None));
    stage.enroll("client_p256", CLIENT_CA_REF, sec).await;
    stage
        .enroll("client_ca2_ed25519", CLIENT_CA_2_REF, sec)
        .await;
    let mine = stage.identity("client_ed25519");
    for other in ["client_p256", "client_ca2_ed25519"] {
        assert_ne!(stage.identity(other), mine, "{other}");
        stage.assert_reads(other).await;
    }
    let answers = stage.reads_as("client_ed25519", &READS).await;
    assert_eq!(answers.len(), READS.len(), "{answers:?}");
    for (uri, answer) in READS.iter().zip(answers) {
        let answer = answer.unwrap_or_else(|error| panic!("{uri}: {error:?}"));
        assert_wire_error(&answer, &unauthenticated, uri);
        let no_peer = stage.oneshot(None, uri, &[]).await;
        same_answer_modulo_date(&answer, &no_peer)
            .unwrap_or_else(|diff| panic!("{uri}: TLS != oneshot no peer:\n{diff}"));
    }
    stage.finish().await;
}

/// The cross-certified leaf presented with the intermediate `via`.
fn cross_leaf_via(via: &'static str) -> Presentation {
    Presentation::leaf("client_cross_leaf").with_intermediate(via)
}

/// A credential's reference must be one the presented chain verified
/// under (the anchored check, D5): with the trust anchors `ops-a`
/// (`client_ca` and `client_ca_2`, one bundle) and `ops-b`
/// (`cross_root_b`), `client_cross_leaf` sent with `client_cross_ca_by_b`
/// verifies under `ops-b` only (the listener's peer carries that one
/// reference). Its identity enrolled as an instance `security_admin` under
/// `ops-a` gets, over a completed handshake, the 401 of a valid chain
/// that no credential names (`client_ed25519` under `ops-a`, not
/// enrolled) and of no peer, byte for byte modulo `date`; on a fresh
/// database the same identity enrolled under `ops-b` reads (200, the
/// oneshot answer). The reference is compared byte for byte: a credential
/// under a prefix of the verified reference (or the reverse), or under it
/// in another case, gets the same 401 (the last part).
#[tokio::test]
async fn a22_neg_a_credential_registered_under_reference_a_is_a_401_when_only_reference_b_verifies_the_chain()
 {
    let bundles: &[(&str, &[&str])] = &[
        ("ops-a", &["client_ca", "client_ca_2"]),
        ("ops-b", &["cross_root_b"]),
    ];
    let sec = Some((AdminRole::SecurityAdmin, None));
    let presented = cross_leaf_via("client_cross_ca_by_b");

    let stage = stage_with(bundles).await;
    stage.enroll("client_cross_leaf", "ops-a", sec).await;
    stage.assert_unauthenticated_presenting(&presented).await;
    // The same 401 as a valid chain no credential names, over TLS.
    let unregistered = stage.reads_as("client_ed25519", &READS).await;
    let mismatched = stage.reads_presenting(&presented, &READS).await;
    assert_eq!(unregistered.len(), READS.len(), "{unregistered:?}");
    assert_eq!(mismatched.len(), READS.len(), "{mismatched:?}");
    for ((uri, unregistered), mismatched) in READS.iter().zip(unregistered).zip(mismatched) {
        let unregistered = unregistered.unwrap_or_else(|error| panic!("{uri}: {error:?}"));
        let mismatched = mismatched.unwrap_or_else(|error| panic!("{uri}: {error:?}"));
        same_answer_modulo_date(&mismatched, &unregistered).unwrap_or_else(|diff| {
            panic!("{uri}: the mismatched reference != an unregistered chain:\n{diff}")
        });
    }
    stage.finish().await;

    let stage = stage_with(bundles).await;
    stage.enroll("client_cross_leaf", "ops-b", sec).await;
    stage.assert_reads_presenting(&presented).await;
    stage.finish().await;

    // The credential's reference is compared with the verified ones byte
    // for byte: not as a prefix in either direction (`CLIENT_CA_REF` is a
    // prefix of `CLIENT_CA_2_REF`, the references of the default bundles:
    // `client_ca2_ed25519` verifies under the longer only, `client_ed25519`
    // under the shorter only) and not ignoring case. Each is the 401 of a
    // credential no reference matches. Mutants "starts_with either way" and
    // "eq_ignore_ascii_case" in `AdminPeer::check_anchor` survive without
    // these three.
    let stage = stage_with(DEFAULT_BUNDLES).await;
    for (leaf, reference) in [
        ("client_ed25519", CLIENT_CA_2_REF),
        ("client_ca2_ed25519", CLIENT_CA_REF),
        ("client_p256", "DEPLOYMENT/OPERATOR-CA"),
    ] {
        stage.enroll(leaf, reference, sec).await;
        stage
            .assert_unauthenticated_presenting(&Presentation::leaf(leaf))
            .await;
    }
    stage.finish().await;
}

/// The cross-certified chain authorizes under either reference, the one
/// its sent chain verified under: with the trust anchors `ops-b`
/// (`cross_root_b`) and `ops-c` (`cross_root_a`), `client_cross_leaf`
/// sent with `client_cross_ca` verifies under `ops-c` only, sent with
/// `client_cross_ca_by_b` under `ops-b` only, and sent with both under
/// both (Q13: the peer carries every reference whose bundle verifies the
/// chain). Its identity enrolled as an instance `security_admin` under
/// `ops-c` reads with the first chain and with both (200, the oneshot
/// answer) and gets the 401 of no peer with the second; on a fresh
/// database, enrolled under `ops-b`, it reads with the second and with
/// both and gets that 401 with the first.
#[tokio::test]
async fn a22_pos_the_cross_certified_chain_authorizes_under_either_reference() {
    let bundles: &[(&str, &[&str])] = &[("ops-b", &["cross_root_b"]), ("ops-c", &["cross_root_a"])];
    let sec = Some((AdminRole::SecurityAdmin, None));
    let via_a = cross_leaf_via("client_cross_ca");
    let via_b = cross_leaf_via("client_cross_ca_by_b");
    let via_both = cross_leaf_via("client_cross_ca").with_intermediate("client_cross_ca_by_b");
    for (reference, verifying, other) in [("ops-c", &via_a, &via_b), ("ops-b", &via_b, &via_a)] {
        let stage = stage_with(bundles).await;
        stage.enroll("client_cross_leaf", reference, sec).await;
        stage.assert_reads_presenting(verifying).await;
        stage.assert_reads_presenting(&via_both).await;
        stage.assert_unauthenticated_presenting(other).await;
        stage.finish().await;
    }
}

/// A credential revoked after it read is the 401 of no peer over TLS, at
/// the next request of the same connection and on a fresh one:
/// `client_ed25519` (under `client_ca`) and `client_ca2_ed25519` (under
/// `client_ca_2`) are enrolled as instance `security_admin`s and read (200,
/// the oneshot answer); `client_ed25519` reads on one connection, then
/// `crd_client_ed25519` is revoked with that connection open, and its next
/// reads on it are the catalogue's 401, the oneshot no-peer answer modulo
/// `date` (the authorization is per request, not per connection). A new
/// handshake gets the same 401, with every table and the audit chain's head
/// unchanged by the refused reads, while the other credential still reads.
/// The revoked credential's operator keeps its enabled identity and
/// binding, so the refusal is the credential's.
#[tokio::test]
async fn a22_neg_a_revoked_credential_is_the_401_of_no_peer_over_tls() {
    let stage = stage().await;
    let sec = Some((AdminRole::SecurityAdmin, None));
    stage.enroll("client_ed25519", CLIENT_CA_REF, sec).await;
    stage
        .enroll("client_ca2_ed25519", CLIENT_CA_2_REF, sec)
        .await;
    stage.assert_reads("client_ed25519").await;
    stage.assert_reads("client_ca2_ed25519").await;
    let pool = stage.pool.clone();
    let lever = async move {
        let revoked =
            registry::test_support::revoke_admin_credential(&pool, "crd_client_ed25519", at(2))
                .await
                .unwrap();
        assert_eq!(
            (revoked.status, revoked.revoked_at),
            (Status::Disabled, Some(at(2)))
        );
        ledger(&pool).await
    };
    let (before, changed, after) = stage.reads_across("client_ed25519", lever).await;
    let presentation = Presentation::leaf("client_ed25519");
    stage.check_reads(&presentation, before, false).await;
    stage.check_unauthenticated(&presentation, after).await;
    stage.assert_unauthenticated_presenting(&presentation).await;
    let after = ledger(&stage.pool).await;
    assert_unchanged("the revoked credential's refused reads", &changed, &after);
    stage.assert_reads("client_ca2_ed25519").await;
    stage.finish().await;
}

/// A credential created disabled, and the credential of a disabled
/// identity, are the 401 of no peer over TLS: `client_p256`'s credential is
/// created disabled (its identity and instance `security_admin` binding are
/// enabled) and is refused at once; `client_ed25519` reads (200) on a
/// connection that stays open while its identity `adm_client_ed25519` is
/// disabled, and its next reads on that connection are the same 401, as are
/// those of a new handshake, each answer the oneshot no-peer answer modulo
/// `date`; the untouched `client_ca2_ed25519` still reads. The tables and
/// the audit chain's head are unchanged by every refusal.
#[tokio::test]
async fn a22_neg_a_credential_created_disabled_or_of_a_disabled_identity_is_the_401_of_no_peer() {
    let stage = stage().await;
    let sec = Some((AdminRole::SecurityAdmin, None));
    stage.enroll("client_ed25519", CLIENT_CA_REF, sec).await;
    stage
        .enroll("client_ca2_ed25519", CLIENT_CA_2_REF, sec)
        .await;
    stage.assert_reads("client_ed25519").await;
    enroll_with_credential_status(
        &stage.pool,
        "client_p256",
        &stage.identity("client_p256"),
        CLIENT_CA_REF,
        sec,
        Status::Disabled,
    )
    .await;
    let created_disabled = Presentation::leaf("client_p256");
    let before = ledger(&stage.pool).await;
    stage
        .assert_unauthenticated_presenting(&created_disabled)
        .await;
    let after = ledger(&stage.pool).await;
    assert_unchanged(
        "the created-disabled credential's refused reads",
        &before,
        &after,
    );
    let pool = stage.pool.clone();
    let lever = async move {
        let disabled = registry::test_support::disable_admin_identity(&pool, "adm_client_ed25519")
            .await
            .unwrap();
        assert_eq!(disabled.status, Status::Disabled);
        ledger(&pool).await
    };
    let (before, changed, after) = stage.reads_across("client_ed25519", lever).await;
    let presentation = Presentation::leaf("client_ed25519");
    stage.check_reads(&presentation, before, false).await;
    stage.check_unauthenticated(&presentation, after).await;
    stage.assert_unauthenticated_presenting(&presentation).await;
    stage
        .assert_unauthenticated_presenting(&created_disabled)
        .await;
    let after = ledger(&stage.pool).await;
    assert_unchanged("the refused reads", &changed, &after);
    stage.assert_reads("client_ca2_ed25519").await;
    stage.finish().await;
}

/// A disabled role binding is the 403 of a usable credential without the
/// role over TLS, at the next request of the same connection and on a fresh
/// one: `client_ed25519` reads as an instance `security_admin` (200) on a
/// connection that stays open while `rb_client_ed25519` is disabled, and its
/// next reads on that connection, like those of a new handshake, are the
/// catalogue's `forbidden`, the oneshot answer of its identity modulo
/// `date` and the same bytes as `client_p256`, an enabled credential
/// enrolled as an instance `auditor` (not a 401: the credential is still
/// usable), with the tables and audit head unchanged by the refused reads;
/// `client_ca2_ed25519`, a `security_admin` under the other CA, still reads.
#[tokio::test]
async fn a22_neg_a_disabled_binding_is_the_403_of_a_usable_credential_without_the_role_over_tls() {
    let stage = stage().await;
    let sec = Some((AdminRole::SecurityAdmin, None));
    stage.enroll("client_ed25519", CLIENT_CA_REF, sec).await;
    stage
        .enroll("client_ca2_ed25519", CLIENT_CA_2_REF, sec)
        .await;
    stage
        .enroll(
            "client_p256",
            CLIENT_CA_REF,
            Some((AdminRole::Auditor, None)),
        )
        .await;
    stage.assert_reads("client_ed25519").await;
    let pool = stage.pool.clone();
    let lever = async move {
        let binding = registry::test_support::update_admin_role_binding(
            &pool,
            "rb_client_ed25519",
            1,
            &AdminRoleBindingChanges {
                status: Status::Disabled,
            },
        )
        .await
        .unwrap();
        assert_eq!((binding.status, binding.revision), (Status::Disabled, 2));
        ledger(&pool).await
    };
    let (before, ledger_before, open) = stage.reads_across("client_ed25519", lever).await;
    stage
        .check_reads(&Presentation::leaf("client_ed25519"), before, false)
        .await;
    let fresh = stage.reads_as("client_ed25519", &READS).await;
    let auditor = stage.reads_as("client_p256", &READS).await;
    for (connection, off) in [("the open connection", open), ("a new handshake", fresh)] {
        assert_eq!(off.len(), READS.len(), "{connection}: {off:?}");
        let identity = stage.identity("client_ed25519");
        for ((uri, off), auditor) in READS.iter().zip(off).zip(&auditor) {
            let what = format!("{uri} on {connection}");
            let off = off.unwrap_or_else(|error| panic!("{what}: {error:?}"));
            let auditor = auditor
                .as_ref()
                .unwrap_or_else(|error| panic!("{what}: {error:?}"));
            assert_wire_error(&off, &wire_error("forbidden"), &what);
            let oneshot = stage.oneshot(Some(&identity), uri, &[]).await;
            same_answer_modulo_date(&off, &oneshot)
                .unwrap_or_else(|diff| panic!("{what}: TLS != oneshot:\n{diff}"));
            same_answer_modulo_date(&off, auditor)
                .unwrap_or_else(|diff| panic!("{what}: not the role-less 403:\n{diff}"));
        }
    }
    let ledger_after = ledger(&stage.pool).await;
    assert_unchanged(
        "the disabled binding's refused reads",
        &ledger_before,
        &ledger_after,
    );
    stage.assert_reads("client_ca2_ed25519").await;
    stage.finish().await;
}
