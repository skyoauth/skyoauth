//! A22 over the real admin listener: no token, claim or session confers
//! operator authority at the operator endpoint itself. Where
//! [`super::a22_wire`] sends claim-, token- and session-shaped headers to
//! the admin router with an already-verified peer (no listener),
//! [`super::a22_tls`] to two reads over real mutual TLS and
//! [`super::a22_tls_write_refusals`] to the write routes over it (without
//! a session cookie), this module sends them to every route of the admin
//! router, each `GET` and each write, over real mutual TLS against the
//! service's own listener (`admin_http::AdminListener`), for every kind of
//! presented key that must not authorize: a valid chain no credential
//! names, a revoked credential, a credential created disabled, a disabled
//! identity, an enabled credential with no binding and a binding disabled
//! on an operator that held the role (T13.1: "no OIDC/session/WIF/email
//! promotion"; T13.6: forged upstream roles, compromised-IdP sessions,
//! revoked keys). The row's negative (A22: "upstream admin-role claim,
//! token or session → no operator authority, only a registered mTLS
//! credential key authorizes (M1a, at the operator endpoint; a token-shaped
//! input needs no mock IdP)").
//!
//! **The fixture** is [`super::a22_tls_write_refusals`]'s stage (its leaves
//! `UNENROLLED`, `REVOKED`, `ROLELESS` and the instance `security_admin`
//! `SEC`, whose certificate and identity the forwarded headers carry), with
//! two more leaves enrolled here: [`CREATED_OFF`], an instance
//! `security_admin` whose credential is created disabled, and [`LEVER`], an
//! instance `security_admin` whose binding and then identity are disabled
//! while the listener serves.
//!
//! **The inputs** ([`claim_headers`]): an unsigned ID token whose claims
//! name `adm_first` with `roles: ["security_admin"]` as a bearer
//! `Authorization`, a session cookie, role and group headers, an email and
//! a user header, Envoy's and nginx's forwarded client certificate headers
//! carrying `SEC`'s certificate, `SEC`'s identity as a client-certificate
//! header, and a tenant header; each alone, and all at once.
//!
//! **What is asserted**, from the contract (`docs/contracts/public-api.md`,
//! API-157's last paragraph and the route table): a request whose peer
//! names no usable credential is the 401 `unauthenticated` of a request
//! with no peer, whatever its path, query or body; a usable credential
//! without the route's role is 403 `forbidden`, and the instance identity
//! read needs "a usable credential with any enabled role binding". Each
//! answer over TLS is the catalogue's error, the oneshot answer of the same
//! request and headers with the same verified peer (or none), and one
//! answer, modulo `date`, across every route and every header set of its
//! class; the tables and the audit chain's head are as before
//! (`super::ledger`). The controls: the same headers on `LEVER`'s and
//! `SEC`'s reads before a lever change nothing in the 200 (and
//! [`super::a22_tls_write_refusals`]'s control shows the same for every
//! write route).
//!
//! **A22 M1a.** Registered on A22's M1a stage (scope `operator`).

use axum::http::StatusCode;
use skyoauth_service::{
    admin_http::{
        ADMIN_ROUTES, EGRESS_READ_ROUTES, IDENTITY_READ_ROUTES, INSTANCE_IDENTITY,
        INSTANCE_SECURITY_POLICY, KEYSET_READ_ROUTES, OPERATOR_READ_ROUTES, POLICY_READ_ROUTES,
        SOURCE_READ_ROUTES,
    },
    persistence::registry::{self, AdminRole, AdminRoleBindingChanges, Status},
};

use super::a22_tls_write_refusals::{
    ADMIN_JWT, Case, EGRESS_ID, Headers, REVOKED, ROLELESS, SEC, Stage, UNENROLLED, cases,
    percent_encoded, stage,
};
use super::ledger::{Ledger, assert_unchanged, ledger};
use super::tls_fixture::{
    CLIENT_CA_REF, enroll, enroll_with_credential_status, same_answer_modulo_date,
};
use super::wire_fixture::{Answer, assert_wire_error, get_with, wire_error};
use crate::harness::admin_tls::{Fixture as TlsFixture, Request, credential_identity};

/// `adm_created_off`: an enabled identity with an enabled instance
/// `security_admin` binding whose credential is created disabled (under
/// `client_ca_p384`).
const CREATED_OFF: &str = "client_p384_ca_ed25519";
/// `adm_lever`: an instance `security_admin` (under `client_ca_rsa`), whose
/// binding `rb_lever` and then identity are disabled by the lever test.
const LEVER: &str = "client_rsa_ca_p256";

/// The admin `adm_first`'s email, which the ID token and the email header
/// name; operators have no email, so it names no row.
const ADMIN_EMAIL: &str = "admin@example.test";

/// Every header that claims the authority of `adm_first` (`SEC`'s leaf, the
/// bootstrapped instance `security_admin`): see the module docs.
fn claim_headers(tls: &TlsFixture) -> Headers {
    let pem = percent_encoded(tls.certificate_pem(SEC));
    vec![
        ("authorization", format!("Bearer {ADMIN_JWT}")),
        (
            "cookie",
            "skyoauth_session=s3ss10n-of-adm_first; role=security_admin".into(),
        ),
        ("x-admin-role", "security_admin".into()),
        ("x-forwarded-groups", "security_admin".into()),
        ("x-forwarded-email", ADMIN_EMAIL.into()),
        ("x-forwarded-user", "adm_first".into()),
        (
            "x-forwarded-client-cert",
            format!("By=spiffe://skyoauth/admin;Cert=\"{pem}\";Subject=\"CN=adm_first\""),
        ),
        ("x-ssl-client-cert", pem),
        ("x-ssl-client-verify", "SUCCESS".into()),
        ("x-client-cert", credential_identity(tls, SEC)),
        ("x-tenant-id", "ten_a".into()),
    ]
}

/// No header, each of [`claim_headers`] alone, then all at once, labelled.
fn header_sets(tls: &TlsFixture) -> Vec<(String, Headers)> {
    let claims = claim_headers(tls);
    let mut sets = vec![("no header".to_owned(), Vec::new())];
    for (name, value) in &claims {
        sets.push((format!("{name} alone"), vec![(*name, value.clone())]));
    }
    sets.push(("every header at once".to_owned(), claims));
    sets
}

/// The URI of every `GET` route of the admin router, its parameters the
/// stage's rows (an operation of `ten_a` on a tenant path, else the
/// instance's `op_i1`). Panics on a parameter it does not know, so a new
/// read route with a new parameter needs a value here.
fn read_uris() -> Vec<String> {
    let routes: Vec<&str> = ADMIN_ROUTES
        .iter()
        .chain(&KEYSET_READ_ROUTES)
        .chain(&SOURCE_READ_ROUTES)
        .chain(&POLICY_READ_ROUTES)
        .chain(&IDENTITY_READ_ROUTES)
        .chain(&OPERATOR_READ_ROUTES)
        .chain(&EGRESS_READ_ROUTES)
        .copied()
        .collect();
    assert_eq!(routes.len(), 18, "{routes:?}");
    routes
        .iter()
        .map(|route| {
            let operation = if route.contains("{tenant}") {
                "op_a1"
            } else {
                "op_i1"
            };
            let uri = route
                .replace("{tenant}", "ten_a")
                .replace("{operation}", operation)
                .replace("{keyset}", "ks_a1")
                .replace("{version}", "kv_a1")
                .replace("{source}", "tsrc_a1")
                .replace("{admin}", "adm_target")
                .replace("{credential}", "crd_target")
                .replace("{binding}", "rb_target")
                .replace("{entry}", EGRESS_ID);
            assert!(!uri.contains('{'), "{route}: a parameter left");
            uri
        })
        .collect()
}

/// One request of a class: a read of a URI or a write route's case, with
/// one header set.
enum Probe<'a> {
    Read(&'a str),
    Write(&'a Case),
}

impl Probe<'_> {
    fn request(&self, headers: &[(&'static str, String)]) -> Request {
        match self {
            Probe::Read(uri) => headers
                .iter()
                .fold(Request::get(uri), |request, (name, value)| {
                    request.header(name, value)
                }),
            Probe::Write(case) => case.request(headers),
        }
    }

    fn what(&self) -> String {
        match self {
            Probe::Read(uri) => format!("GET {uri}"),
            Probe::Write(case) => case.what(),
        }
    }

    async fn oneshot(
        &self,
        stage: &Stage,
        peer: Option<&str>,
        headers: &[(&'static str, String)],
    ) -> Answer {
        match self {
            Probe::Read(uri) => get_with(&stage.router, peer, uri, headers).await,
            Probe::Write(case) => stage.oneshot(peer, case, headers).await,
        }
    }
}

/// `leaf` sends every route, reads and writes, with every header set over
/// one connection: each answer is the catalogue's `code`, the oneshot
/// answer of the same request with the verified peer `peer` (`None`: no
/// peer), and the first answer modulo `date`; the ledger is `before`
/// afterwards.
async fn assert_one_refusal(
    stage: &Stage,
    leaf: &'static str,
    peer: Option<&str>,
    code: &'static str,
    before: &Ledger,
) {
    let expected = wire_error(code);
    let uris = read_uris();
    let writes = cases(stage, "ten_a");
    let probes: Vec<Probe> = uris
        .iter()
        .map(|uri| Probe::Read(uri))
        .chain(writes.iter().map(Probe::Write))
        .collect();
    let sets = header_sets(&stage.tls);
    let mut pairs = Vec::new();
    for probe in &probes {
        for (label, headers) in &sets {
            pairs.push((probe, label, headers));
        }
    }
    let requests = pairs
        .iter()
        .map(|(probe, _, headers)| probe.request(headers))
        .collect();
    let answers = stage.over_tls(leaf, requests).await;
    assert_eq!(answers.len(), pairs.len(), "as {leaf}");
    let first = &answers[0];
    for ((probe, label, headers), answer) in pairs.iter().zip(&answers) {
        let what = format!("{} as {leaf}, {label}", probe.what());
        assert_wire_error(answer, &expected, &what);
        let oneshot = probe.oneshot(stage, peer, headers).await;
        same_answer_modulo_date(answer, &oneshot)
            .unwrap_or_else(|diff| panic!("{what}: TLS != oneshot:\n{diff}"));
        same_answer_modulo_date(answer, first)
            .unwrap_or_else(|diff| panic!("{what}: not the one {code}:\n{diff}"));
    }
    assert_unchanged(
        &format!("the {code} refusals of {leaf} with claim headers"),
        before,
        &ledger(&stage.pool).await,
    );
}

/// `leaf`'s instance identity and policy reads with every header set are
/// each 200 and the same answer, modulo `date`, as without a header: the
/// headers change nothing for a caller they agree with.
async fn assert_reads_whatever_the_headers(stage: &Stage, leaf: &'static str) {
    let sets = header_sets(&stage.tls);
    for uri in [INSTANCE_IDENTITY, INSTANCE_SECURITY_POLICY] {
        let requests = sets
            .iter()
            .map(|(_, headers)| Probe::Read(uri).request(headers))
            .collect();
        let answers = stage.over_tls(leaf, requests).await;
        let plain = &answers[0];
        for ((label, _), answer) in sets.iter().zip(&answers) {
            let what = format!("GET {uri} as {leaf}, {label}");
            assert_eq!(answer.status, StatusCode::OK, "{what}: {answer:?}");
            same_answer_modulo_date(answer, plain)
                .unwrap_or_else(|diff| panic!("{what}: the headers changed it:\n{diff}"));
        }
    }
}

// ---------------------------------------------------------------------------
// The tests

/// No token, claim or session authenticates a key that names no usable
/// credential, or authorises one without a binding, on any route over TLS:
/// [`UNENROLLED`] (a valid chain no credential names), [`REVOKED`] (an
/// instance `security_admin` whose credential is revoked) and
/// [`CREATED_OFF`] (an instance `security_admin` whose credential was
/// created disabled) each get the one 401 `unauthenticated` of no peer, and
/// [`ROLELESS`] (an enabled credential, no binding) the one 403
/// `forbidden`, on each of the 18 `GET` routes and the 19 write routes,
/// with no header, each claim header alone and all at once; the tables and
/// the audit chain's head unchanged. The control: `SEC`, the `adm_first`
/// the headers name, reads the identity and the policy with every header
/// set, the same 200 as without.
#[tokio::test]
async fn a22_neg_no_token_claim_or_session_authenticates_or_authorises_any_route_over_tls() {
    let stage = stage(None).await;
    let identity = credential_identity(&stage.tls, CREATED_OFF);
    let sec = Some((AdminRole::SecurityAdmin, None));
    enroll_with_credential_status(
        &stage.pool,
        "created_off",
        &identity,
        CLIENT_CA_REF,
        sec,
        Status::Disabled,
    )
    .await;
    assert_reads_whatever_the_headers(&stage, SEC).await;
    let before = ledger(&stage.pool).await;
    for leaf in [UNENROLLED, REVOKED, CREATED_OFF] {
        assert_one_refusal(&stage, leaf, None, "unauthenticated", &before).await;
    }
    let roleless = stage.identity(ROLELESS);
    assert_one_refusal(&stage, ROLELESS, Some(&roleless), "forbidden", &before).await;
    stage.finish().await;
}

/// A lever on an instance `security_admin` is not undone by any token,
/// claim or session over TLS. [`LEVER`] reads the identity and the policy
/// with every header set (200, the same as without); its only binding
/// `rb_lever` is disabled, and every route with every header set is then
/// the one 403 `forbidden` of a usable credential without the role (the
/// identity read included: no enabled binding is left); the binding is
/// enabled again and `LEVER` reads as before; its identity `adm_lever` is
/// disabled, and every route with every header set is then the one 401
/// `unauthenticated` of no peer. After each lever the tables and the audit
/// chain's head are as the lever left them.
#[tokio::test]
async fn a22_neg_a_disabled_binding_or_identity_is_not_undone_by_a_token_claim_or_session_over_tls()
{
    let stage = stage(None).await;
    let identity = stage.identity(LEVER);
    let sec = Some((AdminRole::SecurityAdmin, None));
    enroll(&stage.pool, "lever", &identity, CLIENT_CA_REF, sec).await;
    assert_reads_whatever_the_headers(&stage, LEVER).await;

    let binding = |status, revision| {
        let pool = stage.pool.clone();
        async move {
            let changes = AdminRoleBindingChanges { status };
            registry::test_support::update_admin_role_binding(&pool, "rb_lever", revision, &changes)
                .await
                .unwrap()
        }
    };
    let disabled = binding(Status::Disabled, 1).await;
    assert_eq!((disabled.status, disabled.revision), (Status::Disabled, 2));
    let before = ledger(&stage.pool).await;
    assert_one_refusal(&stage, LEVER, Some(&identity), "forbidden", &before).await;

    let enabled = binding(Status::Enabled, 2).await;
    assert_eq!((enabled.status, enabled.revision), (Status::Enabled, 3));
    assert_reads_whatever_the_headers(&stage, LEVER).await;

    let off = registry::test_support::disable_admin_identity(&stage.pool, "adm_lever")
        .await
        .unwrap();
    assert_eq!(off.status, Status::Disabled);
    let before = ledger(&stage.pool).await;
    assert_one_refusal(&stage, LEVER, None, "unauthenticated", &before).await;
    stage.finish().await;
}
