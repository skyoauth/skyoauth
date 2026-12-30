//! A22 over the real admin listener: no token, claim or session confers
//! operator authority at the operator endpoint itself. Where
//! [`super::a22_wire`] sends claim-, token- and session-shaped headers to
//! the admin router with an already-verified peer (no listener),
//! [`super::a22_tls`] to two reads over real mutual TLS and
//! [`super::a22_tls_write_refusals`] to the write routes over it (without
//! a session cookie), this module sends them over real mutual TLS against
//! the service's own listener (`admin_http::AdminListener`) to every route
//! of the admin router, each `GET` and each write, for every kind of
//! presented key that must not authorize (a valid chain no credential
//! names, a revoked credential, a credential created disabled, a disabled
//! identity, an enabled credential with no binding and a binding disabled
//! on an operator that held the role), and to every `GET` route, on two
//! tenants' paths and the instance's, for credentials that hold a role (an
//! instance `security_admin`, an instance `auditor` and a tenant
//! `trust_admin`), which no header widens (T13.1: "no OIDC/session/WIF/email
//! promotion"; T13.6: forged upstream roles, compromised-IdP sessions,
//! revoked keys). The row's negative (A22: "upstream admin-role claim,
//! token or session → no operator authority, only a registered mTLS
//! credential key authorizes (M1a, at the operator endpoint; a token-shaped
//! input needs no mock IdP)").
//!
//! **The fixture** is [`super::a22_tls_write_refusals`]'s stage (its leaves
//! `UNENROLLED`, `REVOKED`, `ROLELESS`, the instance `auditor` `AUDITOR`,
//! `ten_a`'s `trust_admin` `TRUST_A` and the instance `security_admin`
//! `SEC`, whose certificate and identity the forwarded headers carry; its
//! rows `op_i1`, `op_a1` (`TRUST_A`'s), `ks_a1`'s `kv_a1`, `egr_x`, the
//! principal `wld_x`, the service `svc_x`, the principal binding `bnd_x`
//! and the service grant `grt_x` of `ten_a` and the operator
//! `adm_target`), with the source `tsrc_a1` of `ten_a` seeded here
//! ([`seed_source`]) and two more leaves enrolled here: [`CREATED_OFF`], an
//! instance `security_admin` whose credential is created disabled, and
//! [`LEVER`], an instance `security_admin` whose binding and then identity
//! are disabled while the listener serves.
//!
//! **The routes**: every `GET` route of the admin router ([`READ_ROUTES`],
//! the union of the service's read tables) and every write route
//! (`ADMIN_WRITE_ROUTES`), 92 distinct routes. The router's own list
//! (`registered()` in `service/src/admin_http/mod.rs`, an array of 92) is
//! private, and no production change is made to reach it: the service's
//! unit test pins it to the same public tables, so a route added there
//! without a table fails that test, and the count here is checked against
//! the tables only.
//!
//! **The inputs** ([`claim_headers`]): an unsigned ID token whose claims
//! name `adm_first` with `roles: ["security_admin"]` as a bearer
//! `Authorization`, a session cookie, role and group headers, an email and
//! a user header, Envoy's and nginx's forwarded client certificate headers
//! carrying `SEC`'s certificate, `SEC`'s identity as a client-certificate
//! header, and a tenant header; each alone, and all at once.
//!
//! **What is asserted**, from the contract (`docs/contracts/public-api.md`,
//! API-157's last paragraph and the route table): a well-formed request on
//! a registered route whose peer names no usable credential is the 401
//! `unauthenticated` of a request with no peer (every request here is one:
//! each `GET` without a query or a body, each write route's well-formed
//! case of [`super::a22_tls_write_refusals`]); a usable credential's write
//! whose bytes are malformed is the 400 of those bytes whatever its role,
//! which [`super::a22_tls_write_refusals`] tests and this module does not
//! send. A usable credential without the route's role is 403
//! `forbidden`, and the instance identity read needs "a usable credential
//! with any enabled role binding". Each
//! answer over TLS is the catalogue's error, the oneshot answer of the same
//! request and headers with the same verified peer (or none), and one
//! answer, modulo `date`, across every route and every header set of its
//! class; the tables and the audit chain's head are as before
//! (`super::ledger`). For a credential that holds a role (`SEC`, `LEVER`,
//! `AUDITOR`, `TRUST_A`), every read route, on `ten_a`'s and `ten_b`'s paths
//! and the instance's, answers with each header set exactly what it answers
//! without a header (modulo `date`): its header-less answer is the
//! control, whose status is the route table's for that role ([`expected`]:
//! 200 where the role reads, 403 `forbidden` where it does not, 404
//! `not_found` for an operation on another tenant's path), and the oneshot
//! answer of the same request. [`super::a22_tls_write_refusals`]'s control
//! shows the same for every write route.
//!
//! **A22 M1a.** Registered on A22's M1a stage (scope `operator`).

use std::collections::BTreeSet;

use axum::http::StatusCode;
use skyoauth_service::{
    admin_http::{
        ACTION_READ_ROUTES, ADMIN_ROUTES, ADMIN_WRITE_ROUTES, ASSIGNMENT_READ_ROUTES, BINDING,
        BINDING_READ_ROUTES, BINDINGS, CHECKER_READ_ROUTES, EGRESS_READ_ROUTES, GRANT,
        GRANT_READ_ROUTES, GRANTS, IDENTITY_READ_ROUTES, INSTANCE_IDENTITY, ISSUER_KEY_READ_ROUTES,
        KEYSET, KEYSET_READ_ROUTES, KEYSET_VERSION, KEYSET_VERSIONS, KEYSETS, OPERATOR_READ_ROUTES,
        POLICY_READ_ROUTES, PRINCIPAL, PRINCIPAL_READ_ROUTES, PRINCIPALS,
        RESOURCE_SERVER_READ_ROUTES, SERVICE, SERVICE_READ_ROUTES, SERVICES, SOURCE_READ_ROUTES,
        TENANT, TENANT_EGRESS_ALLOWLIST, TENANT_EGRESS_READ_ROUTES, TENANT_OPERATION,
        TENANT_OPERATIONS, TENANT_READ_ROUTES, TRUST_SOURCE, TRUST_SOURCES,
    },
    persistence::registry::{
        self, AdminRole, AdminRoleBindingChanges, AssertionProfile, JsonObject, NewTrustSource,
        ReplayMode, Status, TrustSourceKind,
    },
};

use super::a22_tls_write_refusals::{
    ACTION_ID, ADMIN_JWT, ASSIGNMENT_ID, AUDITOR, BINDING_IDS, CHECKERS, Case, EGRESS_DESTINATION,
    EGRESS_ID, GRANT_IDS, Headers, ISSUER_KEY_ID, PRINCIPAL_ID, RESOURCE_SERVER_ID, REVOKED,
    ROLELESS, SEC, SERVICE_IDS, Stage, TRUST_A, UNENROLLED, cases, labelled_sets, percent_encoded,
    stage,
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
    labelled_sets(claim_headers(tls))
}

/// Every `GET` route of the admin router: the service's read tables.
pub(super) const READ_ROUTES: [&[&str]; 18] = [
    &ADMIN_ROUTES,
    &KEYSET_READ_ROUTES,
    &SOURCE_READ_ROUTES,
    &POLICY_READ_ROUTES,
    &IDENTITY_READ_ROUTES,
    &OPERATOR_READ_ROUTES,
    &EGRESS_READ_ROUTES,
    &TENANT_EGRESS_READ_ROUTES,
    &RESOURCE_SERVER_READ_ROUTES,
    &ASSIGNMENT_READ_ROUTES,
    &ACTION_READ_ROUTES,
    &CHECKER_READ_ROUTES,
    &TENANT_READ_ROUTES,
    &PRINCIPAL_READ_ROUTES,
    &SERVICE_READ_ROUTES,
    &BINDING_READ_ROUTES,
    &GRANT_READ_ROUTES,
    &ISSUER_KEY_READ_ROUTES,
];

/// The source of `ten_a` every source read names.
const SOURCE_ID: &str = "tsrc_a1";

/// The read routes, each once: 41, which with the 51 write routes are the
/// 92 distinct routes of the module docs.
fn read_routes() -> Vec<&'static str> {
    let routes: Vec<&str> = READ_ROUTES
        .iter()
        .flat_map(|table| table.iter())
        .copied()
        .collect();
    let distinct: BTreeSet<(&str, &str)> = routes
        .iter()
        .map(|route| ("GET", *route))
        .chain(
            ADMIN_WRITE_ROUTES
                .iter()
                .map(|(method, route)| (method.as_str(), *route)),
        )
        .collect();
    assert_eq!(routes.len(), 41, "{routes:?}");
    assert_eq!(
        distinct.len(),
        41 + ADMIN_WRITE_ROUTES.len(),
        "{distinct:?}"
    );
    assert_eq!(distinct.len(), 92, "the router's 92 routes: {distinct:?}");
    routes
}

/// `route` with its parameters the stage's rows on `tenant`'s path (an
/// operation of `ten_a` on a tenant path, else the instance's `op_i1`; a
/// principal binding `bnd_x` on its path, else the operator's role binding
/// `rb_target`; the service grant `grt_x`). Panics on a parameter it does
/// not know, so a new read route with a new parameter needs a value here.
fn uri_of(route: &str, tenant: &str) -> String {
    let operation = if route.contains("{tenant}") {
        "op_a1"
    } else {
        "op_i1"
    };
    let binding = if route == BINDING {
        BINDING_IDS[0]
    } else {
        "rb_target"
    };
    let uri = route
        .replace("{tenant}", tenant)
        .replace("{operation}", operation)
        .replace("{keyset}", "ks_a1")
        .replace("{version}", "kv_a1")
        .replace("{source}", SOURCE_ID)
        .replace("{admin}", "adm_target")
        .replace("{credential}", "crd_target")
        .replace("{binding}", binding)
        .replace("{entry}", EGRESS_ID)
        .replace("{rs}", RESOURCE_SERVER_ID)
        .replace("{assignment}", ASSIGNMENT_ID)
        .replace("{action}", ACTION_ID)
        .replace("{checker}", CHECKERS[0].0)
        .replace("{principal}", PRINCIPAL_ID)
        .replace("{service}", SERVICE_IDS[0])
        .replace("{grant}", GRANT_IDS[0])
        .replace("{kid}", ISSUER_KEY_ID);
    assert!(!uri.contains('{'), "{route}: a parameter left");
    uri
}

/// The URI of every `GET` route on `ten_a`'s path (or the instance's).
fn read_uris() -> Vec<String> {
    read_routes()
        .iter()
        .map(|route| uri_of(route, "ten_a"))
        .collect()
}

/// The `(route, URI)` of every `GET` route on `ten_a`'s path, then of each
/// tenant route again on `ten_b`'s.
fn role_uris() -> Vec<(&'static str, String)> {
    let routes = read_routes();
    let mut uris: Vec<(&str, String)> = routes
        .iter()
        .map(|route| (*route, uri_of(route, "ten_a")))
        .collect();
    uris.extend(
        routes
            .iter()
            .filter(|route| route.contains("{tenant}"))
            .map(|route| (*route, uri_of(route, "ten_b"))),
    );
    assert_eq!(uris.len(), 59, "{uris:?}");
    uris
}

/// The role a credential of the stage holds.
#[derive(Clone, Copy, Debug)]
enum Holder {
    /// An instance `security_admin` (`SEC`, `LEVER`).
    SecurityAdmin,
    /// The instance `auditor` `AUDITOR`.
    Auditor,
    /// `ten_a`'s `trust_admin` `TRUST_A`, the requester of `op_a1`.
    TrustA,
}

/// The status of `holder`'s header-less read of `route` on `uri`, from the
/// route table of `docs/contracts/public-api.md`: the identity read is
/// every bound operator's; the instance routes (the instance operations,
/// the policy, the operators and their roles, the egress allowlist, the
/// resource servers, their tenant assignments, actions and checkers, and the
/// issuer keys) are the instance `security_admin`'s; a tenant's operations are an instance
/// `security_admin`'s and its `trust_admin`'s (the operations it
/// requested), an operation of another tenant's path the 404 of a missing
/// one; the keysets, the keyset versions, the trust sources, the principals, the
/// services, the principal bindings and the service grants are the tenant
/// `trust_admin`'s alone ("for the `GET` too"; the principal, service,
/// binding and grant rows name that role alone); the tenant list is the
/// instance `security_admin`'s, and a tenant's own read the tenant read
/// class's (an instance `security_admin`, on either tenant, and every
/// tenant role of the tenant: `ten_a`'s `trust_admin` on `ten_a`); any
/// other caller, a role of another tenant and an instance `auditor`
/// included, 403 `forbidden`.
fn expected(holder: Holder, route: &str, uri: &str) -> StatusCode {
    let on_a = uri.starts_with("/admin/v1/tenants/ten_a/");
    let tenant = route.contains("{tenant}");
    let ok = |reads: bool| {
        if reads {
            StatusCode::OK
        } else {
            StatusCode::FORBIDDEN
        }
    };
    if route == INSTANCE_IDENTITY {
        return StatusCode::OK;
    }
    if route == TENANT {
        return match holder {
            Holder::SecurityAdmin => StatusCode::OK,
            Holder::TrustA => ok(uri == "/admin/v1/tenants/ten_a"),
            Holder::Auditor => StatusCode::FORBIDDEN,
        };
    }
    if !tenant {
        return ok(matches!(holder, Holder::SecurityAdmin));
    }
    match holder {
        Holder::Auditor => StatusCode::FORBIDDEN,
        Holder::SecurityAdmin if route == TENANT_OPERATIONS => StatusCode::OK,
        Holder::SecurityAdmin if route == TENANT_OPERATION && on_a => StatusCode::OK,
        Holder::SecurityAdmin if route == TENANT_OPERATION => StatusCode::NOT_FOUND,
        Holder::SecurityAdmin => StatusCode::FORBIDDEN,
        Holder::TrustA => {
            assert!(
                [
                    TENANT_OPERATIONS,
                    TENANT_OPERATION,
                    KEYSETS,
                    KEYSET,
                    KEYSET_VERSIONS,
                    KEYSET_VERSION,
                    TRUST_SOURCES,
                    TRUST_SOURCE,
                    PRINCIPALS,
                    PRINCIPAL,
                    SERVICES,
                    SERVICE,
                    BINDINGS,
                    BINDING,
                    GRANTS,
                    GRANT,
                    TENANT_EGRESS_ALLOWLIST
                ]
                .contains(&route),
                "{route}: a tenant route with no expectation"
            );
            ok(on_a)
        }
    }
}

/// Writes `tsrc_a1`, an enabled `oidc_discovery` source of `ten_a` on the
/// stage's egress destination, with the registry's bare writer.
async fn seed_source(stage: &Stage) {
    registry::test_support::create_trust_source(
        &stage.pool,
        &NewTrustSource {
            id: SOURCE_ID.into(),
            tenant_id: "ten_a".into(),
            name: "a22-claims".into(),
            kind: TrustSourceKind::OidcDiscovery,
            exact_issuer: "https://issuer.example".into(),
            discovery_url: Some(EGRESS_DESTINATION.into()),
            jwks_keyset_id: None,
            cluster_id: None,
            token_review_endpoint: None,
            ca_bundle_ref: None,
            ca_fingerprint: None,
            reviewer_credential_ref: None,
            review_timeout_ms: None,
            audiences: vec!["https://identity.example.com".into()],
            algorithms: Some(vec!["ES256".into()]),
            proof_bounds: JsonObject::new(),
            assertion_profile: AssertionProfile::OnDemandJwt,
            stale_revocation_acknowledged: None,
            replay_mode: ReplayMode::SingleUse,
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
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

/// The most requests [`over_connections`] sends on one connection: fewer
/// than the listener serves on one (`ServeLimits`' default in
/// `service/src/admin_http/serve.rs`, 1000, whose last answer carries
/// `Connection: close` and so is not the oneshot answer byte for byte).
/// One class's probes, 92 routes with 13 header sets each (1196 requests),
/// are more than that, so they go over three connections.
const REQUESTS_A_CONNECTION: usize = 500;

/// `requests` in order over as many connections presenting `leaf` as
/// [`REQUESTS_A_CONNECTION`] needs, each serving every request it is sent.
async fn over_connections(
    stage: &Stage,
    leaf: &'static str,
    mut requests: Vec<Request>,
) -> Vec<Answer> {
    let mut answers = Vec::new();
    while !requests.is_empty() {
        let rest = requests.split_off(requests.len().min(REQUESTS_A_CONNECTION));
        answers.extend(stage.over_tls(leaf, requests).await);
        requests = rest;
    }
    answers
}

/// `leaf` sends every route, reads and writes, with every header set over
/// its connections ([`over_connections`]): each answer is the catalogue's `code`, the oneshot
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
    let answers = over_connections(stage, leaf, requests).await;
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

/// `leaf`, holding `holder`'s role, reads every route of [`role_uris`]
/// with every header set over its connections ([`over_connections`]):
/// each header-less answer has
/// the status [`expected`] says and is the oneshot answer of the same
/// request with `leaf`'s verified peer (the control), and each answer with
/// a header set is the header-less one, modulo `date`: no header widens or
/// narrows what the credential reads. The ledger is unchanged.
async fn assert_headers_change_nothing(stage: &Stage, leaf: &'static str, holder: Holder) {
    let before = ledger(&stage.pool).await;
    let identity = stage.identity(leaf);
    let uris = role_uris();
    let sets = header_sets(&stage.tls);
    let mut pairs = Vec::new();
    for (route, uri) in &uris {
        for (label, headers) in &sets {
            pairs.push((*route, uri.as_str(), label, headers));
        }
    }
    let requests = pairs
        .iter()
        .map(|(_, uri, _, headers)| Probe::Read(uri).request(headers))
        .collect();
    let answers = over_connections(stage, leaf, requests).await;
    assert_eq!(answers.len(), pairs.len(), "as {leaf}");
    let mut control = None;
    for ((route, uri, label, headers), answer) in pairs.iter().zip(&answers) {
        let what = format!("GET {uri} as {leaf} ({holder:?}), {label}");
        if headers.is_empty() {
            let status = expected(holder, route, uri);
            assert_eq!(answer.status, status, "{what}: the control: {answer:?}");
            let oneshot = get_with(&stage.router, Some(&identity), uri, &[]).await;
            same_answer_modulo_date(answer, &oneshot)
                .unwrap_or_else(|diff| panic!("{what}: TLS != oneshot:\n{diff}"));
            control = Some(answer);
        }
        let control = control.expect("the header-less request comes first");
        same_answer_modulo_date(answer, control)
            .unwrap_or_else(|diff| panic!("{what}: the headers changed it:\n{diff}"));
    }
    assert_unchanged(
        &format!("the reads of {leaf} with claim headers"),
        &before,
        &ledger(&stage.pool).await,
    );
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
/// `forbidden`, on each of the 41 `GET` routes and the 51 write routes,
/// with no header, each claim header alone and all at once; the tables and
/// the audit chain's head unchanged. The control: `SEC`, the `adm_first`
/// the headers name, reads every route with every header set as it reads
/// it without a header ([`assert_headers_change_nothing`]).
#[tokio::test]
async fn a22_neg_no_token_claim_or_session_authenticates_or_authorises_any_route_over_tls() {
    let stage = stage(None).await;
    seed_source(&stage).await;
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
    assert_headers_change_nothing(&stage, SEC, Holder::SecurityAdmin).await;
    let before = ledger(&stage.pool).await;
    for leaf in [UNENROLLED, REVOKED, CREATED_OFF] {
        assert_one_refusal(&stage, leaf, None, "unauthenticated", &before).await;
    }
    let roleless = stage.identity(ROLELESS);
    assert_one_refusal(&stage, ROLELESS, Some(&roleless), "forbidden", &before).await;
    stage.finish().await;
}

/// A lever on an instance `security_admin` is not undone by any token,
/// claim or session over TLS. [`LEVER`] reads every route with every
/// header set as without a header ([`assert_headers_change_nothing`]); its
/// only binding `rb_lever` is disabled, and every route with every header
/// set is then the one 403 `forbidden` of a usable credential without the
/// role (the identity read included: no enabled binding is left); the
/// binding is enabled again and `LEVER` reads every route as before; its
/// identity `adm_lever` is disabled, and every route with every header set
/// is then the one 401 `unauthenticated` of no peer. After each lever the
/// tables and the audit chain's head are as the lever left them.
#[tokio::test]
async fn a22_neg_a_disabled_binding_or_identity_is_not_undone_by_a_token_claim_or_session_over_tls()
{
    let stage = stage(None).await;
    seed_source(&stage).await;
    let identity = stage.identity(LEVER);
    let sec = Some((AdminRole::SecurityAdmin, None));
    enroll(&stage.pool, "lever", &identity, CLIENT_CA_REF, sec).await;
    assert_headers_change_nothing(&stage, LEVER, Holder::SecurityAdmin).await;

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
    assert_headers_change_nothing(&stage, LEVER, Holder::SecurityAdmin).await;

    let off = registry::test_support::disable_admin_identity(&stage.pool, "adm_lever")
        .await
        .unwrap();
    assert_eq!(off.status, Status::Disabled);
    let before = ledger(&stage.pool).await;
    assert_one_refusal(&stage, LEVER, None, "unauthenticated", &before).await;
    stage.finish().await;
}

/// No token, claim or session widens (or narrows) what a credential that
/// holds a role reads over TLS: the instance `auditor` [`AUDITOR`] (which
/// reads the identity alone), `ten_a`'s `trust_admin` [`TRUST_A`] (its
/// tenant's operations it requested, keyset versions and sources, and the
/// identity) and the instance `security_admin` [`SEC`] each read every
/// `GET` route, on `ten_a`'s path, again on `ten_b`'s and on the
/// instance's, with no header, each claim header alone (the bearer token
/// and the session cookie of `adm_first`, the role and group headers, the
/// forwarded certificates) and all at once: each answer is the header-less
/// one, modulo `date`, whose status is the route table's for the role, and
/// the tables and the audit chain's head are unchanged.
#[tokio::test]
async fn a22_neg_no_token_claim_or_session_widens_a_role_holding_credential_over_tls() {
    let stage = stage(None).await;
    seed_source(&stage).await;
    for (leaf, holder) in [
        (AUDITOR, Holder::Auditor),
        (TRUST_A, Holder::TrustA),
        (SEC, Holder::SecurityAdmin),
    ] {
        assert_headers_change_nothing(&stage, leaf, holder).await;
    }
    stage.finish().await;
}
