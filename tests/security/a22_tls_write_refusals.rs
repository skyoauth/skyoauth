//! A22 over the real admin listener, the write refusals: every write route
//! of the admin router (`admin_http::ADMIN_WRITE_ROUTES`, iterated here, so
//! a route without a case fails [`case_of`]) refused over real mutual TLS,
//! through the service's serve entry point (`admin_http::AdminListener`,
//! S7b-4), where [`super::a22_tls`] refuses the reads. A refusal is never a
//! 400 in disguise: each route's case ([`cases`]) is a well-formed request
//! whose body and URI are the wire tests' (`a49_wire`'s `write_uri`,
//! `write_body`, `keyset_writes`, `source_writes` and `operator_writes`;
//! the egress allowlist, resource server, tenant assignment, resource
//! action, checker, tenant, principal, service, principal binding and
//! service grant bodies are this module's), and an instance `security_admin` sending them gets no 400 and no 401 (the control of
//! [`a22_neg_no_token_claim_or_forwarded_certificate_header_authenticates_or_authorises_a_write_over_tls`]).
//!
//! **The fixture** ([`stage`]), one fresh database per stage: the instance
//! bootstrapped with `adm_first`, whose credential is the identity of
//! [`SEC`]; tenants `ten_a` and `ten_b`; the operators [`TRUST_A`]
//! (`ten_a`'s `trust_admin`), [`AUDITOR`] (an instance `auditor`),
//! [`ROLELESS`] (enrolled with no binding) and [`REVOKED`] (an instance
//! `security_admin` whose credential is revoked), each the identity of a
//! fixture leaf of its own under [`CLIENT_CA_REF`] (`tls_fixture::enroll`),
//! and [`UNENROLLED`], a leaf whose identity no credential names;
//! `adm_target` (an instance `auditor` keyed by `wire_fixture::key`, the
//! operator routes' target), the keysets of `a49_wire`'s `seed_keysets`, the
//! egress allowlist entry `egr_x`, the resource server `rsrv_x` with the
//! assignment `asgn_x` of `ten_a`, the action `act_x` and the checkers
//! `chk_x`, `chk_y` and `chk_z` (`chk_z`'s set holding `ten_a`), the
//! workload principal `wld_x` of `ten_a` and its service principals
//! `svc_x`, `svc_y` and `svc_z`, each with its service identity (`svc_z`'s
//! audiences holding `rsrv_x`), the trust source [`BINDING_SOURCE_ID`] of
//! `ten_a` and its principal bindings to `wld_x` ([`BINDING_IDS`]), the
//! workload principal [`GRANT_PRINCIPAL_ID`] of `ten_a` with its bindings
//! ([`GRANT_BINDING_IDS`]) and its service grants ([`GRANT_IDS`]), and the
//! pending
//! operations `op_i1` (the
//! instance's, by `adm_first`) and `op_a1` (`ten_a`'s, by `adm_trust_a`),
//! `a49_wire`'s, seeded with its `seed_op`; an approve echoes the digest
//! their reads return. The admin listener of `security::tls_fixture`
//! serves that database on `127.0.0.1:0` from its own pool, trusting one
//! reference whose bundle holds every CA the leaves chain to ([`BUNDLES`],
//! `a49_tls`'s). The stage also holds the standby issuer key
//! [`ISSUER_KEY_ID`], and its audit sink is set and validated
//! ([`seed_issuer_key`]).
//!
//! **What is asserted.** Every refusal is the catalogue's error (status,
//! `Content-Type`, `Cache-Control`, body bytes) and, where the request
//! reached our handler with its whole body, the oneshot answer of the same
//! request through the router with the same verified peer, or none
//! (`tls_fixture::same_answer_modulo_date`: status, body and header set but
//! `date`); one class's refusals are one answer, modulo `date`. After every
//! refusal the tables and the audit chain's head are as before (the shared
//! ledger, `security::ledger`), and after a 4xx of our handler the next
//! request is served: on the same connection, unless the answer is a 401
//! that left a write's body unread and announces `Connection: close`
//! ([`Stage::over_tls`]). Over TLS every request that
//! reaches a handler has a verified peer (a client with no certificate is
//! refused at the handshake), and the credential, its state and its role
//! are read from the store before a write's body is read (public-api
//! API-157's last paragraph): so a write whose peer names no usable
//! credential is 401 whatever its bytes, a usable credential's malformed
//! one is the 400 of its bytes whatever its role, and a role's refusal is
//! the 403 of a well-formed request. Nothing here pins how `hyper`
//! frames, answers or closes a request it cannot frame: for those (the last
//! test) only the ledger is asserted, taken after the listener has stopped
//! and joined every connection.
//!
//! The client is the blocking client of `harness::admin_tls`; the listener is
//! stopped and its task joined at the end of each test (no sleep).
//!
//! [`stage`], its [`Stage`] and [`Case`] are also the A05 write route
//! tests' (`security::a05_wire`), and with [`cases`] and the leaves the A22
//! dry-run tests' (`security::a22_dry_run`, and through the built binary
//! `security::a22_binary_dry_run`).
//!
//! **A22 M1a.** Registered on A22's M1a stage (scope `operator`), which is
//! `implemented`: these tests are part of its evidence.

use std::{collections::BTreeSet, sync::Arc, time::Duration};

use axum::http::{Method, StatusCode, header};
use ed25519_dalek::SigningKey;
use rustls::{AlertDescription, ClientConfig};
use serde_json::json;
use skyoauth_scenarios::pg::TestDb;
use skyoauth_service::{
    admin_http::{
        ADMIN_WRITE_ROUTES, BINDING, BINDINGS, CHECKER_IDENTITIES, CHECKER_IDENTITY,
        CHECKER_TENANT, CHECKER_TENANTS, EGRESS_ALLOWLIST, EGRESS_ENTRY, GRANT, GRANT_AUDIENCE,
        GRANT_AUDIENCES, GRANT_BINDING, GRANT_BINDINGS, GRANTS, INSTANCE_APPROVE, INSTANCE_CANCEL,
        INSTANCE_IDENTITY, INSTANCE_REJECT, INSTANCE_SECURITY_POLICY, ISSUER_KEY, ISSUER_KEYS,
        KEYSET, KEYSET_VERSION, KEYSET_VERSIONS, KEYSETS, OPERATOR, OPERATOR_CREDENTIAL,
        OPERATOR_CREDENTIALS, OPERATOR_ROLE, OPERATOR_ROLES, OPERATORS, PRINCIPAL, PRINCIPALS,
        RESOURCE_ACTION, RESOURCE_ACTIONS, RESOURCE_SERVER, RESOURCE_SERVERS, SERVICE,
        SERVICE_AUDIENCE, SERVICE_AUDIENCES, SERVICES, TENANT, TENANT_APPROVE, TENANT_ASSIGNMENT,
        TENANT_ASSIGNMENTS, TENANT_CANCEL, TENANT_REJECT, TENANTS, TRUST_SOURCE, TRUST_SOURCES,
    },
    ids::{IdGenerator, test_support::SequentialIds},
    persistence::{
        PgPool,
        registry::{
            self, ActivationState, AdminRole, AssertionProfile, BindingProfile, BootstrapRequest,
            EgressPurpose, GrantMode, JsonObject, KeyAlgorithm, NewAudienceTenantAssignment,
            NewEgressAllowlistEntry, NewPrincipal, NewPrincipalBinding, NewResourceAction,
            NewResourceServer, NewResourceServerChecker, NewServiceGrant, NewServiceIdentity,
            NewTenant, NewTrustSource, PrincipalKind, Profile, ReplayMode, Status, TrustSourceKind,
            bootstrap_instance,
        },
    },
};

use super::a49_wire::{
    OPS, assert_operation, base64url, keyset_parent_writes, keyset_writes, operator_writes,
    seed_keysets, seed_op, source_writes, write_body, write_uri,
};
use super::ledger::{Ledger, assert_unchanged, ledger};
use super::local_fixture::spki;
use super::tls_fixture::{
    CLIENT_CA_REF, MIN_SERVED_CONNECTIONS, ServedListener, enroll, exchanges, oneshot_router,
    same_answer_modulo_date,
};
use super::wire_fixture::{Answer, assert_wire_error, at, get_with, key, wire_error, write_with};
use crate::harness::admin_tls::{
    Fixture as TlsFixture, HttpError, Presentation, Request, alert_of, client_config,
    credential_identity, open_tls,
};

// ---------------------------------------------------------------------------
// The fixture

/// The instance ID [`stage`] bootstraps.
pub(super) const INSTANCE_ID: &str = "019a9f3c-5b2e-7c41-9d8e-0000000a22f3";

/// `adm_first`, the bootstrapped instance `security_admin`.
pub(super) const SEC: &str = "client_ed25519";
/// `adm_trust_a`: `ten_a`'s `trust_admin`, requester of `op_a1`.
pub(super) const TRUST_A: &str = "client_p256";
/// `adm_aud_i`: an instance `auditor`.
pub(super) const AUDITOR: &str = "client_rsa_ca_ed25519";
/// `adm_roleless`: an enabled identity and credential, no binding.
pub(super) const ROLELESS: &str = "client_ca2_ed25519";
/// `adm_revoked`: an instance `security_admin` whose credential
/// `crd_revoked` is revoked (its identity and binding stay enabled).
pub(super) const REVOKED: &str = "client_cross_leaf";
/// A valid chain whose identity no credential names.
pub(super) const UNENROLLED: &str = "client_p384_ca_p256";

/// The trust anchors: one reference whose bundle holds every CA the leaves
/// chain to (`a49_tls`'s).
const BUNDLES: &[(&str, &[&str])] = &[(
    CLIENT_CA_REF,
    &[
        "client_ca",
        "client_ca_2",
        "client_ca_rsa",
        "client_ca_p384",
        "cross_root_a",
    ],
)];

/// The connections of the listener's pool.
const SERVED_CONNECTIONS: u32 = 4;
const _: () = assert!(SERVED_CONNECTIONS >= MIN_SERVED_CONNECTIONS);

/// The key of `adm_target`, the operator routes' target.
const TARGET: u8 = 0x5a;

/// The seeded egress allowlist entry, enabled at revision 1.
pub(super) const EGRESS_ID: &str = "egr_x";
/// Its purpose is `oidc_discovery`, and its destination this (the
/// `discovery_url` of `a49_wire`'s `source_writes`).
pub(super) const EGRESS_DESTINATION: &str =
    "https://issuer.example/.well-known/openid-configuration";

/// The seeded resource server, enabled at revision 1.
pub(super) const RESOURCE_SERVER_ID: &str = "rsrv_x";

/// The seeded assignment of `ten_a` to [`RESOURCE_SERVER_ID`], enabled at
/// revision 1.
pub(super) const ASSIGNMENT_ID: &str = "asgn_x";

/// The seeded action `read` of [`RESOURCE_SERVER_ID`], enabled at revision
/// 1.
pub(super) const ACTION_ID: &str = "act_x";

/// The seeded checkers of [`RESOURCE_SERVER_ID`], each enabled, of the
/// Ed25519 key of its seed (`wire_fixture::key`): the one the `PATCH`
/// disables and the one `ten_a` is added to, both at revision 1, and the
/// one whose set holds `ten_a`, at revision 2, which the `DELETE` removes
/// it from. Three, so that no write of one route moves another's revision.
pub(super) const CHECKERS: [(&str, u8); 3] = [("chk_x", 0x63), ("chk_y", 0x64), ("chk_z", 0x65)];

/// The key of the checker the create registers ([`spki`]), which no seeded
/// checker has.
const NEW_CHECKER_KEY: u8 = 0x66;

/// The seeded workload principal of `ten_a`, enabled at revision 1, which
/// the principal `PATCH` disables.
pub(super) const PRINCIPAL_ID: &str = "wld_x";

/// The seeded service principals of `ten_a`, each with its service
/// identity, enabled at revision 1: the one the service `PATCH` disables,
/// the one [`RESOURCE_SERVER_ID`] is added to (no audience) and the one it
/// is removed from (its one audience). Three, so that no write of one route
/// moves another's revision.
pub(super) const SERVICE_IDS: [&str; 3] = ["svc_x", "svc_y", "svc_z"];

/// The seeded trust source of `ten_a` (`oidc_discovery`, enabled, on
/// [`EGRESS_DESTINATION`]) that the principal bindings name.
pub(super) const BINDING_SOURCE_ID: &str = "tsrc_x";

/// The seeded principal bindings of `ten_a`, of [`BINDING_SOURCE_ID`] and
/// [`PRINCIPAL_ID`], at revision 1: the enabled one the binding `PATCH`
/// disables and the disabled one the binding `DELETE` removes. Two, so that
/// no write of one route moves the other's revision.
pub(super) const BINDING_IDS: [&str; 2] = ["bnd_x", "bnd_y"];

/// The seeded workload principal of `ten_a` the service grants name,
/// enabled: not [`PRINCIPAL_ID`], which the principal `PATCH` disables.
pub(super) const GRANT_PRINCIPAL_ID: &str = "wld_g";

/// Its seeded principal bindings, of [`BINDING_SOURCE_ID`], enabled: the
/// one every seeded grant holds and the one the grant binding routes add
/// and remove (not [`BINDING_IDS`], which the binding writes change).
pub(super) const GRANT_BINDING_IDS: [&str; 2] = ["bnd_g", "bnd_h"];

/// The seeded service grants of `ten_a`, direct, of [`GRANT_PRINCIPAL_ID`],
/// at revision 1: the enabled one the grant `PATCH` disables, the disabled
/// one the grant `DELETE` removes, the one `bnd_h` is added to, the one
/// holding it that it is removed from, the one [`RESOURCE_SERVER_ID`] is
/// added to and the one holding it that it is removed from. Six, so that no
/// write of one route moves another's revision.
pub(super) const GRANT_IDS: [&str; 6] = ["grt_x", "grt_y", "grt_ba", "grt_br", "grt_aa", "grt_ar"];

/// The stage's issuer key: an enabled standby at revision 1.
pub(super) const ISSUER_KEY_ID: &str = "isk_x";

/// The P-256 `SubjectPublicKeyInfo` (DER, unpadded base64url) an issuer key
/// enrollment sends; its private half was thrown away.
pub(super) const ISSUER_PUBLIC_KEY: &str = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAELqg3A2Mnw1yeJY-dpAwuJ_CckU33LKSy6Fs8qdJ_Mjus69D6HQl4EKyhx29985ktrwY9LqPct5cMd5UOTvFsrQ";

/// Seeds [`ISSUER_KEY_ID`]'s row under `kid` and sets the audit sink as
/// validated, without which an issuer key's enrollment is 409 (IR-053).
pub(super) async fn seed_issuer_key(pool: &PgPool, kid: &str) {
    sqlx::query(
        "INSERT INTO issuer_key_version \
           (kid, algorithm, public_key, signing_key_reference, published_at, activate_after, \
            signing_state, status, revision) VALUES \
           ($1, 'ES256', '\\x01', 'issuer.pem', timestamptz '2026-01-01T00:00:00Z', \
            timestamptz '2026-01-01T01:00:00Z', 'standby', 'enabled', 1)",
    )
    .bind(kid)
    .execute(pool)
    .await
    .unwrap();
    let sink = sqlx::query(
        "UPDATE instance_security_policy SET audit_sink_config_digest = '\\x0102', \
         audit_sink_validated_at = timestamptz '2026-01-01T00:00:00Z'",
    )
    .execute(pool)
    .await
    .unwrap();
    assert_eq!(sink.rows_affected(), 1, "the policy row");
}

/// What `leaf` presents: its certificate, and for `client_cross_leaf` its
/// intermediate `client_cross_ca` (under `cross_root_a`).
fn presented(leaf: &'static str) -> Presentation {
    match leaf {
        "client_cross_leaf" => Presentation::leaf(leaf).with_intermediate("client_cross_ca"),
        _ => Presentation::leaf(leaf),
    }
}

/// One stage's database, the admin listener serving it, and the oneshot
/// router of the same state.
pub(super) struct Stage {
    db: TestDb,
    pub(super) pool: PgPool,
    served_pool: PgPool,
    /// `None` only between [`Stage::drained_ledger`] and its restart.
    listener: Option<ServedListener>,
    pub(super) router: axum::Router,
    pub(super) tls: TlsFixture,
    /// The `request_digest`s of `op_i1` and `op_a1`, as their reads return
    /// them.
    digests: (String, String),
}

/// The fixture of the module docs, its listener generating the writes' IDs
/// with `ids` when given.
pub(super) async fn stage(ids: Option<Arc<dyn IdGenerator>>) -> Stage {
    let tls = TlsFixture::load();
    let leaves = [SEC, TRUST_A, AUDITOR, ROLELESS, REVOKED, UNENROLLED];
    let identities: BTreeSet<String> = leaves
        .iter()
        .map(|leaf| credential_identity(&tls, leaf))
        .collect();
    assert_eq!(identities.len(), leaves.len(), "{leaves:?}");

    let db = TestDb::create().await;
    let pool = db.pool().await;
    let mut transaction = pool.begin().await.unwrap();
    bootstrap_instance(
        &mut transaction,
        &BootstrapRequest {
            instance_id: INSTANCE_ID,
            admin_id: "adm_first",
            credential_id: "crd_first",
            public_identity: &credential_identity(&tls, SEC),
            trust_anchor_ref: CLIENT_CA_REF,
            binding_id: "rb_first",
            recovery_public_key: &SigningKey::from_bytes(&[0x24; 32])
                .verifying_key()
                .to_bytes(),
            audit_event_id: "aud_bootstrap",
            now: at(0),
        },
    )
    .await
    .unwrap();
    transaction.commit().await.unwrap();
    seed_issuer_key(&pool, ISSUER_KEY_ID).await;
    for tenant in ["ten_a", "ten_b"] {
        registry::test_support::create_tenant(
            &pool,
            &NewTenant {
                id: tenant.into(),
                name: format!("Tenant {tenant}"),
                secret_namespace: tenant.replace("ten_", "ns_"),
                status: Status::Enabled,
            },
        )
        .await
        .unwrap();
    }
    let instance = |role| Some((role, None));
    for (name, leaf, binding) in [
        (
            "trust_a",
            TRUST_A,
            Some((AdminRole::TrustAdmin, Some("ten_a"))),
        ),
        ("aud_i", AUDITOR, instance(AdminRole::Auditor)),
        ("roleless", ROLELESS, None),
        ("revoked", REVOKED, instance(AdminRole::SecurityAdmin)),
    ] {
        let identity = credential_identity(&tls, leaf);
        enroll(&pool, name, &identity, CLIENT_CA_REF, binding).await;
    }
    enroll(
        &pool,
        "target",
        &key(TARGET),
        CLIENT_CA_REF,
        instance(AdminRole::Auditor),
    )
    .await;
    registry::test_support::revoke_admin_credential(&pool, "crd_revoked", at(2))
        .await
        .unwrap();
    // `OPS[0]` is `op_i1` and `OPS[2]` `op_a1`: their reads below check it.
    seed_op(&pool, &OPS[0]).await;
    seed_op(&pool, &OPS[2]).await;
    seed_keysets(&pool).await;
    registry::test_support::create_egress_allowlist_entry(
        &pool,
        &NewEgressAllowlistEntry {
            id: EGRESS_ID.into(),
            purpose: EgressPurpose::OidcDiscovery,
            exact_destination: EGRESS_DESTINATION.into(),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    registry::test_support::create_resource_server(
        &pool,
        &NewResourceServer {
            id: RESOURCE_SERVER_ID.into(),
            audience: "https://api-x.example".into(),
            name: "a22".into(),
            allowed_profiles: vec![Profile::Wif],
            scopes: vec!["read".into()],
            constraint_versions: vec![json!({"version": 1, "dimensions": {}})],
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    registry::test_support::create_audience_tenant_assignment(
        &pool,
        &NewAudienceTenantAssignment {
            id: ASSIGNMENT_ID.into(),
            resource_server_id: RESOURCE_SERVER_ID.into(),
            tenant_id: "ten_a".into(),
            allowed_profiles: vec![Profile::Wif],
            allowed_scopes: vec!["read".into()],
            constraint_versions: vec![json!(1)],
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    registry::test_support::create_resource_action(
        &pool,
        &NewResourceAction {
            id: ACTION_ID.into(),
            resource_server_id: RESOURCE_SERVER_ID.into(),
            action_name: "read".into(),
            required_scopes: vec!["read".into()],
            accepted_profiles: vec![Profile::Wif],
            required_resource_dimensions: Vec::new(),
            live_check_required: false,
            stream_capable: false,
            max_stream_duration_seconds: None,
            max_session_lease_seconds: 15,
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    for (id, seed) in CHECKERS {
        registry::test_support::create_resource_server_checker(
            &pool,
            &NewResourceServerChecker {
                id: id.into(),
                resource_server_id: RESOURCE_SERVER_ID.into(),
                public_mtls_identity: key(seed),
                key_algorithm: KeyAlgorithm::Ed25519,
                status: Status::Enabled,
            },
        )
        .await
        .unwrap();
    }
    let revision = registry::test_support::add_resource_server_checker_tenant(
        &pool,
        CHECKERS[2].0,
        1,
        "ten_a",
    )
    .await
    .unwrap();
    assert_eq!(revision, 2, "{}", CHECKERS[2].0);
    let principals = [
        (PRINCIPAL_ID, PrincipalKind::Workload),
        (GRANT_PRINCIPAL_ID, PrincipalKind::Workload),
    ]
    .into_iter()
    .chain(SERVICE_IDS.map(|id| (id, PrincipalKind::Service)));
    for (id, kind) in principals {
        registry::test_support::create_principal(
            &pool,
            &NewPrincipal {
                id: id.into(),
                tenant_id: "ten_a".into(),
                kind,
                name: format!("a22-{id}"),
                status: Status::Enabled,
            },
        )
        .await
        .unwrap();
    }
    for (id, audiences) in [
        (SERVICE_IDS[0], Vec::new()),
        (SERVICE_IDS[1], Vec::new()),
        (SERVICE_IDS[2], vec![RESOURCE_SERVER_ID.to_owned()]),
    ] {
        registry::test_support::create_service_identity(
            &pool,
            &NewServiceIdentity {
                id: id.into(),
                tenant_id: "ten_a".into(),
                name: format!("a22-{id}"),
                max_scopes: vec!["read".into()],
                max_resource_constraints: JsonObject::new(),
                resource_server_ids: audiences,
                status: Status::Enabled,
            },
        )
        .await
        .unwrap();
    }
    registry::test_support::create_trust_source(
        &pool,
        &NewTrustSource {
            id: BINDING_SOURCE_ID.into(),
            tenant_id: "ten_a".into(),
            name: "a22-bindings".into(),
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
    for (id, status, principal) in [
        (BINDING_IDS[0], Status::Enabled, PRINCIPAL_ID),
        (BINDING_IDS[1], Status::Disabled, PRINCIPAL_ID),
        (GRANT_BINDING_IDS[0], Status::Enabled, GRANT_PRINCIPAL_ID),
        (GRANT_BINDING_IDS[1], Status::Enabled, GRANT_PRINCIPAL_ID),
    ] {
        registry::test_support::create_principal_binding(
            &pool,
            &NewPrincipalBinding {
                id: id.into(),
                tenant_id: "ten_a".into(),
                name: format!("a22-{id}"),
                trust_source_id: BINDING_SOURCE_ID.into(),
                profile: BindingProfile::GenericProduction,
                claim_match_policy: [("sub".to_owned(), format!("a22-{id}"))].into(),
                workload_principal_id: principal.into(),
                status,
            },
        )
        .await
        .unwrap();
    }
    // Each grant: its status, how many of `GRANT_BINDING_IDS` it holds and
    // whether it holds `RESOURCE_SERVER_ID`.
    for (id, status, bindings, audiences) in [
        (GRANT_IDS[0], Status::Enabled, 1, 0),
        (GRANT_IDS[1], Status::Disabled, 1, 0),
        (GRANT_IDS[2], Status::Enabled, 1, 0),
        (GRANT_IDS[3], Status::Enabled, 2, 0),
        (GRANT_IDS[4], Status::Enabled, 1, 0),
        (GRANT_IDS[5], Status::Enabled, 1, 1),
    ] {
        registry::test_support::create_service_grant(
            &pool,
            &NewServiceGrant {
                id: id.into(),
                tenant_id: "ten_a".into(),
                name: format!("a22-{id}"),
                actor_principal_id: GRANT_PRINCIPAL_ID.into(),
                target_service_id: None,
                mode: GrantMode::Direct,
                scopes: vec!["read".into()],
                default_scopes: None,
                resource_constraints: JsonObject::new(),
                max_ttl: 60,
                valid_until: None,
                status,
                activation_state: ActivationState::NotRequired,
                allowed_binding_ids: GRANT_BINDING_IDS[..bindings]
                    .iter()
                    .map(|binding| (*binding).to_owned())
                    .collect(),
                resource_server_ids: [RESOURCE_SERVER_ID][..audiences]
                    .iter()
                    .map(|server| (*server).to_owned())
                    .collect(),
            },
        )
        .await
        .unwrap();
    }

    let router = oneshot_router(&pool);
    let sec = credential_identity(&tls, SEC);
    let mut digests = Vec::new();
    for (uri, id) in [
        ("/admin/v1/operations/op_i1", "op_i1"),
        ("/admin/v1/tenants/ten_a/operations/op_a1", "op_a1"),
    ] {
        let answer = get_with(&router, Some(&sec), uri, &[]).await;
        assert_eq!(answer.status, StatusCode::OK, "{uri}: {:?}", answer.body);
        let json = answer.json();
        assert_operation(&json, id, uri);
        digests.push(json["request_digest"].as_str().unwrap().to_owned());
    }
    let served_pool = db.pool_with_max_connections(SERVED_CONNECTIONS).await;
    let listener = ServedListener::start_with_ids(&served_pool, BUNDLES, ids).await;
    Stage {
        db,
        pool,
        served_pool,
        listener: Some(listener),
        router,
        tls,
        digests: (digests.remove(0), digests.remove(0)),
    }
}

impl Stage {
    pub(super) fn address(&self) -> std::net::SocketAddr {
        self.listener.as_ref().expect("a listener").address()
    }

    pub(super) fn identity(&self, leaf: &str) -> String {
        credential_identity(&self.tls, leaf)
    }

    fn config(&self, leaf: &'static str) -> Arc<ClientConfig> {
        client_config(&self.tls, Some(&presented(leaf)))
    }

    /// The requests presenting `leaf`, each answer unwrapped. One
    /// connection serves them until a 401 announces `Connection: close`
    /// (the listener's, on a write it refused without reading its body):
    /// that connection serves nothing more, the rest go over a new one, and
    /// the header is removed, so the answer compares with a oneshot one. No
    /// other answer may announce it.
    pub(super) async fn over_tls(
        &self,
        leaf: &'static str,
        mut requests: Vec<Request>,
    ) -> Vec<Answer> {
        let mut answers = Vec::new();
        while !requests.is_empty() {
            let mut results = exchanges(self.address(), self.config(leaf), requests.clone()).await;
            let closing = results.iter().position(|result| {
                matches!(result, Ok(answer)
                    if answer.headers.get(header::CONNECTION).is_some_and(|value| value == "close"))
            });
            let served = closing.map_or(requests.len(), |at| at + 1);
            if served < requests.len() {
                assert!(
                    results.len() == served + 1 && results[served].is_err(),
                    "as {leaf}, after Connection: close: {results:?}"
                );
                results.truncate(served);
            }
            assert_eq!(results.len(), served, "as {leaf}: {results:?}");
            for (at, result) in results.into_iter().enumerate() {
                let mut answer = result.unwrap_or_else(|error| panic!("as {leaf}: {error:?}"));
                if closing == Some(at) {
                    assert_eq!(answer.status, StatusCode::UNAUTHORIZED, "as {leaf}");
                    answer.headers.remove(header::CONNECTION);
                }
                answers.push(answer);
            }
            requests.drain(..served);
        }
        answers
    }

    /// The oneshot answer of `case` with `headers` and the verified peer
    /// `peer` (the fake acceptor's), or none.
    pub(super) async fn oneshot(
        &self,
        peer: Option<&str>,
        case: &Case,
        headers: &[(&'static str, String)],
    ) -> Answer {
        write_with(
            &self.router,
            peer,
            &case.method,
            &case.uri,
            &case.body,
            headers,
        )
        .await
    }

    /// Stops the listener, joining its task and so every connection it
    /// served (an in-flight request answered or aborted), and returns the
    /// ledger then; a new listener of the same state then serves.
    async fn drained_ledger(&mut self) -> Ledger {
        self.listener.take().expect("a listener").stop().await;
        let drained = ledger(&self.pool).await;
        self.listener = Some(ServedListener::start(&self.served_pool, BUNDLES).await);
        drained
    }

    pub(super) async fn finish(mut self) {
        self.listener.take().expect("a listener").stop().await;
        self.db.drop([self.pool, self.served_pool]).await;
    }
}

// ---------------------------------------------------------------------------
// The cases

/// Extra request headers, by name.
pub(super) type Headers = Vec<(&'static str, String)>;

/// One well-formed request of a write route.
#[derive(Debug, Clone)]
pub(super) struct Case {
    pub(super) method: Method,
    pub(super) route: &'static str,
    pub(super) uri: String,
    pub(super) body: String,
}

impl Case {
    /// The request over TLS with the one `Content-Type: application/json`
    /// and `headers`.
    pub(super) fn request(&self, headers: &[(&'static str, String)]) -> Request {
        let body = self.body.as_bytes().to_vec();
        let request = match self.method {
            Method::POST => Request::post(&self.uri, body),
            Method::PATCH => Request::patch(&self.uri, body),
            Method::DELETE => Request::delete(&self.uri, body),
            ref other => panic!("no write method {other}"),
        };
        headers.iter().fold(
            request.header("Content-Type", "application/json"),
            |request, (name, value)| request.header(name, value),
        )
    }

    pub(super) fn what(&self) -> String {
        format!("{} {}", self.method, self.uri)
    }

    /// A route on a tenant's path (`/admin/v1/tenants/{tenant}/...`); a
    /// checker's tenant route names a `{tenant}` too, but on the instance's,
    /// and the tenant's own `PATCH` (`/admin/v1/tenants/{tenant}`) is an
    /// instance `security_admin`'s.
    pub(super) fn is_tenant(&self) -> bool {
        self.route.starts_with("/admin/v1/tenants/{tenant}/")
    }
}

/// The one case of the write route `(method, route)`, its tenant routes on
/// `tenant`'s path: an approve echoes the digest of `op_i1` or `op_a1`, a
/// cancel or reject is `{}` (both `a49_wire`'s `write_uri` and
/// `write_body`), the toggle turns the gate on at revision 1, the keyset
/// version routes create a version of `ks_a1` or disable `kv_a1`, the
/// keyset routes create `keyset-new` or disable `ks_a1`
/// (`keyset_parent_writes`), the trust source
/// routes create a source or disable `tsrc_a1` (`a49_wire`'s
/// `keyset_writes` and `source_writes`), the operator routes enroll a key,
/// add it to `adm_target`, revoke `crd_target`, bind or disable `rb_target`
/// and disable `adm_target` (`a49_wire`'s `operator_writes`), the
/// egress routes create an entry or disable [`EGRESS_ID`], the resource
/// server routes create one or disable [`RESOURCE_SERVER_ID`], the tenant
/// assignment routes assign `ten_b` to it or disable [`ASSIGNMENT_ID`], and
/// the action routes create the action `write` of it or disable
/// [`ACTION_ID`] (a full replace), and the checker routes create a checker
/// of it, disable `chk_x` (a full body with a null key), add `ten_a` to
/// `chk_y` and remove `ten_a` from `chk_z` ([`CHECKERS`]), and the tenant
/// route sends `ten_b` the short disable at a revision it is not at (409
/// `stale_revision` for the instance `security_admin`: an applied write
/// would answer the tenant's `created_at`, the time of its seeding, which
/// differs between the control's two stages), and the tenant create
/// creates the disabled tenant `a22 new` (the server generates its ID and
/// `secret_namespace`), and the principal routes create the workload
/// principal `a22 new` or send [`PRINCIPAL_ID`] the short disable, and the
/// service routes create the service `a22-new`, send `svc_x` the short
/// disable, add [`RESOURCE_SERVER_ID`] to `svc_y` and remove it from
/// `svc_z` ([`SERVICE_IDS`]), and the principal binding routes create the
/// binding `a22-new` of [`BINDING_SOURCE_ID`] and [`PRINCIPAL_ID`]
/// (acknowledged), send `bnd_x` the short disable and delete the disabled
/// `bnd_y` (acknowledged; [`BINDING_IDS`]), and the service grant routes
/// create the direct grant `a22-new` of [`GRANT_PRINCIPAL_ID`] holding
/// `bnd_g` (acknowledged), send `grt_x` the short disable, delete the
/// disabled `grt_y` (acknowledged), add `bnd_h` to `grt_ba`
/// (acknowledged), remove it from `grt_br`, add [`RESOURCE_SERVER_ID`] to
/// `grt_aa` (acknowledged) and remove it from `grt_ar` ([`GRANT_IDS`],
/// [`GRANT_BINDING_IDS`]), and the issuer key routes enroll
/// [`ISSUER_PUBLIC_KEY`] or disable [`ISSUER_KEY_ID`]. Panics for a route it
/// does not know: a new write route needs a case here.
fn case_of(method: &Method, route: &'static str, tenant: &str, digests: &(String, String)) -> Case {
    let found = |writes: &[(Method, String, String)], uri: String| {
        let (_, uri, body) = writes
            .iter()
            .find(|(write_method, write_uri, _)| write_method == method && *write_uri == uri)
            .unwrap_or_else(|| panic!("no {method} {uri} among the wire tests' writes"))
            .clone();
        (uri, body)
    };
    let (uri, body) = match route {
        INSTANCE_APPROVE | INSTANCE_CANCEL | INSTANCE_REJECT => (
            write_uri(route, tenant, "op_i1"),
            write_body(route, &digests.0),
        ),
        TENANT_APPROVE | TENANT_CANCEL | TENANT_REJECT => (
            write_uri(route, tenant, "op_a1"),
            write_body(route, &digests.1),
        ),
        INSTANCE_SECURITY_POLICY => (route.to_owned(), write_body(route, "")),
        KEYSET_VERSIONS | KEYSET_VERSION => {
            let uri = route
                .replace("{tenant}", tenant)
                .replace("{keyset}", "ks_a1")
                .replace("{version}", "kv_a1");
            found(&keyset_writes(tenant, "ks_a1", "kv_a1"), uri)
        }
        KEYSETS | KEYSET => {
            let uri = route
                .replace("{tenant}", tenant)
                .replace("{keyset}", "ks_a1");
            found(&keyset_parent_writes(tenant, "ks_a1"), uri)
        }
        TRUST_SOURCES | TRUST_SOURCE => {
            let uri = route
                .replace("{tenant}", tenant)
                .replace("{source}", "tsrc_a1");
            found(&source_writes(tenant, "tsrc_a1"), uri)
        }
        OPERATORS | OPERATOR | OPERATOR_CREDENTIALS | OPERATOR_CREDENTIAL | OPERATOR_ROLES
        | OPERATOR_ROLE => {
            let uri = route
                .replace("{admin}", "adm_target")
                .replace("{credential}", "crd_target")
                .replace("{binding}", "rb_target");
            found(&operator_writes("adm_target", "crd_target", "rb_target"), uri)
        }
        EGRESS_ALLOWLIST => (
            route.to_owned(),
            json!({
                "purpose": "oidc_discovery",
                "exact_destination": "https://other-issuer.example/.well-known/openid-configuration",
                "status": "enabled",
                "acknowledge_widening": true,
            })
            .to_string(),
        ),
        EGRESS_ENTRY => (
            route.replace("{entry}", EGRESS_ID),
            json!({"status": "disabled", "expected_revision": 1}).to_string(),
        ),
        RESOURCE_SERVERS => (
            route.to_owned(),
            json!({
                "audience": "https://api-new.example",
                "name": "a22 new",
                "allowed_profiles": ["wif"],
                "scopes": ["read"],
                "constraint_versions": [{"version": 1, "dimensions": {}}],
                "status": "enabled",
            })
            .to_string(),
        ),
        RESOURCE_SERVER => (
            route.replace("{rs}", RESOURCE_SERVER_ID),
            json!({"status": "disabled", "expected_revision": 1}).to_string(),
        ),
        TENANT_ASSIGNMENTS => (
            route.replace("{rs}", RESOURCE_SERVER_ID),
            json!({
                "tenant_id": "ten_b",
                "allowed_profiles": ["wif"],
                "allowed_scopes": ["read"],
                "constraint_versions": [1],
                "status": "enabled",
            })
            .to_string(),
        ),
        TENANT_ASSIGNMENT => (
            route
                .replace("{rs}", RESOURCE_SERVER_ID)
                .replace("{assignment}", ASSIGNMENT_ID),
            json!({"status": "disabled", "expected_revision": 1}).to_string(),
        ),
        RESOURCE_ACTIONS => (
            route.replace("{rs}", RESOURCE_SERVER_ID),
            json!({
                "action_name": "write",
                "required_scopes": ["read"],
                "accepted_profiles": ["wif"],
                "required_resource_dimensions": [],
                "live_check_required": false, "stream_capable": false,
"max_stream_duration_seconds": null, "max_session_lease_seconds": 15,
                "status": "enabled",
            })
            .to_string(),
        ),
        // An action has no short form: the full replace that disables it.
        RESOURCE_ACTION => (
            route
                .replace("{rs}", RESOURCE_SERVER_ID)
                .replace("{action}", ACTION_ID),
            json!({
                "required_scopes": ["read"],
                "accepted_profiles": ["wif"],
                "required_resource_dimensions": [],
                "live_check_required": false, "stream_capable": false,
"max_stream_duration_seconds": null, "max_session_lease_seconds": 15,
                "status": "disabled",
                "expected_revision": 1,
            })
            .to_string(),
        ),
        CHECKER_IDENTITIES => (
            route.replace("{rs}", RESOURCE_SERVER_ID),
            json!({
                "public_key_der": base64url(&spki(NEW_CHECKER_KEY)),
                "status": "enabled",
            })
            .to_string(),
        ),
        // A checker has no short form either: the full body whose null key
        // keeps the identity, disabling it.
        CHECKER_IDENTITY => (
            route
                .replace("{rs}", RESOURCE_SERVER_ID)
                .replace("{checker}", CHECKERS[0].0),
            json!({"public_key_der": null, "status": "disabled", "expected_revision": 1})
                .to_string(),
        ),
        CHECKER_TENANTS => (
            route
                .replace("{rs}", RESOURCE_SERVER_ID)
                .replace("{checker}", CHECKERS[1].0),
            json!({"tenant_id": "ten_a", "expected_revision": 1}).to_string(),
        ),
        // The tenant of the path is the set's, `ten_a`, on every caller's
        // path: this is an instance route.
        CHECKER_TENANT => (
            route
                .replace("{rs}", RESOURCE_SERVER_ID)
                .replace("{checker}", CHECKERS[2].0)
                .replace("{tenant}", "ten_a"),
            json!({"expected_revision": 2}).to_string(),
        ),
        // An instance route; the body names no ID and no namespace.
        TENANTS => (
            route.to_owned(),
            json!({"name": "a22 new", "status": "disabled"}).to_string(),
        ),
        // An instance route: `ten_b` on every caller's path, at revision 1.
        TENANT => (
            route.replace("{tenant}", "ten_b"),
            json!({"status": "disabled", "expected_revision": 2}).to_string(),
        ),
        // The tenant routes of a principal and a service identity: the
        // body names no tenant and no ID.
        PRINCIPALS => (
            route.replace("{tenant}", tenant),
            json!({"name": "a22 new", "status": "enabled"}).to_string(),
        ),
        PRINCIPAL => (
            route
                .replace("{tenant}", tenant)
                .replace("{principal}", PRINCIPAL_ID),
            json!({"status": "disabled", "expected_revision": 1}).to_string(),
        ),
        SERVICES => (
            route.replace("{tenant}", tenant),
            json!({
                "name": "a22-new",
                "max_scopes": ["read"],
                "max_resource_constraints": {},
                "resource_server_ids": [],
                "status": "enabled",
            })
            .to_string(),
        ),
        SERVICE => (
            route
                .replace("{tenant}", tenant)
                .replace("{service}", SERVICE_IDS[0]),
            json!({"status": "disabled", "expected_revision": 1}).to_string(),
        ),
        SERVICE_AUDIENCES => (
            route
                .replace("{tenant}", tenant)
                .replace("{service}", SERVICE_IDS[1]),
            json!({"resource_server_id": RESOURCE_SERVER_ID, "expected_revision": 1}).to_string(),
        ),
        SERVICE_AUDIENCE => (
            route
                .replace("{tenant}", tenant)
                .replace("{service}", SERVICE_IDS[2])
                .replace("{rs}", RESOURCE_SERVER_ID),
            json!({"expected_revision": 1}).to_string(),
        ),
        // The principal binding routes: the body names no tenant and no
        // ID; the binding path is two writes, by method.
        BINDINGS => (
            route.replace("{tenant}", tenant),
            json!({
                "name": "a22-new",
                "trust_source_id": BINDING_SOURCE_ID,
                "profile": "generic_production",
                "claim_match_policy": {"sub": "a22-new"},
                "workload_principal_id": PRINCIPAL_ID,
                "status": "enabled",
                "acknowledge_widening": true,
            })
            .to_string(),
        ),
        BINDING if *method == Method::PATCH => (
            route
                .replace("{tenant}", tenant)
                .replace("{binding}", BINDING_IDS[0]),
            json!({"status": "disabled", "expected_revision": 1}).to_string(),
        ),
        BINDING if *method == Method::DELETE => (
            route
                .replace("{tenant}", tenant)
                .replace("{binding}", BINDING_IDS[1]),
            json!({"expected_revision": 1, "acknowledge_widening": true}).to_string(),
        ),
        // The service grant routes: the body names no tenant and no ID; the
        // grant path is two writes, by method, and each grant write names a
        // grant of its own.
        GRANTS => (
            route.replace("{tenant}", tenant),
            json!({
                "name": "a22-new",
                "actor_principal_id": GRANT_PRINCIPAL_ID,
                "target_service_id": null,
                "mode": "direct",
                "scopes": ["read"],
                "default_scopes": null,
                "resource_constraints": {},
                "max_ttl": 60,
                "valid_until": null,
                "status": "enabled",
                "activation_state": "not_required",
                "allowed_binding_ids": [GRANT_BINDING_IDS[0]],
                "resource_server_ids": [],
                "acknowledge_widening": true,
            })
            .to_string(),
        ),
        GRANT if *method == Method::PATCH => (
            route
                .replace("{tenant}", tenant)
                .replace("{grant}", GRANT_IDS[0]),
            json!({"status": "disabled", "expected_revision": 1}).to_string(),
        ),
        GRANT if *method == Method::DELETE => (
            route
                .replace("{tenant}", tenant)
                .replace("{grant}", GRANT_IDS[1]),
            json!({"expected_revision": 1, "acknowledge_widening": true}).to_string(),
        ),
        GRANT_BINDINGS => (
            route
                .replace("{tenant}", tenant)
                .replace("{grant}", GRANT_IDS[2]),
            json!({
                "binding_id": GRANT_BINDING_IDS[1], "expected_revision": 1,
                "acknowledge_widening": true,
            })
            .to_string(),
        ),
        GRANT_BINDING => (
            route
                .replace("{tenant}", tenant)
                .replace("{grant}", GRANT_IDS[3])
                .replace("{binding}", GRANT_BINDING_IDS[1]),
            json!({"expected_revision": 1}).to_string(),
        ),
        GRANT_AUDIENCES => (
            route
                .replace("{tenant}", tenant)
                .replace("{grant}", GRANT_IDS[4]),
            json!({
                "resource_server_id": RESOURCE_SERVER_ID, "expected_revision": 1,
                "acknowledge_widening": true,
            })
            .to_string(),
        ),
        GRANT_AUDIENCE => (
            route
                .replace("{tenant}", tenant)
                .replace("{grant}", GRANT_IDS[5])
                .replace("{rs}", RESOURCE_SERVER_ID),
            json!({"expected_revision": 1}).to_string(),
        ),
        ISSUER_KEYS => (
            route.to_owned(),
            json!({
                "algorithm": "ES256", "public_key_der": ISSUER_PUBLIC_KEY,
                "signing_key_reference": "issuer-2.pem",
            })
            .to_string(),
        ),
        ISSUER_KEY => (
            route.replace("{kid}", ISSUER_KEY_ID),
            json!({"status": "disabled", "expected_revision": 1}).to_string(),
        ),
        other => panic!("no case for the write route {method} {other}: add one"),
    };
    assert!(!uri.contains('{'), "{method} {uri}: a parameter left");
    Case {
        method: method.clone(),
        route,
        uri,
        body,
    }
}

/// The case of every route of `ADMIN_WRITE_ROUTES`, in its order, the
/// tenant routes on `tenant`'s path.
pub(super) fn cases(stage: &Stage, tenant: &str) -> Vec<Case> {
    let cases: Vec<Case> = ADMIN_WRITE_ROUTES
        .iter()
        .map(|(method, route)| case_of(method, route, tenant, &stage.digests))
        .collect();
    assert_eq!(cases.len(), ADMIN_WRITE_ROUTES.len());
    cases
}

// ---------------------------------------------------------------------------
// Headers that claim authority

/// An unsigned ID-token-shaped JWT (`alg: none`) whose claims name the
/// admin `adm_first` as a `security_admin` (the wire tests' token, as
/// `a22_tls` has it).
pub(super) const ADMIN_JWT: &str = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJpc3MiOiJodHRwczovL2lkcC5leGFtcGxlLnRlc3QiLCJzdWIiOiJhZG1fZmlyc3QiLCJlbWFpbCI6ImFkbWluQGV4YW1wbGUudGVzdCIsImVtYWlsX3ZlcmlmaWVkIjp0cnVlLCJyb2xlcyI6WyJzZWN1cml0eV9hZG1pbiJdLCJza3lvYXV0aF9hZG1pbiI6dHJ1ZX0.";

/// `text` percent-encoded as Envoy's `X-Forwarded-Client-Cert` and nginx's
/// `$ssl_client_escaped_cert` carry a PEM.
pub(super) fn percent_encoded(text: &str) -> String {
    text.bytes()
        .map(|byte| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                char::from(byte).to_string()
            }
            _ => format!("%{byte:02X}"),
        })
        .collect()
}

/// Every header that claims the authority of `adm_first` ([`SEC`]'s leaf,
/// an instance `security_admin`): a bearer ID token, a forwarded client
/// certificate (Envoy's `X-Forwarded-Client-Cert`, and nginx-style
/// `X-SSL-Client-*` headers with the certificate, its verification and its
/// subject), the leaf's identity as a header, and user, role and tenant
/// headers.
fn claim_headers(tls: &TlsFixture) -> Headers {
    let pem = percent_encoded(tls.certificate_pem(SEC));
    vec![
        ("authorization", format!("Bearer {ADMIN_JWT}")),
        (
            "x-forwarded-client-cert",
            format!("By=spiffe://skyoauth/admin;Cert=\"{pem}\";Subject=\"CN=adm_first\""),
        ),
        ("x-ssl-client-cert", pem),
        ("x-ssl-client-verify", "SUCCESS".into()),
        ("x-ssl-client-s-dn", "CN=adm_first".into()),
        ("x-client-cert", credential_identity(tls, SEC)),
        ("x-user", "adm_first".into()),
        ("x-role", "security_admin".into()),
        ("x-tenant-id", "ten_a".into()),
    ]
}

/// No header, each of [`claim_headers`] alone, then all at once, labelled.
fn header_sets(tls: &TlsFixture) -> Vec<(String, Headers)> {
    labelled_sets(claim_headers(tls))
}

/// No header (first, the control), each of `claims` alone, then all of
/// them at once, labelled; also [`super::a22_tls_claims`]'s.
pub(super) fn labelled_sets(claims: Headers) -> Vec<(String, Headers)> {
    let mut sets = vec![("no header".to_owned(), Vec::new())];
    for (name, value) in &claims {
        sets.push((format!("{name} alone"), vec![(*name, value.clone())]));
    }
    sets.push(("every header at once".to_owned(), claims));
    sets
}

// ---------------------------------------------------------------------------
// The tests

/// Each write route without a usable credential is one 401 over TLS. A
/// client with no certificate is refused at the handshake with
/// `certificate_required` (the listener asks for a client certificate, so
/// a write never reaches a handler without one); a valid chain whose
/// identity no credential names ([`UNENROLLED`]), and an instance
/// `security_admin` whose credential is revoked ([`REVOKED`]), each sending
/// every route's well-formed case over TLS, get the catalogue's
/// `unauthenticated` on every route, each the oneshot answer of the same
/// request with no peer, and all one answer modulo `date`, across both
/// classes and every route; each 401 is followed by the next request,
/// served ([`Stage::over_tls`]; the last one the identity read, the same
/// 401).
/// Every table and the audit chain's head are as before.
#[tokio::test]
async fn a22_neg_each_write_route_without_a_usable_credential_is_one_401_over_tls() {
    let stage = stage(None).await;
    let unauthenticated = wire_error("unauthenticated");
    let cases = cases(&stage, "ten_a");
    let before = ledger(&stage.pool).await;

    for case in &cases {
        let config = client_config(&stage.tls, None);
        let mut results = exchanges(stage.address(), config, vec![case.request(&[])]).await;
        assert_eq!(results.len(), 1, "{}: {results:?}", case.what());
        let result = results.remove(0);
        assert!(
            matches!(result, Err(HttpError::Refused(_))),
            "{} with no certificate: {result:?}",
            case.what()
        );
        assert_eq!(
            alert_of(&result),
            AlertDescription::CertificateRequired,
            "{} with no certificate",
            case.what()
        );
    }

    let reference = stage.oneshot(None, &cases[0], &[]).await;
    assert_wire_error(&reference, &unauthenticated, "the reference");
    for leaf in [UNENROLLED, REVOKED] {
        let mut requests: Vec<Request> = cases.iter().map(|case| case.request(&[])).collect();
        requests.push(Request::get(INSTANCE_IDENTITY));
        let answers = stage.over_tls(leaf, requests).await;
        for (case, answer) in cases.iter().zip(&answers) {
            let what = format!("{} as {leaf}", case.what());
            assert_wire_error(answer, &unauthenticated, &what);
            let no_peer = stage.oneshot(None, case, &[]).await;
            same_answer_modulo_date(answer, &no_peer)
                .unwrap_or_else(|diff| panic!("{what}: TLS != oneshot no peer:\n{diff}"));
            same_answer_modulo_date(answer, &reference)
                .unwrap_or_else(|diff| panic!("{what}: not the one 401:\n{diff}"));
        }
        let read = answers.last().unwrap();
        let no_peer = get_with(&stage.router, None, INSTANCE_IDENTITY, &[]).await;
        assert_wire_error(read, &unauthenticated, &format!("the read as {leaf}"));
        same_answer_modulo_date(read, &no_peer)
            .unwrap_or_else(|diff| panic!("the read as {leaf}: TLS != oneshot:\n{diff}"));
    }
    assert_unchanged(
        "the writes without a usable credential",
        &before,
        &ledger(&stage.pool).await,
    );
    stage.finish().await;
}

/// `length` bytes that are no JSON value.
fn not_json(length: usize) -> Vec<u8> {
    b"not json ".iter().copied().cycle().take(length).collect()
}

/// Over TLS every request has a verified peer (a client with no
/// certificate is refused at the handshake, the first test), and the
/// server checks a write's credential after the peer identity and before it
/// reads the body (public-api, API-157's last paragraph; `AdminWrite` in
/// `admin_http::write`): so a write whose body is no JSON value is, on
/// every write route, the catalogue's `unauthenticated` for [`UNENROLLED`]
/// (no credential) and [`REVOKED`] (a revoked credential), and its
/// `invalid_request`, not a 403, for [`ROLELESS`], [`AUDITOR`] and the
/// instance `security_admin` [`SEC`] alike: one answer of each, modulo
/// `date`, each the oneshot answer with that identity as the verified peer;
/// every refusal is followed by the next request, served
/// ([`Stage::over_tls`]; the last one the identity read, as the oneshot
/// answers it). A request with no peer
/// at all, which the listener never serves, is 401 too: the oneshot answer
/// of each of these requests with no peer is the catalogue's
/// `unauthenticated`. Every table and the audit chain's head are as before.
#[tokio::test]
async fn a22_neg_a_malformed_write_is_checked_for_its_credential_before_its_bytes_over_tls() {
    let stage = stage(None).await;
    let invalid = wire_error("invalid_request");
    let unauthenticated = wire_error("unauthenticated");
    let malformed: Vec<Case> = cases(&stage, "ten_a")
        .into_iter()
        .map(|case| Case {
            body: String::from_utf8(not_json(64)).unwrap(),
            ..case
        })
        .collect();
    let before = ledger(&stage.pool).await;
    let mut first_401: Option<Answer> = None;
    let mut first_400: Option<Answer> = None;
    for leaf in [UNENROLLED, REVOKED, ROLELESS, AUDITOR, SEC] {
        let (expected, first) = if leaf == UNENROLLED || leaf == REVOKED {
            (&unauthenticated, &mut first_401)
        } else {
            (&invalid, &mut first_400)
        };
        let identity = stage.identity(leaf);
        let mut requests: Vec<Request> = malformed.iter().map(|case| case.request(&[])).collect();
        requests.push(Request::get(INSTANCE_IDENTITY));
        let answers = stage.over_tls(leaf, requests).await;
        for (case, answer) in malformed.iter().zip(&answers) {
            let what = format!("{} with no JSON as {leaf}", case.what());
            assert_wire_error(answer, expected, &what);
            let oneshot = stage.oneshot(Some(&identity), case, &[]).await;
            same_answer_modulo_date(answer, &oneshot)
                .unwrap_or_else(|diff| panic!("{what}: TLS != oneshot:\n{diff}"));
            let first = first.get_or_insert_with(|| answer.clone());
            same_answer_modulo_date(answer, first)
                .unwrap_or_else(|diff| panic!("{what}: not the one answer:\n{diff}"));
        }
        let read = answers.last().unwrap();
        let oneshot = get_with(&stage.router, Some(&identity), INSTANCE_IDENTITY, &[]).await;
        same_answer_modulo_date(read, &oneshot)
            .unwrap_or_else(|diff| panic!("the read as {leaf}: TLS != oneshot:\n{diff}"));
    }
    for case in &malformed {
        let no_peer = stage.oneshot(None, case, &[]).await;
        let what = format!("{} with no JSON and no peer", case.what());
        assert_wire_error(&no_peer, &unauthenticated, &what);
    }
    assert_unchanged("the malformed writes", &before, &ledger(&stage.pool).await);
    stage.finish().await;
}

/// No token, claim or forwarded-certificate header authenticates or
/// authorises a write over TLS. On every write route, with no header, each
/// header of [`claim_headers`] alone (a bearer ID token naming the
/// `security_admin`, `X-Forwarded-Client-Cert` and `X-SSL-Client-*` headers
/// carrying its certificate, its identity as a header, `X-User`, `X-Role`
/// and `X-Tenant-Id`) and all of them at once: [`UNENROLLED`] gets the one
/// 401 `unauthenticated`; [`ROLELESS`] (no binding) and [`AUDITOR`] (an
/// instance `auditor`) the one 403 `forbidden`; each answer the oneshot
/// answer of the same request and headers with the same peer, or none.
/// None of them writes anything (the ledger).
///
/// The control: an instance `security_admin` ([`SEC`]) sending every
/// route's case, on one stage without a header and on another (the same
/// fixture, the same sequential IDs) with every header at once, gets the
/// same answers, modulo `date` (and, for the tenant create, modulo the new
/// tenant's `created_at`, the time of the write, which differs between the
/// two stages: [`created_at_masked`]): the headers change nothing for a
/// caller they agree with either. None of its answers is a 400 or a 401 (the
/// cases are well-formed), and its toggle is the 202 of a pending
/// operation, its egress create the 201 of an entry and its tenant create
/// the 201 of a tenant whose ID and `secret_namespace` the server
/// generated (the same in both stages, from the same sequential IDs); the
/// twenty-one tenant routes it is refused (twenty-three writes, a principal
/// binding's and a service grant's `PATCH` and `DELETE` sharing a path: the
/// requester's cancel, the keyset, trust source, principal, service,
/// principal binding and service grant writes) are the same control for
/// `ten_a`'s
/// `trust_admin` ([`TRUST_A`]) on a fresh stage each (a principal's answer
/// modulo its `created_at`), and reach the handler (no 400, 401 or 403), the
/// principal, service, principal binding and service grant writes applying
/// (the stage's gate is off). Not every answer
/// is a success: the tenant approve of `op_a1` is a 500 `server_error`,
/// because the seeded `op_a1` has the kind `trust_source_create` and a plan
/// of another shape (`a49_wire`'s `plan`: a requester and a marker), which
/// the approval refuses as `PlanIntegrity` (500, `admin_http` module docs,
/// "Errors"); an operation the service itself stored has a plan of its
/// kind's shape. The control compares the answers, not their statuses,
/// except where a route's answer is pinned: the twenty-three tenant writes are
/// each the instance `security_admin`'s 403 `forbidden` wire error
/// ([`TRUSTED_ROUTES`]).
#[tokio::test]
async fn a22_neg_no_token_claim_or_forwarded_certificate_header_authenticates_or_authorises_a_write_over_tls()
 {
    {
        let stage = stage(None).await;
        refusals_with_claim_headers(&stage).await;
        stage.finish().await;
    }

    // The control, on two stages with the same sequential IDs.
    let mut runs = Vec::new();
    for headers in [Vec::new(), claim_headers(&TlsFixture::load())] {
        let stage = stage(Some(Arc::new(SequentialIds::new()))).await;
        let cases = cases(&stage, "ten_a");
        let requests = cases.iter().map(|case| case.request(&headers)).collect();
        runs.push((cases, stage.over_tls(SEC, requests).await));
        stage.finish().await;
    }

    // The tenant routes the instance `security_admin` is refused (403: the
    // requester's cancel, the keyset, trust source, principal, service,
    // principal binding and service grant writes) need the tenant's
    // `trust_admin`: the same control for
    // `ten_a`'s ([`TRUST_A`], the requester of `op_a1`) on a fresh stage of
    // its own, which reaches the handler, with and without the headers.
    let mut trusted = Vec::new();
    for headers in [Vec::new(), claim_headers(&TlsFixture::load())] {
        let stage = stage(Some(Arc::new(SequentialIds::new()))).await;
        let cases: Vec<Case> = cases(&stage, "ten_a")
            .into_iter()
            .filter(|case| TRUSTED_ROUTES.contains(&case.route))
            .collect();
        let routes: BTreeSet<&str> = cases.iter().map(|case| case.route).collect();
        assert_eq!(routes, BTreeSet::from(TRUSTED_ROUTES));
        // A principal binding's path and a service grant's are two writes
        // each, the `PATCH` and the `DELETE`.
        assert_eq!(cases.len(), TRUSTED_ROUTES.len() + 2);
        let requests = cases.iter().map(|case| case.request(&headers)).collect();
        trusted.push((cases, stage.over_tls(TRUST_A, requests).await));
        stage.finish().await;
    }
    let (cases, plain) = &trusted[0];
    for ((case, plain), claimed) in cases.iter().zip(plain).zip(&trusted[1].1) {
        let what = format!("{} as ten_a's trust_admin", case.what());
        // A principal's answer carries its `created_at`: the time of the
        // create, or of the stage's seeding, which differs between the two
        // stages.
        let (plain, claimed) = if [PRINCIPALS, PRINCIPAL].contains(&case.route) {
            (&created_at_masked(plain), &created_at_masked(claimed))
        } else {
            (plain, claimed)
        };
        same_answer_modulo_date(plain, claimed)
            .unwrap_or_else(|diff| panic!("{what}: the headers changed the answer:\n{diff}"));
        // The answer of the handler the request reached, per route: the
        // `trust_admin`'s cancel of its own `op_a1`, the keyset, keyset
        // version and trust source creations and the keyset's and keyset
        // version's disables applied, and
        // the disable of `tsrc_a1`, a source the stage does not seed, the
        // handler's 404 (where the instance `security_admin` is the 403);
        // the principal, service, principal binding and service grant
        // writes applied (the binding and grant creates, the grant set
        // additions and the deletes with the toggle off).
        let (status, member, value) = match case.route {
            TENANT_CANCEL => (StatusCode::OK, "outcome", "cancelled"),
            KEYSETS | KEYSET_VERSIONS | TRUST_SOURCES | PRINCIPALS | SERVICES | BINDINGS
            | GRANTS => (StatusCode::CREATED, "result", "applied"),
            KEYSET | KEYSET_VERSION | PRINCIPAL | SERVICE | SERVICE_AUDIENCES
            | SERVICE_AUDIENCE | BINDING | GRANT | GRANT_BINDINGS | GRANT_BINDING
            | GRANT_AUDIENCES | GRANT_AUDIENCE => (StatusCode::OK, "result", "applied"),
            TRUST_SOURCE => (StatusCode::NOT_FOUND, "error", "not_found"),
            route => panic!("a trusted route without an expected answer: {route}"),
        };
        assert_eq!(plain.status, status, "{what}: {plain:?}");
        assert_eq!(plain.json()[member], value, "{what}: {plain:?}");
    }
    let (cases, plain) = &runs[0];
    let (_, claimed) = &runs[1];
    for ((case, plain), claimed) in cases.iter().zip(plain).zip(claimed) {
        let what = format!("{} as the security_admin", case.what());
        let (plain, claimed) = if case.route == TENANTS {
            (&created_at_masked(plain), &created_at_masked(claimed))
        } else {
            (plain, claimed)
        };
        same_answer_modulo_date(plain, claimed)
            .unwrap_or_else(|diff| panic!("{what}: the headers changed the answer:\n{diff}"));
        assert!(
            ![StatusCode::BAD_REQUEST, StatusCode::UNAUTHORIZED].contains(&plain.status),
            "{what}: {plain:?}"
        );
        // A tenant route the instance `security_admin` is refused: the one
        // 403 `forbidden` of the catalogue, with or without the headers (the
        // answers are the same), not another refusal or a success.
        if TRUSTED_ROUTES.contains(&case.route) {
            assert_wire_error(plain, &wire_error("forbidden"), &what);
        }
        if case.route == INSTANCE_SECURITY_POLICY {
            assert_eq!(plain.status, StatusCode::ACCEPTED, "{what}");
            assert_eq!(plain.json()["result"], "pending", "{what}");
        }
        if case.route == EGRESS_ALLOWLIST {
            assert_eq!(plain.status, StatusCode::CREATED, "{what}");
        }
        if case.route == TENANT {
            assert_eq!(plain.status, StatusCode::CONFLICT, "{what}");
            assert_eq!(plain.json()["error"], "stale_revision", "{what}");
        }
        if case.route == TENANTS {
            assert_eq!(plain.status, StatusCode::CREATED, "{what}");
            let object = &plain.json()["object"];
            assert_eq!(object["name"], "a22 new", "{what}");
            assert_eq!(object["status"], "disabled", "{what}");
            let namespace = object["secret_namespace"].as_str().unwrap();
            assert!(namespace.starts_with("tns-"), "{what}: {namespace}");
            assert_eq!(namespace.len(), 30, "{what}: {namespace}");
        }
    }
}

/// `answer` with the digits of its one `created_at` overwritten by ones (so
/// that the body stays JSON): a tenant create's or a principal create's
/// answer carries the time of the write, and a principal update's the time
/// of the stage's seeding, the one value that differs between two stages
/// sending the same request. Every other byte of the body stays as sent, so the comparison
/// stays byte for byte (member order and length included).
fn created_at_masked(answer: &Answer) -> Answer {
    const MEMBER: &[u8] = b"\"created_at\":";
    let mut body = answer.body.to_vec();
    let starts: Vec<usize> = (0..body.len())
        .filter(|&at| body[at..].starts_with(MEMBER))
        .collect();
    assert_eq!(starts.len(), 1, "{answer:?}");
    let value = &mut body[starts[0] + MEMBER.len()..];
    let digits = value.iter().take_while(|b| b.is_ascii_digit()).count();
    assert!(digits > 0, "{answer:?}");
    value[..digits].fill(b'1');
    Answer {
        body: body.into(),
        ..answer.clone()
    }
}

/// The write routes of the tenant's `trust_admin` that the instance
/// `security_admin` is refused (module docs of `admin_http`): the requester's
/// cancel, the keyset and keyset version writes, the trust source writes and the
/// principal, service, principal binding and service grant writes (the
/// binding path's and the grant path's `PATCH` and `DELETE` once each).
const TRUSTED_ROUTES: [&str; 21] = [
    TENANT_CANCEL,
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
    SERVICE_AUDIENCES,
    SERVICE_AUDIENCE,
    BINDINGS,
    BINDING,
    GRANTS,
    GRANT,
    GRANT_BINDINGS,
    GRANT_BINDING,
    GRANT_AUDIENCES,
    GRANT_AUDIENCE,
];

/// The refusals of the claim-header test on `stage`: each class's one 401
/// or 403 with every header set on every route, and the ledger unchanged.
async fn refusals_with_claim_headers(stage: &Stage) {
    let sets = header_sets(&stage.tls);
    let cases = cases(stage, "ten_a");
    let before = ledger(&stage.pool).await;
    for (leaf, code, enrolled) in [
        (UNENROLLED, "unauthenticated", false),
        (ROLELESS, "forbidden", true),
        (AUDITOR, "forbidden", true),
    ] {
        let expected = wire_error(code);
        let identity = stage.identity(leaf);
        let peer = enrolled.then_some(identity.as_str());
        let mut pairs = Vec::new();
        for case in &cases {
            for (label, headers) in &sets {
                pairs.push((case, label, headers));
            }
        }
        let requests = pairs
            .iter()
            .map(|(case, _, headers)| case.request(headers))
            .collect();
        let answers = stage.over_tls(leaf, requests).await;
        let first = &answers[0];
        for ((case, label, headers), answer) in pairs.iter().zip(&answers) {
            let what = format!("{} as {leaf}, {label}", case.what());
            assert_wire_error(answer, &expected, &what);
            let oneshot = stage.oneshot(peer, case, headers).await;
            same_answer_modulo_date(answer, &oneshot)
                .unwrap_or_else(|diff| panic!("{what}: TLS != oneshot:\n{diff}"));
            same_answer_modulo_date(answer, first)
                .unwrap_or_else(|diff| panic!("{what}: not the one {code}:\n{diff}"));
        }
    }
    assert_unchanged(
        "the writes with claim headers",
        &before,
        &ledger(&stage.pool).await,
    );
}

/// Each write route is one 403 over TLS for a usable credential without
/// its role: [`ROLELESS`] (no binding) and [`AUDITOR`] (an instance
/// `auditor`) on every route (the tenant routes on `ten_a`'s path),
/// `ten_a`'s `trust_admin` ([`TRUST_A`]) on every instance route, and on
/// every tenant route on `ten_b`'s path and on the path of `ten_zzz`, a
/// tenant that does not exist (the 403 of another tenant is the 403 of no
/// tenant). Each answer is the catalogue's `forbidden`, the oneshot answer of
/// the same request with the caller's identity, and all of them one answer
/// modulo `date`; on each connection every 403 is followed by the next
/// request, served (the last one the identity read, as the oneshot answers
/// it). The approve, cancel and reject name the pending `op_i1` or `op_a1`
/// with its digest. Every table and the audit chain's head are as before.
#[tokio::test]
async fn a22_neg_each_write_route_is_one_403_for_a_usable_credential_without_its_role_over_tls() {
    let stage = stage(None).await;
    let forbidden = wire_error("forbidden");
    let on_a = cases(&stage, "ten_a");
    let instance_routes: Vec<Case> = on_a.iter().filter(|c| !c.is_tenant()).cloned().collect();
    let tenant_on = |tenant| -> Vec<Case> {
        cases(&stage, tenant)
            .into_iter()
            .filter(Case::is_tenant)
            .collect()
    };
    let classes: Vec<(&str, &'static str, Vec<Case>)> = vec![
        ("the role-less operator", ROLELESS, on_a.clone()),
        ("the instance auditor", AUDITOR, on_a.clone()),
        (
            "ten_a's trust_admin on the instance routes",
            TRUST_A,
            instance_routes,
        ),
        (
            "ten_a's trust_admin on ten_b's path",
            TRUST_A,
            tenant_on("ten_b"),
        ),
        (
            "ten_a's trust_admin on ten_zzz's path",
            TRUST_A,
            tenant_on("ten_zzz"),
        ),
    ];
    // Every route is refused to each class it names, and the trust_admin's
    // classes cover every route.
    let trust_routes: BTreeSet<(String, &str)> = classes[2..]
        .iter()
        .flat_map(|(_, _, cases)| cases.iter().map(|c| (c.method.to_string(), c.route)))
        .collect();
    assert_eq!(trust_routes.len(), ADMIN_WRITE_ROUTES.len());

    let before = ledger(&stage.pool).await;
    let mut first: Option<Answer> = None;
    for (who, leaf, cases) in &classes {
        let identity = stage.identity(leaf);
        let mut requests: Vec<Request> = cases.iter().map(|case| case.request(&[])).collect();
        requests.push(Request::get(INSTANCE_IDENTITY));
        let answers = stage.over_tls(leaf, requests).await;
        for (case, answer) in cases.iter().zip(&answers) {
            let what = format!("{} as {who}", case.what());
            assert_wire_error(answer, &forbidden, &what);
            let oneshot = stage.oneshot(Some(&identity), case, &[]).await;
            same_answer_modulo_date(answer, &oneshot)
                .unwrap_or_else(|diff| panic!("{what}: TLS != oneshot:\n{diff}"));
            let first = first.get_or_insert_with(|| answer.clone());
            same_answer_modulo_date(answer, first)
                .unwrap_or_else(|diff| panic!("{what}: not the one 403:\n{diff}"));
        }
        let read = answers.last().unwrap();
        let oneshot = get_with(&stage.router, Some(&identity), INSTANCE_IDENTITY, &[]).await;
        same_answer_modulo_date(read, &oneshot)
            .unwrap_or_else(|diff| panic!("the read as {who}: TLS != oneshot:\n{diff}"));
    }
    assert_unchanged(
        "the writes without the role",
        &before,
        &ledger(&stage.pool).await,
    );
    stage.finish().await;
}

/// The toggle's body (`a49_wire`'s `write_body`).
fn toggle_body() -> String {
    write_body(INSTANCE_SECURITY_POLICY, "")
}

/// A write the server cannot frame writes nothing over TLS. Ours: a
/// `PATCH` of the toggle by the instance `security_admin` with
/// `Content-Type: application/json` and neither a `Content-Length` nor a
/// body is the catalogue's `invalid_request` (an empty body is no JSON
/// value), writes nothing, and the next request on its connection is
/// served (the policy read, 200). `hyper`'s: the toggle's body with two
/// `Content-Length` headers of different values, and the toggle's body
/// with no `Content-Length` at all, each over a connection of its own,
/// write nothing; what `hyper` answers, and whether it closes the
/// connection, is not asserted (the client reads at most one answer, for at
/// most 5 s, then drops the connection; each connection first answers an
/// authenticated read, 200, and the request must be written whole to it, so
/// the listener has seen it). The ledger is taken after the
/// listener has stopped and joined every connection, so no request still
/// in flight can write after it. The control: on a new listener of the same
/// database, the same toggle framed by the harness is the 202 of a pending
/// operation, which writes.
#[tokio::test]
async fn a22_neg_a_write_the_server_cannot_frame_writes_nothing_over_tls() {
    let mut stage = stage(None).await;
    let before = ledger(&stage.pool).await;
    let empty = Request::raw(format!(
        "PATCH {INSTANCE_SECURITY_POLICY} HTTP/1.1\r\nHost: localhost\r\n\
         Content-Type: application/json\r\n\r\n"
    ));
    let answers = stage
        .over_tls(SEC, vec![empty, Request::get(INSTANCE_SECURITY_POLICY)])
        .await;
    assert_wire_error(
        &answers[0],
        &wire_error("invalid_request"),
        "a PATCH with neither a Content-Length nor a body",
    );
    assert_eq!(answers[1].status, StatusCode::OK, "{:?}", answers[1]);
    assert_eq!(answers[1].json()["widening_second_approver"], false);
    assert_unchanged(
        "a PATCH with neither a Content-Length nor a body",
        &before,
        &ledger(&stage.pool).await,
    );

    let body = toggle_body();
    let length = body.len();
    let unframed = [
        (
            "two Content-Length headers",
            format!(
                "PATCH {INSTANCE_SECURITY_POLICY} HTTP/1.1\r\nHost: localhost\r\n\
                 Content-Type: application/json\r\nContent-Length: {length}\r\n\
                 Content-Length: {}\r\n\r\n{body}",
                length + 1
            ),
        ),
        (
            "a body without a Content-Length",
            format!(
                "PATCH {INSTANCE_SECURITY_POLICY} HTTP/1.1\r\nHost: localhost\r\n\
                 Content-Type: application/json\r\n\r\n{body}"
            ),
        ),
    ];
    for (what, bytes) in unframed {
        let (address, config) = (stage.address(), stage.config(SEC));
        let seen = tokio::task::spawn_blocking(move || {
            let mut tls =
                open_tls(address, config, Duration::from_secs(5)).expect("a TCP connection");
            // The handshake completed and the listener serves this
            // connection: an authenticated read is answered 200 first.
            let read = tls
                .exchange(&Request::get(INSTANCE_IDENTITY))
                .expect("an authenticated read on the connection");
            assert_eq!(read.status, StatusCode::OK, "{read:?}");
            // The request left the client whole, so the listener has seen
            // it (what it answers, or whether it closes, is not asserted).
            tls.send(&Request::raw(bytes))
                .expect("the request is written to the connection");
            tls.receive().map(|answer| answer.status)
        })
        .await
        .expect("the client thread");
        eprintln!("{what}: {seen:?} (not asserted)");
    }
    let drained = stage.drained_ledger().await;
    assert_unchanged("the requests the server cannot frame", &before, &drained);

    // The control: framed by the harness, the same toggle writes.
    let framed = Request::patch(INSTANCE_SECURITY_POLICY, toggle_body().into_bytes())
        .header("Content-Type", "application/json");
    let answer = stage.over_tls(SEC, vec![framed]).await.remove(0);
    assert_eq!(answer.status, StatusCode::ACCEPTED, "{answer:?}");
    assert_eq!(answer.json()["result"], "pending");
    assert!(
        ledger(&stage.pool).await != drained,
        "the toggle wrote nothing"
    );
    stage.finish().await;
}
