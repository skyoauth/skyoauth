//! The audited, authorized list-set writes of a service grant (S3c-2 of
//! `docs/proposals/workload-admin-routes.md`) on a real database: a
//! binding or an audience added (gated as a grant update: D3 and R1) or
//! removed (applied directly), the grant's last binding refused at commit,
//! the `0010` assignment rule, the frozen sets of an impersonation grant
//! (`0009`), the list-set bound of 1,024 members on the four sets and the
//! two creates, the gate modes, who may write, another tenant's grant and
//! members, the disabled-tenant rule, the expected revision, the audit
//! event and the chain, the runtime role, a failing generator, a failed
//! write that releases its locks, the isolation level, and the lock order
//! of two connections (the tenant row `FOR SHARE` once, before every
//! domain row: the migrations README, "The order of the gated tenant
//! writes").
//!
//! Every helper here commits the outer transaction even when the call
//! returned an error, so each refusal also shows that the call's savepoint
//! left nothing behind.
//!
//! The database tests need `SKYOAUTH_IT_DATABASE_URL` (see
//! `common/mod.rs`); each creates and drops its own database. They are
//! registry tests, not conformance scenarios.
//!
//! No test name here may match the scenario pattern
//! `(^|::)a[0-9]{2}(_[0-9]{2})?_(pos|neg)_`, so `scenarios-pg` never selects them.

mod common;

use std::{
    collections::BTreeMap,
    sync::atomic::{AtomicUsize, Ordering},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use common::TestDb;
use ed25519_dalek::SigningKey;
use serde_json::{Value, json};
use skyoauth_service::{
    admin::{
        self, AdminRequest, AdminWriteError, Audited, GrantCreate, MAX_LIST_SET_MEMBERS,
        ServiceCreate,
    },
    ids::{IdError, IdGenerator, IdKind, test_support::SequentialIds},
    operation::{Gated, OperationKind},
    persistence::{
        self, PgPool,
        registry::{
            self, ActivationState, AdminRole, AssertionProfile, AuditActor, BindingProfile,
            BootstrapRequest, ChainVerdict, GrantMode, InvariantKind, JsonObject, KeyAlgorithm,
            NewAdminCredential, NewAdminIdentity, NewAdminRoleBinding, NewAudienceTenantAssignment,
            NewPrincipal, NewPrincipalBinding, NewResourceServer, NewResourceServerChecker,
            NewServiceGrant, NewServiceIdentity, NewTenant, NewTrustSource, PrincipalKind, Profile,
            RegistryError, Rendered, ReplayMode, ServiceGrant, Status, TrustSourceKind,
            bootstrap_instance, verify_audit_chain,
        },
    },
};
use sqlx::{AssertSqlSafe, Connection, PgConnection, Postgres, Transaction};

const INSTANCE_ID: &str = "019a9f3c-5b2e-7c41-9d8e-0123456789ab";
const T0: u64 = 1_790_000_000_123_456;
const SEC: AdminRole = AdminRole::SecurityAdmin;
const TRUST: AdminRole = AdminRole::TrustAdmin;

/// `micros` after `T0`, with sub-microsecond digits, so a write truncates
/// it.
fn at(micros: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_micros(T0 + micros) + Duration::from_nanos(789)
}

/// The `trust_admin` of `ten_a`, and nothing else.
const KEY_TRUST_A: &str = "key_trust_a";
/// The `trust_admin` of `ten_a` who also holds instance `security_admin`,
/// which `single_actor_mode` asks for (Q4).
const KEY_BOTH_A: &str = "key_both_a";
/// The `trust_admin` of `ten_b`.
const KEY_TRUST_B: &str = "key_trust_b";
/// The instance `security_admin` (the checker writes).
const KEY_SEC: &str = "key_sec";

/// Every key that authorizes no grant write in `ten_a`: an instance
/// `security_admin` (roles do not inherit), `ten_b`'s `trust_admin`,
/// `ten_a`'s `auditor` and `client_admin`, an instance `auditor`, a revoked
/// credential, a disabled operator and disabled bindings (each of an
/// operator that holds or held `ten_a`'s `trust_admin`), and an unknown
/// key.
const NEITHER: [&str; 9] = [
    KEY_SEC,
    KEY_TRUST_B,
    "key_aud_a",
    "key_client_a",
    "key_aud_i",
    "key_revoked",
    "key_disabled",
    "key_bind_off",
    "key_unknown",
];

const ACK: bool = true;

fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| value.to_string()).collect()
}

fn object(value: Value) -> JsonObject {
    match value {
        Value::Object(map) => map,
        other => panic!("not an object: {other}"),
    }
}

/// The operator `admin`, enabled, with the credential `crd_<admin>` of
/// `key` and one binding per entry of `bindings`, each `enabled` or not.
async fn operator(
    pool: &PgPool,
    admin: &str,
    key: &str,
    bindings: &[(AdminRole, Option<&str>)],
    bindings_enabled: bool,
) {
    registry::test_support::create_admin_identity(
        pool,
        &NewAdminIdentity {
            id: admin.into(),
            status: Status::Enabled,
            created_at: at(0),
        },
    )
    .await
    .unwrap();
    registry::test_support::create_admin_credential(
        pool,
        &NewAdminCredential {
            id: format!("crd_{admin}"),
            admin_id: admin.into(),
            public_identity: key.into(),
            trust_anchor_ref: "deployment/operator-ca".into(),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    for (index, &(role, tenant_id)) in bindings.iter().enumerate() {
        let status = if bindings_enabled {
            Status::Enabled
        } else {
            Status::Disabled
        };
        registry::test_support::create_admin_role_binding(
            pool,
            &NewAdminRoleBinding {
                id: format!("rb_{admin}_{index}"),
                admin_id: admin.into(),
                role,
                tenant_id: tenant_id.map(Into::into),
                status,
            },
        )
        .await
        .unwrap();
    }
}

/// The `0011` egress entry the trust sources below need.
const DISCOVERY: &str =
    "https://token.actions.githubusercontent.com/.well-known/openid-configuration";

fn source(tenant_id: &str, id: &str) -> NewTrustSource {
    NewTrustSource {
        id: id.into(),
        tenant_id: tenant_id.into(),
        name: "github".into(),
        kind: TrustSourceKind::OidcDiscovery,
        exact_issuer: "https://token.actions.githubusercontent.com".into(),
        discovery_url: Some(DISCOVERY.into()),
        jwks_keyset_id: None,
        cluster_id: None,
        token_review_endpoint: None,
        ca_bundle_ref: None,
        ca_fingerprint: None,
        reviewer_credential_ref: None,
        review_timeout_ms: None,
        audiences: strings(&["https://identity.example.com"]),
        algorithms: Some(strings(&["RS256"])),
        proof_bounds: JsonObject::new(),
        assertion_profile: AssertionProfile::OnDemandJwt,
        stale_revocation_acknowledged: None,
        replay_mode: ReplayMode::SingleUse,
        status: Status::Enabled,
    }
}

fn github_claims() -> BTreeMap<String, String> {
    [
        ("repository_owner_id", "123456"),
        ("repository_id", "456789"),
        ("event_name", "push"),
        ("ref", "refs/heads/main"),
        ("environment", "production"),
        (
            "workflow_ref",
            "acme/platform/.github/workflows/deploy.yml@refs/heads/main",
        ),
    ]
    .into_iter()
    .map(|(name, value)| (name.to_string(), value.to_string()))
    .collect()
}

/// A direct grant of `tenant_id` of `actor` with `bindings` and
/// `audiences`.
fn seed_grant(
    (tenant_id, id, actor): (&str, &str, &str),
    bindings: &[&str],
    audiences: &[&str],
    status: Status,
) -> NewServiceGrant {
    NewServiceGrant {
        id: id.into(),
        tenant_id: tenant_id.into(),
        name: format!("grant-{id}"),
        actor_principal_id: actor.into(),
        target_service_id: None,
        mode: GrantMode::Direct,
        scopes: strings(&["read"]),
        default_scopes: Some(strings(&["read"])),
        resource_constraints: object(json!({"version": 1})),
        max_ttl: 300,
        valid_until: None,
        status,
        activation_state: ActivationState::NotRequired,
        allowed_binding_ids: strings(bindings),
        resource_server_ids: strings(audiences),
    }
}

/// A bootstrapped instance (its policy row with both flags off) when
/// `bootstrap`, and: tenants `ten_a` and `ten_b`; in `ten_a` the workloads
/// `wld_1` and `wld_2`, the service `svc_1` (identity with audience
/// `rs_1`), the resource servers `rs_1` and `rs_3` assigned (enabled),
/// `rs_4` assigned by the disabled `ata_4`, the source `src_a`, the
/// bindings `bnd_1`, `bnd_2`, `bnd_3` (enabled) and `bnd_off` (disabled)
/// of `wld_1` and `bnd_w2` of `wld_2`, the enabled grant `grt_1` (bindings
/// `bnd_1` and `bnd_2`, audience `rs_1`) and the dormant impersonation
/// grant `grt_imp` (target `svc_1`, binding `bnd_1`, no audience); in
/// `ten_b` the workload `wld_b`, `rs_2` assigned, `src_b`, `bnd_b`, the
/// service `svc_b` and the grant `grt_b`; `rs_5` assigned to no tenant;
/// and the operators of [`KEY_TRUST_A`], [`KEY_BOTH_A`] and [`NEITHER`].
async fn seeded_with(bootstrap: bool) -> (TestDb, PgPool) {
    let db = TestDb::create().await;
    let pool = db.pool().await;
    persistence::migrate(&pool).await.unwrap();
    if bootstrap {
        let mut transaction = pool.begin().await.unwrap();
        bootstrap_instance(
            &mut transaction,
            &BootstrapRequest {
                instance_id: INSTANCE_ID,
                admin_id: "adm_first",
                credential_id: "crd_first",
                public_identity: "spki-sha256:first",
                trust_anchor_ref: "deployment/operator-ca",
                binding_id: "rb_first",
                recovery_public_key: &SigningKey::from_bytes(&[0x51; 32])
                    .verifying_key()
                    .to_bytes(),
                audit_event_id: "aud_bootstrap",
                now: at(0),
            },
        )
        .await
        .unwrap();
        transaction.commit().await.unwrap();
    }
    for tenant in ["ten_a", "ten_b"] {
        registry::test_support::create_tenant(
            &pool,
            &NewTenant {
                id: tenant.into(),
                name: format!("Tenant {tenant}"),
                secret_namespace: format!("ns_{tenant}"),
                status: Status::Enabled,
            },
        )
        .await
        .unwrap();
    }
    for (tenant, id, kind) in [
        ("ten_a", "wld_1", PrincipalKind::Workload),
        ("ten_a", "wld_2", PrincipalKind::Workload),
        ("ten_a", "svc_1", PrincipalKind::Service),
        ("ten_b", "wld_b", PrincipalKind::Workload),
        ("ten_b", "svc_b", PrincipalKind::Service),
    ] {
        registry::test_support::create_principal(
            &pool,
            &NewPrincipal {
                id: id.into(),
                tenant_id: tenant.into(),
                kind,
                name: format!("principal-{id}"),
                status: Status::Enabled,
            },
        )
        .await
        .unwrap();
    }
    for rs in ["rs_1", "rs_2", "rs_3", "rs_4", "rs_5"] {
        registry::test_support::create_resource_server(
            &pool,
            &NewResourceServer {
                id: rs.into(),
                audience: format!("{rs}-api"),
                name: format!("Server {rs}"),
                allowed_profiles: vec![Profile::Wif],
                scopes: strings(&["read", "deploy:write"]),
                constraint_versions: vec![],
                status: Status::Enabled,
            },
        )
        .await
        .unwrap();
    }
    for (assignment, rs, tenant, status) in [
        ("ata_1", "rs_1", "ten_a", Status::Enabled),
        ("ata_2", "rs_2", "ten_b", Status::Enabled),
        ("ata_3", "rs_3", "ten_a", Status::Enabled),
        ("ata_4", "rs_4", "ten_a", Status::Disabled),
        ("ata_1b", "rs_1", "ten_b", Status::Enabled),
    ] {
        registry::test_support::create_audience_tenant_assignment(
            &pool,
            &NewAudienceTenantAssignment {
                id: assignment.into(),
                resource_server_id: rs.into(),
                tenant_id: tenant.into(),
                allowed_profiles: vec![Profile::Wif],
                allowed_scopes: strings(&["read"]),
                constraint_versions: vec![],
                status,
            },
        )
        .await
        .unwrap();
    }
    sqlx::query(
        "INSERT INTO egress_allowlist_entry (id, purpose, exact_destination, status) \
         VALUES ('egr_gh', 'oidc_discovery', $1, 'enabled')",
    )
    .bind(DISCOVERY)
    .execute(&pool)
    .await
    .unwrap();
    for (tenant, src) in [("ten_a", "src_a"), ("ten_b", "src_b")] {
        registry::test_support::create_trust_source(&pool, &source(tenant, src))
            .await
            .unwrap();
    }
    for (tenant, src, binding, workload, status) in [
        ("ten_a", "src_a", "bnd_1", "wld_1", Status::Enabled),
        ("ten_a", "src_a", "bnd_2", "wld_1", Status::Enabled),
        ("ten_a", "src_a", "bnd_3", "wld_1", Status::Enabled),
        ("ten_a", "src_a", "bnd_off", "wld_1", Status::Disabled),
        ("ten_a", "src_a", "bnd_w2", "wld_2", Status::Enabled),
        ("ten_b", "src_b", "bnd_b", "wld_b", Status::Enabled),
    ] {
        registry::test_support::create_principal_binding(
            &pool,
            &NewPrincipalBinding {
                id: binding.into(),
                tenant_id: tenant.into(),
                name: format!("binding-{binding}"),
                trust_source_id: src.into(),
                profile: BindingProfile::GithubProduction,
                claim_match_policy: github_claims(),
                workload_principal_id: workload.into(),
                status,
            },
        )
        .await
        .unwrap();
    }
    for (tenant, id, audience) in [("ten_a", "svc_1", "rs_1"), ("ten_b", "svc_b", "rs_2")] {
        registry::test_support::create_service_identity(
            &pool,
            &NewServiceIdentity {
                id: id.into(),
                tenant_id: tenant.into(),
                name: format!("service-{id}"),
                max_scopes: strings(&["read"]),
                max_resource_constraints: object(json!({"version": 1})),
                resource_server_ids: strings(&[audience]),
                status: Status::Enabled,
            },
        )
        .await
        .unwrap();
    }
    for grant in [
        seed_grant(
            ("ten_a", "grt_1", "wld_1"),
            &["bnd_1", "bnd_2"],
            &["rs_1"],
            Status::Enabled,
        ),
        NewServiceGrant {
            target_service_id: Some("svc_1".into()),
            mode: GrantMode::Impersonation,
            activation_state: ActivationState::RequiresReapproval,
            ..seed_grant(
                ("ten_a", "grt_imp", "wld_1"),
                &["bnd_1"],
                &[],
                Status::Disabled,
            )
        },
        seed_grant(
            ("ten_b", "grt_b", "wld_b"),
            &["bnd_b"],
            &["rs_2"],
            Status::Enabled,
        ),
    ] {
        registry::test_support::create_service_grant(&pool, &grant)
            .await
            .unwrap();
    }
    let (ten_a, ten_b, inst) = (Some("ten_a"), Some("ten_b"), None);
    operator(&pool, "adm_trust_a", KEY_TRUST_A, &[(TRUST, ten_a)], true).await;
    let both = [(TRUST, ten_a), (SEC, inst)];
    operator(&pool, "adm_both_a", KEY_BOTH_A, &both, true).await;
    operator(&pool, "adm_trust_b", KEY_TRUST_B, &[(TRUST, ten_b)], true).await;
    for (admin, key, role, tenant) in [
        ("adm_sec", KEY_SEC, SEC, inst),
        ("adm_aud_a", "key_aud_a", AdminRole::Auditor, ten_a),
        (
            "adm_client_a",
            "key_client_a",
            AdminRole::ClientAdmin,
            ten_a,
        ),
        ("adm_aud_i", "key_aud_i", AdminRole::Auditor, inst),
    ] {
        operator(&pool, admin, key, &[(role, tenant)], true).await;
    }
    operator(&pool, "adm_revoked", "key_revoked", &both, true).await;
    registry::test_support::revoke_admin_credential(&pool, "crd_adm_revoked", at(1))
        .await
        .unwrap();
    operator(&pool, "adm_disabled", "key_disabled", &both, true).await;
    registry::test_support::disable_admin_identity(&pool, "adm_disabled")
        .await
        .unwrap();
    operator(&pool, "adm_bind_off", "key_bind_off", &both, false).await;
    (db, pool)
}

async fn seeded() -> (TestDb, PgPool) {
    seeded_with(true).await
}

/// Each list-set write of `grt_1`, with a fixed member.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Write {
    /// `bnd_3` added: gated.
    AddBinding,
    /// `bnd_2` removed: direct (`bnd_1` stays).
    RemoveBinding,
    /// `rs_3` added: gated.
    AddAudience,
    /// `rs_1` removed: direct.
    RemoveAudience,
}

/// Every write; any order applies, one after the other.
const WRITES: [Write; 4] = [
    Write::AddBinding,
    Write::RemoveBinding,
    Write::AddAudience,
    Write::RemoveAudience,
];

impl Write {
    fn is_addition(self) -> bool {
        matches!(self, Self::AddBinding | Self::AddAudience)
    }

    /// The outcome with `widening_second_approver` off.
    fn outcome(self) -> &'static str {
        if self.is_addition() {
            "success_widening"
        } else {
            "success"
        }
    }

    /// The operation kind of an addition, which a removal has not.
    fn kind(self) -> OperationKind {
        match self {
            Self::AddBinding => OperationKind::ServiceGrantBindingAdd,
            Self::AddAudience => OperationKind::ServiceGrantAudienceAdd,
            Self::RemoveBinding | Self::RemoveAudience => panic!("{self:?} is never gated"),
        }
    }

    fn member(self) -> &'static str {
        match self {
            Self::AddBinding => "bnd_3",
            Self::RemoveBinding => "bnd_2",
            Self::AddAudience => "rs_3",
            Self::RemoveAudience => "rs_1",
        }
    }
}

fn request<'a>(key: &'a str, ids: &'a dyn IdGenerator) -> AdminRequest<'a> {
    AdminRequest {
        public_identity: key,
        ids,
        now: at(5),
    }
}

async fn grant(pool: &PgPool, id: &str) -> ServiceGrant {
    registry::get_service_grant(pool, "ten_a", id)
        .await
        .unwrap()
}

/// `write` of `member` (its own when `None`) on the grant `grant_id` of
/// `tenant` by `key` at `expected`, with `acknowledge` (ignored by a
/// removal), applied or pending (a removal is always applied).
async fn call_gated(
    transaction: &mut Transaction<'_, Postgres>,
    ids: &dyn IdGenerator,
    (write, key, tenant, grant_id): (Write, &str, &str, &str),
    member: Option<&str>,
    expected: i64,
    acknowledge: bool,
) -> Result<Gated<Audited<ServiceGrant>>, AdminWriteError> {
    let request = request(key, ids);
    let r = &request;
    let target = (tenant, grant_id, expected);
    let member = member.unwrap_or(write.member());
    match write {
        Write::AddBinding => {
            admin::add_service_grant_binding(transaction, r, target, member, acknowledge).await
        }
        Write::RemoveBinding => admin::remove_service_grant_binding(transaction, r, target, member)
            .await
            .map(|done| Gated::Applied(rendered(done))),
        Write::AddAudience => {
            admin::add_service_grant_resource_server(transaction, r, target, member, acknowledge)
                .await
        }
        Write::RemoveAudience => {
            admin::remove_service_grant_resource_server(transaction, r, target, member)
                .await
                .map(|done| Gated::Applied(rendered(done)))
        }
    }
}

/// [`call_gated`] for a write that must apply: a pending one fails the
/// test (every test here but the gate's runs with the gate off or as the
/// single actor).
async fn call_on(
    transaction: &mut Transaction<'_, Postgres>,
    ids: &dyn IdGenerator,
    args: (Write, &str, &str, &str),
    member: Option<&str>,
    expected: i64,
    acknowledge: bool,
) -> Result<Audited<ServiceGrant>, AdminWriteError> {
    let result = call_gated(transaction, ids, args, member, expected, acknowledge).await;
    result.map(|gated| match gated {
        Gated::Applied(done) => done,
        Gated::Pending(pending) => panic!("{:?} went pending: {pending:?}", args.0),
    })
}

/// A removal's answer as an addition's: every grant these tests store
/// renders (`service/tests/admin_jsonb_fallback.rs` stores one that does
/// not).
fn rendered(done: Audited<Rendered<ServiceGrant>>) -> Audited<ServiceGrant> {
    assert!(done.row.rendered, "{done:?}");
    Audited {
        row: done.row.row,
        event: done.event,
    }
}

/// `write` of its member on `grt_1` of `ten_a` by `key` at `expected`.
async fn call(
    transaction: &mut Transaction<'_, Postgres>,
    ids: &dyn IdGenerator,
    (write, key): (Write, &str),
    expected: i64,
    acknowledge: bool,
) -> Result<Audited<ServiceGrant>, AdminWriteError> {
    let args = (write, key, "ten_a", "grt_1");
    call_on(transaction, ids, args, None, expected, acknowledge).await
}

/// `write` of `member` on `grant_id` of `ten_a` by `key` at the grant's
/// current revision, in a transaction committed either way.
async fn run_on(
    pool: &PgPool,
    ids: &dyn IdGenerator,
    (write, key, grant_id): (Write, &str, &str),
    member: Option<&str>,
    acknowledge: bool,
) -> Result<Audited<ServiceGrant>, AdminWriteError> {
    let expected = grant(pool, grant_id).await.revision;
    let mut transaction = pool.begin().await.unwrap();
    let args = (write, key, "ten_a", grant_id);
    let result = call_on(&mut transaction, ids, args, member, expected, acknowledge).await;
    transaction.commit().await.unwrap();
    result
}

/// [`call_gated`] of `write`'s member on `grt_1` of `ten_a` by `key` at
/// its current revision, committed either way.
async fn run_gated(
    pool: &PgPool,
    ids: &dyn IdGenerator,
    (write, key): (Write, &str),
    acknowledge: bool,
) -> Result<Gated<Audited<ServiceGrant>>, AdminWriteError> {
    let expected = grant(pool, "grt_1").await.revision;
    let mut transaction = pool.begin().await.unwrap();
    let args = (write, key, "ten_a", "grt_1");
    let result = call_gated(&mut transaction, ids, args, None, expected, acknowledge).await;
    transaction.commit().await.unwrap();
    result
}

/// That `result` is a pending operation of `kind`.
#[track_caller]
fn assert_pending_kind(
    result: Result<Gated<Audited<ServiceGrant>>, AdminWriteError>,
    kind: OperationKind,
) {
    match result {
        Ok(Gated::Pending(pending)) => assert_eq!(pending.kind, kind),
        other => panic!("expected a pending {kind:?}, got {other:?}"),
    }
}

/// `write` of its member on `grt_1` by `key`, committed either way.
async fn run(
    pool: &PgPool,
    ids: &dyn IdGenerator,
    (write, key): (Write, &str),
    acknowledge: bool,
) -> Result<Audited<ServiceGrant>, AdminWriteError> {
    run_on(pool, ids, (write, key, "grt_1"), None, acknowledge).await
}

/// A generator that gives the IDs of `inner` but fails its `fail_at`-th
/// call, counted from 1, with `error`.
struct FailingIds<'a> {
    inner: &'a SequentialIds,
    calls: AtomicUsize,
    fail_at: usize,
    error: IdError,
}

impl IdGenerator for FailingIds<'_> {
    fn new_id(&self, kind: IdKind) -> Result<String, IdError> {
        let call = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
        if call == self.fail_at {
            Err(self.error)
        } else {
            self.inner.new_id(kind)
        }
    }
}

#[track_caller]
fn refused<T: std::fmt::Debug, E: std::fmt::Debug>(result: Result<T, E>, expected: &str) {
    match result {
        Ok(value) => panic!("expected {expected}, got Ok({value:?})"),
        Err(err) => assert_eq!(format!("{err:?}"), expected),
    }
}

/// That `result` is the registry's `Invariant` of `kind` on `constraint`.
#[track_caller]
fn invariant<T: std::fmt::Debug>(
    result: Result<T, AdminWriteError>,
    kind: InvariantKind,
    constraint: &str,
) {
    match result {
        Err(AdminWriteError::Registry(RegistryError::Invariant {
            kind: found,
            constraint: Some(name),
        })) if found == kind && name == constraint => {}
        other => panic!("expected {kind:?} on {constraint}, got {other:?}"),
    }
}

/// That `ids` gave no ID: its next IDs are a fresh generator's of `seed`.
#[track_caller]
fn no_id_taken(ids: &SequentialIds, seed: u64) {
    let fresh = SequentialIds::with_seed(seed);
    for kind in [
        IdKind::ServicePrincipal,
        IdKind::ServiceGrant,
        IdKind::AuditEvent,
    ] {
        assert_eq!(ids.new_id(kind), fresh.new_id(kind), "{kind:?}");
    }
}

/// Every row a write here may change, as text.
async fn snapshot(pool: &PgPool) -> Vec<String> {
    let mut rows = Vec::new();
    for table in [
        "tenant",
        "principal",
        "service_identity",
        "service_identity_resource_server",
        "service_grant",
        "service_grant_binding",
        "service_grant_resource_server",
        "resource_server_checker",
        "resource_server_checker_tenant",
        "administrative_operation",
        "audit_event",
        "audit_chain_head",
        "instance_security_policy",
    ] {
        let texts: Vec<String> = sqlx::query_scalar(AssertSqlSafe(format!(
            "SELECT to_jsonb(t)::text FROM {table} AS t ORDER BY to_jsonb(t)::text"
        )))
        .fetch_all(pool)
        .await
        .unwrap();
        rows.extend(texts.into_iter().map(|text| format!("{table} {text}")));
    }
    rows
}

async fn event_count(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM audit_event")
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn assert_chain_intact(pool: &PgPool) {
    let mut connection = pool.acquire().await.unwrap();
    let verdict = verify_audit_chain(&mut connection).await.unwrap();
    assert!(
        matches!(verdict, ChainVerdict::Intact { .. }),
        "{verdict:?}"
    );
}

/// Sets the policy row's flags in SQL, as the tests of the gated trust
/// writes do: `widening_second_approver` as an operator write with a
/// revision bump, then `single_actor_mode` as the startup mirror would,
/// only when it differs and without a bump.
async fn set_policy(pool: &PgPool, widening_second_approver: bool, single_actor_mode: bool) {
    sqlx::query(
        "UPDATE instance_security_policy SET widening_second_approver = $1, \
         revision = revision + 1",
    )
    .bind(widening_second_approver)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE instance_security_policy SET single_actor_mode = $1 \
         WHERE single_actor_mode IS DISTINCT FROM $1",
    )
    .bind(single_actor_mode)
    .execute(pool)
    .await
    .unwrap();
}

async fn set_tenant(pool: &PgPool, tenant: &str, status: Status) {
    sqlx::query("UPDATE tenant SET status = $2, revision = revision + 1 WHERE id = $1")
        .bind(tenant)
        .bind(status.as_str())
        .execute(pool)
        .await
        .unwrap();
}

/// Runs `sql`, fixed test SQL, on `pool` as the owner.
async fn owner_sql(pool: &PgPool, sql: &str) {
    sqlx::raw_sql(AssertSqlSafe(sql.to_string()))
        .execute(pool)
        .await
        .unwrap_or_else(|err| panic!("{sql}: {err}"));
}

/// `count` copies of the row `id` of `table`, the `n`-th (from 1) with each
/// column of `columns` set to its prefix and `n` in four digits, inserted
/// in SQL as the owner (the list-set bound needs 1,024 members).
async fn copies(pool: &PgPool, (table, id): (&str, &str), columns: &[(&str, &str)], count: i32) {
    let changed: Vec<String> = columns
        .iter()
        .map(|(column, prefix)| format!("'{column}', '{prefix}' || lpad(g::text, 4, '0')"))
        .collect();
    let sql = format!(
        "INSERT INTO {table} SELECT (jsonb_populate_record(NULL::{table}, \
         to_jsonb(t) || jsonb_build_object({}))).* \
         FROM {table} AS t, generate_series(1, {count}) AS g WHERE t.id = '{id}'",
        changed.join(", ")
    );
    owner_sql(pool, &sql).await;
}

/// The bindings `bx0001` to `bx<count>` of `wld_1`, copies of `bnd_1`.
async fn more_bindings(pool: &PgPool, count: i32) {
    let columns = [("id", "bx"), ("name", "binding-bx")];
    copies(pool, ("principal_binding", "bnd_1"), &columns, count).await;
}

/// The resource servers `rx0001` to `rx<count>`, copies of `rs_3`, each
/// assigned to `ten_a` by `ax<n>`, a copy of `ata_3`.
async fn more_audiences(pool: &PgPool, count: i32) {
    let columns = [("id", "rx"), ("audience", "rx-api-"), ("name", "server-rx")];
    copies(pool, ("resource_server", "rs_3"), &columns, count).await;
    let columns = [("id", "ax"), ("resource_server_id", "rx")];
    copies(
        pool,
        ("audience_tenant_assignment", "ata_3"),
        &columns,
        count,
    )
    .await;
}

/// The number of rows of `table` whose `column` is `id`.
async fn members(pool: &PgPool, table: &str, column: &str, id: &str) -> i64 {
    sqlx::query_scalar(AssertSqlSafe(format!(
        "SELECT count(*) FROM {table} WHERE {column} = $1"
    )))
    .bind(id)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// The backend pid of `conn`.
async fn backend_pid(conn: &mut PgConnection) -> i32 {
    sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(conn)
        .await
        .unwrap()
}

/// Waits until the backend `blocked` waits for a lock held by `holder`
/// (the helper of `schema_operator.rs`: no sleep decides the order, only
/// `pg_blocking_pids`, with a deadline so a test fails instead of
/// hanging).
async fn wait_until_blocked(pool: &PgPool, blocked: i32, holder: i32) {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let waiting: bool = sqlx::query_scalar("SELECT $1 = ANY(pg_blocking_pids($2))")
                .bind(holder)
                .bind(blocked)
                .fetch_one(pool)
                .await
                .unwrap();
            if waiting {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the writer never waited for the other one");
}

/// The revision of the row `id` of `table`.
async fn revision_of(pool: &PgPool, table: &str, id: &str) -> i64 {
    sqlx::query_scalar(AssertSqlSafe(format!(
        "SELECT revision FROM {table} WHERE id = $1"
    )))
    .bind(id)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// The audiences `rx0001` to `rx<last>` (of [`more_audiences`]) added to
/// `svc_1`, next to its `rs_1`, as a restore would write them.
async fn identity_audiences(pool: &PgPool, last: i32) {
    owner_sql(
        pool,
        &format!(
            "INSERT INTO service_identity_resource_server \
             (service_id, tenant_id, resource_server_id) \
             SELECT 'svc_1', 'ten_a', id FROM resource_server \
             WHERE id LIKE 'rx%' AND id <= 'rx{last:04}'"
        ),
    )
    .await;
}

/// The checker `chk_1` of `rs_1` with the tenants `tx0001` to `tx<count>`
/// (copies of `ten_b`, each assigned `rs_1` by `ay<n>`, a copy of
/// `ata_1b`), written as a restore would write them.
async fn checker_with_tenants(pool: &PgPool, count: i32) {
    registry::test_support::create_resource_server_checker(
        pool,
        &NewResourceServerChecker {
            id: "chk_1".into(),
            resource_server_id: "rs_1".into(),
            public_mtls_identity: "spki-sha256:chk1".into(),
            key_algorithm: KeyAlgorithm::Ed25519,
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    let columns = [
        ("id", "tx"),
        ("name", "tenant-tx"),
        ("secret_namespace", "ns_tx"),
    ];
    copies(pool, ("tenant", "ten_b"), &columns, count).await;
    let columns = [("id", "ay"), ("tenant_id", "tx")];
    copies(
        pool,
        ("audience_tenant_assignment", "ata_1b"),
        &columns,
        count,
    )
    .await;
    owner_sql(
        pool,
        "INSERT INTO resource_server_checker_tenant (checker_id, resource_server_id, tenant_id) \
         SELECT 'chk_1', 'rs_1', id FROM tenant WHERE id LIKE 'tx%'",
    )
    .await;
}

/// The four list sets: `grt_1`'s bindings and audiences, `svc_1`'s
/// audiences and `chk_1`'s tenants.
#[derive(Debug, Clone, Copy)]
enum ListSet {
    GrantBindings,
    GrantAudiences,
    IdentityAudiences,
    CheckerTenants,
}

impl ListSet {
    /// The set's member count.
    async fn members(self, pool: &PgPool) -> i64 {
        let (table, column, id) = match self {
            Self::GrantBindings => ("service_grant_binding", "grant_id", "grt_1"),
            Self::GrantAudiences => ("service_grant_resource_server", "grant_id", "grt_1"),
            Self::IdentityAudiences => ("service_identity_resource_server", "service_id", "svc_1"),
            Self::CheckerTenants => ("resource_server_checker_tenant", "checker_id", "chk_1"),
        };
        members(pool, table, column, id).await
    }

    /// Adds the set's new member (`bnd_3`, `rs_3`, `rs_3`, `ten_a`) when
    /// `removed` is `None`, else removes `removed`, by the set's writer at
    /// the owner's current revision, acknowledged, committed either way;
    /// the error as text.
    async fn change(
        self,
        pool: &PgPool,
        ids: &dyn IdGenerator,
        removed: Option<&str>,
    ) -> Result<(), String> {
        let text = |err: AdminWriteError| format!("{err:?}");
        match self {
            Self::GrantBindings | Self::GrantAudiences => {
                let write = match (self, removed) {
                    (Self::GrantBindings, None) => Write::AddBinding,
                    (Self::GrantBindings, Some(_)) => Write::RemoveBinding,
                    (_, None) => Write::AddAudience,
                    (_, Some(_)) => Write::RemoveAudience,
                };
                run_on(pool, ids, (write, KEY_TRUST_A, "grt_1"), removed, ACK)
                    .await
                    .map(|_| ())
                    .map_err(text)
            }
            Self::IdentityAudiences => {
                let rev = revision_of(pool, "service_identity", "svc_1").await;
                let r = request(KEY_TRUST_A, ids);
                let mut tx = pool.begin().await.unwrap();
                let result = match removed {
                    None => admin::add_service_identity_resource_server(
                        &mut tx, &r, "ten_a", "svc_1", rev, "rs_3",
                    )
                    .await
                    .map(|_| ()),
                    Some(member) => admin::remove_service_identity_resource_server(
                        &mut tx, &r, "ten_a", "svc_1", rev, member,
                    )
                    .await
                    .map(|_| ()),
                };
                tx.commit().await.unwrap();
                result.map_err(text)
            }
            Self::CheckerTenants => {
                let rev = revision_of(pool, "resource_server_checker", "chk_1").await;
                let r = request(KEY_SEC, ids);
                let mut tx = pool.begin().await.unwrap();
                let result = match removed {
                    None => admin::add_resource_server_checker_tenant(
                        &mut tx, &r, "chk_1", rev, "ten_a",
                    )
                    .await
                    .map(|_| ()),
                    Some(member) => admin::remove_resource_server_checker_tenant(
                        &mut tx, &r, "chk_1", rev, member,
                    )
                    .await
                    .map(|_| ()),
                };
                tx.commit().await.unwrap();
                result.map_err(text)
            }
        }
    }
}

/// Sets a short `lock_timeout` in `transaction`.
async fn short_lock_timeout(connection: &mut PgConnection) {
    sqlx::query("SET LOCAL lock_timeout = '200ms'")
        .execute(connection)
        .await
        .unwrap();
}

/// Every list-set write refuses every operator but `ten_a`'s
/// `trust_admin`, gate off and acknowledged: one `Unauthorized`, nothing
/// written, no ID taken.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn every_list_write_refuses_every_other_operator() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(9);
    let before = snapshot(&pool).await;
    for write in WRITES {
        for key in NEITHER {
            refused(run(&pool, &ids, (write, key), ACK).await, "Unauthorized");
        }
    }
    assert_eq!(snapshot(&pool).await, before);
    no_id_taken(&ids, 9);
    db.drop([pool]).await;
}

/// With `widening_second_approver` off, every list-set write applies by
/// `ten_a`'s `trust_admin`: the returned grant has the member added or
/// removed at the next revision, and its one event is `service_grant.update`
/// with the outcome of its D3 class, the operator as actor, the grant as
/// object, `ten_a` as tenant, the expected and the new revision and the
/// one ID it takes. The chain stays intact.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn every_list_write_applies_with_its_event() {
    let (db, pool) = seeded().await;
    for write in WRITES {
        let before = grant(&pool, "grt_1").await;
        let seed = 100 + write as u64;
        let ids = SequentialIds::with_seed(seed);
        let count = event_count(&pool).await;
        let done = run(&pool, &ids, (write, KEY_TRUST_A), ACK)
            .await
            .unwrap_or_else(|err| panic!("{write:?}: {err:?}"));
        let fresh = SequentialIds::with_seed(seed);
        assert_eq!(done.event.id, fresh.new_id(IdKind::AuditEvent).unwrap());
        assert_eq!(event_count(&pool).await - count, 1, "{write:?}");
        let event = &done.event;
        assert_eq!(
            (
                event.action.as_str(),
                event.outcome.as_str(),
                event.tenant_id.as_deref(),
                event.object_id.as_str(),
                event.actor.clone(),
                event.previous_revision,
                event.new_revision,
            ),
            (
                "service_grant.update",
                write.outcome(),
                Some("ten_a"),
                "grt_1",
                AuditActor::Operator("adm_trust_a".into()),
                Some(before.revision),
                Some(before.revision + 1),
            ),
            "{write:?}"
        );
        let stored = grant(&pool, "grt_1").await;
        assert_eq!(done.row, stored, "{write:?}");
        assert_eq!(stored.revision, before.revision + 1);
        let (mut bindings, mut audiences) = (
            before.allowed_binding_ids.clone(),
            before.resource_server_ids.clone(),
        );
        let member = write.member().to_string();
        match write {
            Write::AddBinding => bindings.push(member),
            Write::RemoveBinding => bindings.retain(|id| *id != member),
            Write::AddAudience => audiences.push(member),
            Write::RemoveAudience => audiences.retain(|id| *id != member),
        }
        bindings.sort();
        audiences.sort();
        assert_eq!(
            (stored.allowed_binding_ids, stored.resource_server_ids),
            (bindings, audiences),
            "{write:?}"
        );
        // Every other column as before.
        assert_eq!(
            (stored.name, stored.status, stored.scopes),
            (before.name, before.status, before.scopes)
        );
    }
    let end = grant(&pool, "grt_1").await;
    assert_eq!(
        (end.allowed_binding_ids, end.resource_server_ids),
        (strings(&["bnd_1", "bnd_3"]), strings(&["rs_3"]))
    );
    // A grant may have no audience left (only a binding is required).
    let ids = SequentialIds::with_seed(110);
    let done = run_on(
        &pool,
        &ids,
        (Write::RemoveAudience, KEY_TRUST_A, "grt_1"),
        Some("rs_3"),
        ACK,
    )
    .await
    .unwrap();
    assert!(done.row.resource_server_ids.is_empty());
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// Every list-set write applies as the runtime role of
/// `docs/proposals/runtime-role-split.md` (section 4): the list tables'
/// `INSERT` and `DELETE`, the grant's `revision` `UPDATE` and the reads a
/// write takes are in the grants file. The chain then verifies as the
/// runtime role too.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn every_list_write_applies_as_the_runtime_role() {
    let (mut db, pool) = seeded().await;
    let runtime = db.runtime_pool().await;
    for write in WRITES {
        let ids = SequentialIds::with_seed(300 + write as u64);
        run(&runtime, &ids, (write, KEY_TRUST_A), ACK)
            .await
            .unwrap_or_else(|err| panic!("{write:?} as the runtime role: {err:?}"));
    }
    // The last binding's commit check runs as the runtime role too.
    let ids = SequentialIds::with_seed(310);
    let expected = grant(&pool, "grt_1").await.revision;
    let mut tx = runtime.begin().await.unwrap();
    let args = (Write::RemoveBinding, KEY_TRUST_A, "ten_a", "grt_1");
    call_on(&mut tx, &ids, args, Some("bnd_1"), expected, ACK)
        .await
        .unwrap();
    call_on(&mut tx, &ids, args, Some("bnd_3"), expected + 1, ACK)
        .await
        .unwrap();
    let err = tx.commit().await.unwrap_err();
    assert!(matches!(RegistryError::from(err), RegistryError::Guard));
    let end = grant(&pool, "grt_1").await;
    assert_eq!(
        (end.allowed_binding_ids, end.resource_server_ids),
        (strings(&["bnd_1", "bnd_3"]), strings(&["rs_3"]))
    );
    assert_chain_intact(&runtime).await;
    db.drop([pool, runtime]).await;
}

/// `ten_a`'s `trust_admin` naming `ten_b`'s grant under `ten_a` gets the
/// same `NotFound` as for a grant that does not exist; under `ten_b` it is
/// `Unauthorized`. `ten_b`'s grant is unchanged. A member must be of the
/// grant's tenant (and a binding of its actor): another tenant's binding
/// or audience, another actor's binding and an audience assigned to no
/// tenant are the foreign keys' `Invariant`; a member already listed is
/// `AlreadyExists`; removing a member not listed is `NotFound`. Each writes
/// nothing.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn a_list_write_reaches_only_its_tenants_grant_and_members() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(31);
    let before = snapshot(&pool).await;
    for (tenant, expected) in [("ten_a", "Registry(NotFound)"), ("ten_b", "Unauthorized")] {
        for id in ["grt_b", "grt_none"] {
            for (write, member) in [
                (Write::AddBinding, "bnd_b"),
                (Write::RemoveBinding, "bnd_b"),
                (Write::AddAudience, "rs_2"),
                (Write::RemoveAudience, "rs_2"),
            ] {
                let mut tx = pool.begin().await.unwrap();
                let args = (write, KEY_TRUST_A, tenant, id);
                refused(
                    call_on(&mut tx, &ids, args, Some(member), 1, ACK).await,
                    expected,
                );
                tx.commit().await.unwrap();
            }
        }
    }
    let foreign = InvariantKind::ForeignKey;
    let binding_fkey = "service_grant_binding_binding_id_fkey";
    let audience_fkey = "service_grant_resource_server_assignment_fkey";
    for (write, member, constraint) in [
        (Write::AddBinding, "bnd_b", binding_fkey),
        (Write::AddBinding, "bnd_w2", binding_fkey),
        (Write::AddBinding, "bnd_none", binding_fkey),
        (Write::AddAudience, "rs_2", audience_fkey),
        (Write::AddAudience, "rs_5", audience_fkey),
        (Write::AddAudience, "rs_none", audience_fkey),
    ] {
        let result = run_on(
            &pool,
            &ids,
            (write, KEY_TRUST_A, "grt_1"),
            Some(member),
            ACK,
        )
        .await;
        invariant(result, foreign, constraint);
    }
    for (write, member, expected) in [
        (
            Write::AddBinding,
            "bnd_1",
            "Registry(AlreadyExists { constraint: \"service_grant_binding_pkey\" })",
        ),
        (
            Write::AddAudience,
            "rs_1",
            "Registry(AlreadyExists { constraint: \"service_grant_resource_server_pkey\" })",
        ),
        (Write::RemoveBinding, "bnd_3", "Registry(NotFound)"),
        (Write::RemoveBinding, "bnd_b", "Registry(NotFound)"),
        (Write::RemoveAudience, "rs_3", "Registry(NotFound)"),
        (Write::RemoveAudience, "rs_2", "Registry(NotFound)"),
    ] {
        refused(
            run_on(
                &pool,
                &ids,
                (write, KEY_TRUST_A, "grt_1"),
                Some(member),
                ACK,
            )
            .await,
            expected,
        );
    }
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}

/// The `0010` rule: an audience added to a grant needs an enabled
/// assignment to the grant's tenant (`AssignmentActive` otherwise, writing
/// nothing), checked when the audience is added: an audience whose
/// assignment is disabled later stays listed and can be removed, but not
/// added again until the assignment is enabled.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn an_audience_needs_an_enabled_assignment() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(33);
    let active = InvariantKind::AssignmentActive;
    let guard = "service_grant_resource_server_assignment_active";
    let before = snapshot(&pool).await;
    let add = (Write::AddAudience, KEY_TRUST_A, "grt_1");
    invariant(
        run_on(&pool, &ids, add, Some("rs_4"), ACK).await,
        active,
        guard,
    );
    assert_eq!(snapshot(&pool).await, before);
    owner_sql(
        &pool,
        "UPDATE audience_tenant_assignment SET status = 'enabled', revision = revision + 1 \
         WHERE id = 'ata_4'",
    )
    .await;
    run_on(&pool, &ids, add, Some("rs_4"), ACK).await.unwrap();
    owner_sql(
        &pool,
        "UPDATE audience_tenant_assignment SET status = 'disabled', revision = revision + 1 \
         WHERE id = 'ata_4'",
    )
    .await;
    let remove = (Write::RemoveAudience, KEY_TRUST_A, "grt_1");
    let done = run_on(&pool, &ids, remove, Some("rs_4"), ACK)
        .await
        .unwrap();
    assert_eq!(done.row.resource_server_ids, strings(&["rs_1"]));
    invariant(
        run_on(&pool, &ids, add, Some("rs_4"), ACK).await,
        active,
        guard,
    );
    db.drop([pool]).await;
}

/// The grant's last binding: the write removes it, and the deferred
/// `0004` check refuses the caller's commit with `SK001`, which
/// `RegistryError::from` maps to `Guard` (409 `conflict` at commit), so the
/// binding and the event go with the rolled-back transaction. A binding
/// added in the same transaction, before or after the removal, keeps the
/// grant valid at commit.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn the_last_binding_is_refused_at_commit() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(35);
    // `bnd_2` goes, `bnd_1` is the last.
    run(&pool, &ids, (Write::RemoveBinding, KEY_TRUST_A), ACK)
        .await
        .unwrap();
    let before = snapshot(&pool).await;
    let stored = grant(&pool, "grt_1").await;
    assert_eq!(stored.allowed_binding_ids, strings(&["bnd_1"]));
    let remove = (Write::RemoveBinding, KEY_TRUST_A, "ten_a", "grt_1");
    let add = (Write::AddBinding, KEY_TRUST_A, "ten_a", "grt_1");
    let mut tx = pool.begin().await.unwrap();
    let done = call_on(&mut tx, &ids, remove, Some("bnd_1"), stored.revision, ACK)
        .await
        .unwrap();
    assert!(done.row.allowed_binding_ids.is_empty());
    let err = tx.commit().await.unwrap_err();
    assert!(
        matches!(RegistryError::from(err), RegistryError::Guard),
        "the commit of a grant without a binding"
    );
    assert_eq!(snapshot(&pool).await, before);
    // Added first, then the last one removed.
    let mut tx = pool.begin().await.unwrap();
    let revision = stored.revision;
    call_on(&mut tx, &ids, add, Some("bnd_3"), revision, ACK)
        .await
        .unwrap();
    call_on(&mut tx, &ids, remove, Some("bnd_1"), revision + 1, ACK)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    // Removed first, then another added: the check runs at commit only.
    let mut tx = pool.begin().await.unwrap();
    call_on(&mut tx, &ids, remove, Some("bnd_3"), revision + 2, ACK)
        .await
        .unwrap();
    call_on(&mut tx, &ids, add, Some("bnd_1"), revision + 3, ACK)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let end = grant(&pool, "grt_1").await;
    assert_eq!(
        (end.allowed_binding_ids, end.revision),
        (strings(&["bnd_1"]), revision + 4)
    );
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// An impersonation grant's binding and audience sets never change
/// (`0009`): every list-set write of `grt_imp`, an addition or a removal,
/// listed member or not, is `Guard`, checked on the stored grant before
/// the gate, so it is the same with the gate off and unacknowledged, with
/// the gate on, and single-actor by an operator who may apply widening
/// writes; nothing is written and no ID is taken. The registry writers
/// alone are refused by the `0009` triggers too.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn an_impersonation_grants_sets_are_frozen() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(37);
    let cases = [
        (Write::AddBinding, "bnd_2"),
        (Write::RemoveBinding, "bnd_1"),
        // Not listed: still `Guard`, the stored grant's check first.
        (Write::RemoveBinding, "bnd_2"),
        (Write::AddAudience, "rs_3"),
        (Write::RemoveAudience, "rs_1"),
    ];
    for (gate, single_actor, key, acknowledge) in [
        (false, false, KEY_TRUST_A, false),
        (false, false, KEY_TRUST_A, ACK),
        (true, false, KEY_TRUST_A, ACK),
        (true, true, KEY_BOTH_A, ACK),
    ] {
        set_policy(&pool, gate, single_actor).await;
        let before = snapshot(&pool).await;
        for (write, member) in cases {
            refused(
                run_on(
                    &pool,
                    &ids,
                    (write, key, "grt_imp"),
                    Some(member),
                    acknowledge,
                )
                .await,
                "Registry(Guard)",
            );
        }
        assert_eq!(snapshot(&pool).await, before, "gate {gate}");
    }
    no_id_taken(&ids, 37);
    // The database's floor, without the stored-row check.
    set_policy(&pool, false, false).await;
    let before = snapshot(&pool).await;
    let floor = [
        registry::test_support::add_service_grant_binding(&pool, "ten_a", "grt_imp", 1, "bnd_2")
            .await,
        registry::test_support::remove_service_grant_binding(&pool, "ten_a", "grt_imp", 1, "bnd_1")
            .await,
        registry::test_support::add_service_grant_resource_server(
            &pool, "ten_a", "grt_imp", 1, "rs_3",
        )
        .await,
    ];
    for result in floor {
        refused(result, "Guard");
    }
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}

/// A grant's binding set holds at most 1,024 bindings: the 1,024th is
/// added, the 1,025th is `ListSetFull`, before the acknowledgement and the
/// gate (unacknowledged, gate on, single-actor) and the tenant check (a
/// disabled tenant), after the revision check; nothing written, no ID
/// taken. A removal makes room again. The same for the audience set.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn a_grants_list_sets_hold_at_most_1024_members() {
    let (db, pool) = seeded().await;
    assert_eq!(MAX_LIST_SET_MEMBERS, 1024);
    let ids = SequentialIds::with_seed(39);
    // Bindings: `bnd_1`, `bnd_2` and `bx0001` to `bx1021` listed, 1,023.
    more_bindings(&pool, 1022).await;
    owner_sql(
        &pool,
        "INSERT INTO service_grant_binding (grant_id, binding_id, tenant_id, actor_principal_id) \
         SELECT 'grt_1', id, tenant_id, workload_principal_id FROM principal_binding \
         WHERE id LIKE 'bx%' AND id <= 'bx1021'",
    )
    .await;
    // Audiences: `rs_1` and `rx0001` to `rx1022` listed, 1,023.
    more_audiences(&pool, 1023).await;
    owner_sql(
        &pool,
        "INSERT INTO service_grant_resource_server (grant_id, tenant_id, resource_server_id) \
         SELECT 'grt_1', 'ten_a', id FROM resource_server WHERE id LIKE 'rx%' AND id <= 'rx1022'",
    )
    .await;
    for (write, last, over, kept) in [
        (Write::AddBinding, "bnd_3", "bx1022", "bx0001"),
        (Write::AddAudience, "rs_3", "rx1023", "rx0001"),
    ] {
        let remove = match write {
            Write::AddBinding => Write::RemoveBinding,
            _ => Write::RemoveAudience,
        };
        let done = run_on(&pool, &ids, (write, KEY_TRUST_A, "grt_1"), Some(last), ACK)
            .await
            .unwrap_or_else(|err| panic!("{write:?}: {err:?}"));
        let count = match write {
            Write::AddBinding => done.row.allowed_binding_ids.len(),
            _ => done.row.resource_server_ids.len(),
        };
        assert_eq!(count, MAX_LIST_SET_MEMBERS, "{write:?}");
        let before = snapshot(&pool).await;
        let fresh = SequentialIds::with_seed(40);
        let full = (write, KEY_TRUST_A, "grt_1");
        for acknowledge in [ACK, false] {
            refused(
                run_on(&pool, &fresh, full, Some(over), acknowledge).await,
                "ListSetFull",
            );
        }
        set_policy(&pool, true, false).await;
        refused(
            run_on(&pool, &fresh, full, Some(over), ACK).await,
            "ListSetFull",
        );
        set_policy(&pool, true, true).await;
        refused(
            run_on(&pool, &fresh, (write, KEY_BOTH_A, "grt_1"), Some(over), ACK).await,
            "ListSetFull",
        );
        set_policy(&pool, false, false).await;
        set_tenant(&pool, "ten_a", Status::Disabled).await;
        refused(
            run_on(&pool, &fresh, full, Some(over), ACK).await,
            "ListSetFull",
        );
        set_tenant(&pool, "ten_a", Status::Enabled).await;
        // The stored row's checks come first: a stale revision, a
        // member already listed is still `ListSetFull`.
        let revision = grant(&pool, "grt_1").await.revision;
        let mut tx = pool.begin().await.unwrap();
        let args = (write, KEY_TRUST_A, "ten_a", "grt_1");
        refused(
            call_on(&mut tx, &fresh, args, Some(over), revision - 1, ACK).await,
            "Registry(StaleRevision)",
        );
        refused(
            call_on(&mut tx, &fresh, args, Some(kept), revision, ACK).await,
            "ListSetFull",
        );
        tx.commit().await.unwrap();
        // Only the policy and tenant rows changed, back as they were.
        let after: Vec<String> = snapshot(&pool)
            .await
            .into_iter()
            .filter(|row| !row.starts_with("tenant ") && !row.starts_with("instance_"))
            .collect();
        let expected: Vec<String> = before
            .into_iter()
            .filter(|row| !row.starts_with("tenant ") && !row.starts_with("instance_"))
            .collect();
        assert_eq!(after, expected, "{write:?}");
        no_id_taken(&fresh, 40);
        // A removal is never refused by the bound, and makes room.
        run_on(&pool, &ids, (remove, KEY_TRUST_A, "grt_1"), Some(kept), ACK)
            .await
            .unwrap_or_else(|err| panic!("{remove:?}: {err:?}"));
        run_on(&pool, &ids, full, Some(over), ACK)
            .await
            .unwrap_or_else(|err| panic!("{write:?} after a removal: {err:?}"));
    }
    assert_eq!(
        members(&pool, "service_grant_binding", "grant_id", "grt_1").await,
        1024
    );
    assert_eq!(
        members(&pool, "service_grant_resource_server", "grant_id", "grt_1").await,
        1024
    );
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// A service identity's audiences and a checker's tenants hold at most
/// 1,024 members too: the 1,024th is added, the 1,025th is `ListSetFull`,
/// after the authorization and the revision check (another tenant's
/// identity stays `NotFound`, another revision `StaleRevision`) and before
/// the tenant check; nothing written, no ID taken. A removal makes room.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn an_identitys_audiences_and_a_checkers_tenants_hold_at_most_1024() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(61);
    // `svc_1`: `rs_1` and `rx0001` to `rx1022` listed, 1,023.
    more_audiences(&pool, 1023).await;
    owner_sql(
        &pool,
        "INSERT INTO service_identity_resource_server (service_id, tenant_id, resource_server_id) \
         SELECT 'svc_1', 'ten_a', id FROM resource_server WHERE id LIKE 'rx%' AND id <= 'rx1022'",
    )
    .await;
    // `ten_b`'s `svc_b` full: `rs_2` and `rx0001` to `rx1023`, each
    // assigned to `ten_b` by `by<n>`, a copy of `ata_2`. Its count must stay
    // in its tenant: naming it in `ten_a` is `NotFound`, not `ListSetFull`.
    let columns = [("id", "by"), ("resource_server_id", "rx")];
    copies(
        &pool,
        ("audience_tenant_assignment", "ata_2"),
        &columns,
        1023,
    )
    .await;
    owner_sql(
        &pool,
        "INSERT INTO service_identity_resource_server (service_id, tenant_id, resource_server_id) \
         SELECT 'svc_b', 'ten_b', id FROM resource_server WHERE id LIKE 'rx%'",
    )
    .await;
    let r = request(KEY_TRUST_A, &ids);
    let revision = |pool: PgPool, table: &'static str, id: &'static str| async move {
        sqlx::query_scalar::<_, i64>(AssertSqlSafe(format!(
            "SELECT revision FROM {table} WHERE id = $1"
        )))
        .bind(id)
        .fetch_one(&pool)
        .await
        .unwrap()
    };
    let rev = revision(pool.clone(), "service_identity", "svc_1").await;
    let mut tx = pool.begin().await.unwrap();
    let done =
        admin::add_service_identity_resource_server(&mut tx, &r, "ten_a", "svc_1", rev, "rs_3")
            .await
            .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(done.row.resource_server_ids.len(), MAX_LIST_SET_MEMBERS);
    let rev = done.row.revision;
    let before = snapshot(&pool).await;
    let fresh = SequentialIds::with_seed(62);
    let f = request(KEY_TRUST_A, &fresh);
    let mut tx = pool.begin().await.unwrap();
    for (tenant, id, expected_revision, expected) in [
        ("ten_a", "svc_1", rev, "ListSetFull"),
        ("ten_a", "svc_1", rev - 1, "Registry(StaleRevision)"),
        ("ten_a", "svc_b", 1, "Registry(NotFound)"),
        ("ten_a", "svc_none", 1, "Registry(NotFound)"),
    ] {
        refused(
            admin::add_service_identity_resource_server(
                &mut tx,
                &f,
                tenant,
                id,
                expected_revision,
                "rx1023",
            )
            .await,
            expected,
        );
    }
    tx.commit().await.unwrap();
    set_tenant(&pool, "ten_a", Status::Disabled).await;
    let mut tx = pool.begin().await.unwrap();
    refused(
        admin::add_service_identity_resource_server(&mut tx, &f, "ten_a", "svc_1", rev, "rx1023")
            .await,
        "ListSetFull",
    );
    tx.commit().await.unwrap();
    set_tenant(&pool, "ten_a", Status::Enabled).await;
    let unchanged = |rows: Vec<String>| -> Vec<String> {
        rows.into_iter()
            .filter(|row| !row.starts_with("tenant "))
            .collect()
    };
    assert_eq!(unchanged(snapshot(&pool).await), unchanged(before.clone()));
    no_id_taken(&fresh, 62);
    let mut tx = pool.begin().await.unwrap();
    let done = admin::remove_service_identity_resource_server(
        &mut tx, &r, "ten_a", "svc_1", rev, "rx0001",
    )
    .await
    .unwrap();
    admin::add_service_identity_resource_server(
        &mut tx,
        &r,
        "ten_a",
        "svc_1",
        done.row.row.revision,
        "rx1023",
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
        members(
            &pool,
            "service_identity_resource_server",
            "service_id",
            "svc_1"
        )
        .await,
        1024
    );

    // `chk_1` of `rs_1`: the tenants `tx0001` to `tx1023`, each assigned
    // `rs_1`, listed; `ten_a` is the 1,024th, `ten_b` one too many.
    registry::test_support::create_resource_server_checker(
        &pool,
        &NewResourceServerChecker {
            id: "chk_1".into(),
            resource_server_id: "rs_1".into(),
            public_mtls_identity: "spki-sha256:chk1".into(),
            key_algorithm: KeyAlgorithm::Ed25519,
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    let columns = [
        ("id", "tx"),
        ("name", "tenant-tx"),
        ("secret_namespace", "ns_tx"),
    ];
    copies(&pool, ("tenant", "ten_b"), &columns, 1023).await;
    let columns = [("id", "ay"), ("tenant_id", "tx")];
    copies(
        &pool,
        ("audience_tenant_assignment", "ata_1b"),
        &columns,
        1023,
    )
    .await;
    owner_sql(
        &pool,
        "INSERT INTO resource_server_checker_tenant (checker_id, resource_server_id, tenant_id) \
         SELECT 'chk_1', 'rs_1', id FROM tenant WHERE id LIKE 'tx%'",
    )
    .await;
    let s = request(KEY_SEC, &ids);
    let rev = revision(pool.clone(), "resource_server_checker", "chk_1").await;
    let mut tx = pool.begin().await.unwrap();
    let done = admin::add_resource_server_checker_tenant(&mut tx, &s, "chk_1", rev, "ten_a")
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
        members(
            &pool,
            "resource_server_checker_tenant",
            "checker_id",
            "chk_1"
        )
        .await,
        1024
    );
    let rev = done.row.revision;
    let before = snapshot(&pool).await;
    let fresh = SequentialIds::with_seed(63);
    let f = request(KEY_SEC, &fresh);
    let mut tx = pool.begin().await.unwrap();
    // The bound comes before the tenant check: a missing tenant is
    // `ListSetFull` on a full set too.
    for (id, expected_revision, tenant, expected) in [
        ("chk_1", rev, "ten_b", "ListSetFull"),
        ("chk_1", rev, "ten_none", "ListSetFull"),
        ("chk_1", rev + 1, "ten_b", "Registry(StaleRevision)"),
        ("chk_none", 1, "ten_b", "Registry(NotFound)"),
    ] {
        refused(
            admin::add_resource_server_checker_tenant(&mut tx, &f, id, expected_revision, tenant)
                .await,
            expected,
        );
    }
    tx.commit().await.unwrap();
    assert_eq!(snapshot(&pool).await, before);
    // A disabled tenant too.
    set_tenant(&pool, "ten_b", Status::Disabled).await;
    let mut tx = pool.begin().await.unwrap();
    refused(
        admin::add_resource_server_checker_tenant(&mut tx, &f, "chk_1", rev, "ten_b").await,
        "ListSetFull",
    );
    tx.commit().await.unwrap();
    set_tenant(&pool, "ten_b", Status::Enabled).await;
    assert_eq!(unchanged(snapshot(&pool).await), unchanged(before));
    no_id_taken(&fresh, 63);
    let mut tx = pool.begin().await.unwrap();
    let done = admin::remove_resource_server_checker_tenant(&mut tx, &s, "chk_1", rev, "tx0001")
        .await
        .unwrap();
    admin::add_resource_server_checker_tenant(&mut tx, &s, "chk_1", done.row.revision, "ten_b")
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// An addition never applies at a revision its count did not see: with
/// `svc_1`'s audiences (and `chk_1`'s tenants) at 1,023 members at revision
/// R, an addition that names R + 1 counts nothing at R + 1; a holder of its
/// tenant row `FOR NO KEY UPDATE` keeps it waiting at its tenant check,
/// between its count and its compare-and-set, while a concurrent addition
/// (the bare registry writer, which takes no tenant row) commits the
/// 1,024th member and advances the owner to R + 1. Once the holder ends,
/// the waiting addition is `StaleRevision` (its read saw R), not a 1,025th
/// member written at R + 1; a retry at R + 1 is `ListSetFull`. Each wait is
/// observed with `pg_blocking_pids`.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn a_list_addition_never_applies_at_a_revision_it_did_not_count() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(81);
    more_audiences(&pool, 1024).await;
    identity_audiences(&pool, 1022).await;
    checker_with_tenants(&pool, 1023).await;
    for set in [ListSet::IdentityAudiences, ListSet::CheckerTenants] {
        assert_eq!(set.members(&pool).await, 1023, "{set:?}");
        // The owner, the key, the concurrent member, the waiting member and
        // the waiting addition's tenant.
        let (table, id, key, concurrent, member, tenant) = match set {
            ListSet::IdentityAudiences => (
                "service_identity",
                "svc_1",
                KEY_TRUST_A,
                "rx1023",
                "rx1024",
                "ten_a",
            ),
            _ => (
                "resource_server_checker",
                "chk_1",
                KEY_SEC,
                "ten_a",
                "ten_b",
                "ten_b",
            ),
        };
        let revision = revision_of(&pool, table, id).await;
        let add = async |tx: &mut Transaction<'_, Postgres>, expected: i64| {
            let r = request(key, &ids);
            match set {
                ListSet::IdentityAudiences => admin::add_service_identity_resource_server(
                    tx, &r, tenant, id, expected, member,
                )
                .await
                .map(|_| ()),
                _ => admin::add_resource_server_checker_tenant(tx, &r, id, expected, member)
                    .await
                    .map(|_| ()),
            }
        };
        let mut holder_conn = pool.acquire().await.unwrap();
        let holder_pid = backend_pid(&mut holder_conn).await;
        let mut holder = Connection::begin(&mut *holder_conn).await.unwrap();
        sqlx::query("SELECT 1 FROM tenant WHERE id = $1 FOR NO KEY UPDATE")
            .bind(tenant)
            .execute(&mut *holder)
            .await
            .unwrap();
        let mut writer_conn = pool.acquire().await.unwrap();
        let writer_pid = backend_pid(&mut writer_conn).await;
        let mut writer = Connection::begin(&mut *writer_conn).await.unwrap();
        let (result, ()) = tokio::join!(add(&mut writer, revision + 1), async {
            wait_until_blocked(&pool, writer_pid, holder_pid).await;
            let advanced = match set {
                ListSet::IdentityAudiences => {
                    registry::test_support::add_service_identity_resource_server(
                        &pool, tenant, id, revision, concurrent,
                    )
                    .await
                }
                _ => {
                    registry::test_support::add_resource_server_checker_tenant(
                        &pool, id, revision, concurrent,
                    )
                    .await
                }
            };
            assert_eq!(advanced.unwrap(), revision + 1, "{set:?}");
            holder.rollback().await.unwrap();
        });
        refused(result, "Registry(StaleRevision)");
        writer.commit().await.unwrap();
        drop((holder_conn, writer_conn));
        assert_eq!(set.members(&pool).await, 1024, "{set:?}");
        assert_eq!(revision_of(&pool, table, id).await, revision + 1);
        let mut tx = pool.begin().await.unwrap();
        refused(add(&mut tx, revision + 1).await, "ListSetFull");
        tx.commit().await.unwrap();
        assert_eq!(set.members(&pool).await, 1024, "{set:?}");
    }
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// A set written past the bound outside the service (1,025 members, as a
/// restore may write it) stays readable and can only shrink: on each of the
/// four sets an addition is `ListSetFull` at 1,025 and again at 1,024, a
/// removal applies at 1,025 and again at 1,024, and at 1,023 an addition
/// applies again.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn an_oversized_set_only_shrinks() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(83);
    // `grt_1`: `bnd_1`, `bnd_2` and `bx0001` to `bx1023`, 1,025 bindings.
    more_bindings(&pool, 1023).await;
    owner_sql(
        &pool,
        "INSERT INTO service_grant_binding (grant_id, binding_id, tenant_id, actor_principal_id) \
         SELECT 'grt_1', id, tenant_id, workload_principal_id FROM principal_binding \
         WHERE id LIKE 'bx%'",
    )
    .await;
    // `grt_1` and `svc_1`: `rs_1` and `rx0001` to `rx1024`, 1,025
    // audiences each.
    more_audiences(&pool, 1024).await;
    owner_sql(
        &pool,
        "INSERT INTO service_grant_resource_server (grant_id, tenant_id, resource_server_id) \
         SELECT 'grt_1', 'ten_a', id FROM resource_server WHERE id LIKE 'rx%'",
    )
    .await;
    identity_audiences(&pool, 1024).await;
    // `chk_1`: `tx0001` to `tx1025`.
    checker_with_tenants(&pool, 1025).await;
    for (set, removed) in [
        (ListSet::GrantBindings, ["bx0001", "bx0002"]),
        (ListSet::GrantAudiences, ["rx0001", "rx0002"]),
        (ListSet::IdentityAudiences, ["rx0001", "rx0002"]),
        (ListSet::CheckerTenants, ["tx0001", "tx0002"]),
    ] {
        for (count, member) in [(1025, removed[0]), (1024, removed[1])] {
            assert_eq!(set.members(&pool).await, count, "{set:?}");
            let refusal = set.change(&pool, &ids, None).await.unwrap_err();
            assert_eq!(refusal, "ListSetFull", "{set:?} at {count}");
            set.change(&pool, &ids, Some(member))
                .await
                .unwrap_or_else(|err| panic!("{set:?}: removal at {count}: {err}"));
        }
        assert_eq!(set.members(&pool).await, 1023, "{set:?}");
        set.change(&pool, &ids, None)
            .await
            .unwrap_or_else(|err| panic!("{set:?}: addition at 1,023: {err}"));
        assert_eq!(set.members(&pool).await, 1024, "{set:?}");
    }
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// A create's input set over the bound is `ListSetTooLarge`: a grant's
/// 1,025 bindings or audiences, before the acknowledgement and the gate
/// (unacknowledged, gate on) and the tenant check, and a service's 1,025
/// audiences; nothing written, no ID taken. 1,024 members apply.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn a_create_takes_at_most_1024_members_a_set() {
    let (db, pool) = seeded().await;
    more_bindings(&pool, 1022).await;
    more_audiences(&pool, 1023).await;
    let numbered = |prefix: &str, count: usize| -> Vec<String> {
        (1..=count).map(|n| format!("{prefix}{n:04}")).collect()
    };
    // 1,025 each: `bnd_1`, `bnd_2`, `bnd_3` and 1,022 copies; `rs_1`,
    // `rs_3` and 1,023 copies.
    let mut bindings = strings(&["bnd_1", "bnd_2", "bnd_3"]);
    bindings.extend(numbered("bx", 1022));
    let mut audiences = strings(&["rs_1", "rs_3"]);
    audiences.extend(numbered("rx", 1023));
    assert_eq!((bindings.len(), audiences.len()), (1025, 1025));
    let grant_input = |bindings: &[String], audiences: &[String]| GrantCreate {
        name: "big".into(),
        actor_principal_id: "wld_1".into(),
        target_service_id: None,
        mode: GrantMode::Direct,
        scopes: strings(&["read"]),
        default_scopes: None,
        resource_constraints: JsonObject::new(),
        max_ttl: 120,
        valid_until: None,
        status: Status::Enabled,
        activation_state: ActivationState::NotRequired,
        allowed_binding_ids: bindings.to_vec(),
        resource_server_ids: audiences.to_vec(),
    };
    let service_input = |audiences: &[String]| ServiceCreate {
        name: "big-service".into(),
        max_scopes: strings(&["read"]),
        max_resource_constraints: object(json!({"version": 1})),
        resource_server_ids: audiences.to_vec(),
        status: Status::Enabled,
    };
    let before = snapshot(&pool).await;
    let ids = SequentialIds::with_seed(65);
    let r = request(KEY_TRUST_A, &ids);
    let (one_binding, one_audience) = (strings(&["bnd_1"]), strings(&["rs_1"]));
    for (gate, tenant) in [
        (false, Status::Enabled),
        (true, Status::Enabled),
        (false, Status::Disabled),
    ] {
        set_policy(&pool, gate, false).await;
        set_tenant(&pool, "ten_a", tenant).await;
        let mut tx = pool.begin().await.unwrap();
        for input in [
            grant_input(&bindings, &one_audience),
            grant_input(&one_binding, &audiences),
        ] {
            for acknowledge in [ACK, false] {
                refused(
                    admin::create_service_grant(&mut tx, &r, "ten_a", &input, acknowledge).await,
                    "ListSetTooLarge",
                );
            }
        }
        refused(
            admin::create_service_principal(&mut tx, &r, "ten_a", &service_input(&audiences)).await,
            "ListSetTooLarge",
        );
        tx.commit().await.unwrap();
        set_tenant(&pool, "ten_a", Status::Enabled).await;
    }
    set_policy(&pool, false, false).await;
    let unchanged = |rows: Vec<String>| -> Vec<String> {
        rows.into_iter()
            .filter(|row| !row.starts_with("tenant ") && !row.starts_with("instance_"))
            .collect()
    };
    assert_eq!(unchanged(snapshot(&pool).await), unchanged(before));
    no_id_taken(&ids, 65);
    // The authorization comes first.
    let mut tx = pool.begin().await.unwrap();
    let other = request(KEY_TRUST_B, &ids);
    refused(
        admin::create_service_grant(
            &mut tx,
            &other,
            "ten_a",
            &grant_input(&bindings, &one_audience),
            ACK,
        )
        .await,
        "Unauthorized",
    );
    tx.commit().await.unwrap();
    // 1,024 apply.
    let mut tx = pool.begin().await.unwrap();
    let Gated::Applied(done) = admin::create_service_grant(
        &mut tx,
        &r,
        "ten_a",
        &grant_input(&bindings[1..], &audiences[1..]),
        ACK,
    )
    .await
    .unwrap() else {
        panic!("the gate is off, so the create applies");
    };
    let created =
        admin::create_service_principal(&mut tx, &r, "ten_a", &service_input(&audiences[1..]))
            .await
            .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
        (
            done.row.allowed_binding_ids.len(),
            done.row.resource_server_ids.len(),
            created.identity.row.resource_server_ids.len(),
        ),
        (1024, 1024, 1024)
    );
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The gate: gate off, an addition without `acknowledge_widening` is
/// `WideningNotAcknowledged`. Gate on, an addition acknowledged (by either
/// `trust_admin`) goes pending as its kind, `service_grant_binding_add` or
/// `service_grant_audience_add`, and leaves the grant and its lists as
/// they were (`service/tests/grant_list_set_approval.rs` tests the pending
/// path); unacknowledged it is `WideningNotAcknowledged`. Single-actor, it
/// applies only for the `trust_admin` who also holds instance
/// `security_admin`, with `success_single_actor`, and goes pending for
/// the other. Before bootstrap (no policy row) it is `PolicyUnavailable`.
/// Each refusal writes nothing and takes no ID. A removal takes no gate
/// step: it applies with `success` in every mode, unacknowledged.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn a_list_addition_is_gated_and_a_removal_is_not() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(43);
    // The IDs of the pending operations and their events.
    let pending_ids = SequentialIds::with_seed(44);
    let before = snapshot(&pool).await;
    let additions = [Write::AddBinding, Write::AddAudience];
    for write in additions {
        refused(
            run(&pool, &ids, (write, KEY_TRUST_A), false).await,
            "WideningNotAcknowledged",
        );
    }
    assert_eq!(snapshot(&pool).await, before);
    set_policy(&pool, true, false).await;
    let grant_rows = |rows: Vec<String>| -> Vec<String> {
        rows.into_iter()
            .filter(|row| row.starts_with("service_grant"))
            .collect()
    };
    let gated = grant_rows(snapshot(&pool).await);
    for write in additions {
        for key in [KEY_TRUST_A, KEY_BOTH_A] {
            let result = run_gated(&pool, &pending_ids, (write, key), ACK).await;
            assert_pending_kind(result, write.kind());
            refused(
                run(&pool, &ids, (write, key), false).await,
                "WideningNotAcknowledged",
            );
        }
    }
    assert_eq!(grant_rows(snapshot(&pool).await), gated);
    set_policy(&pool, true, true).await;
    for write in additions {
        let result = run_gated(&pool, &pending_ids, (write, KEY_TRUST_A), ACK).await;
        assert_pending_kind(result, write.kind());
    }
    assert_eq!(grant_rows(snapshot(&pool).await), gated);
    no_id_taken(&ids, 43);
    for write in additions {
        let done = run(&pool, &ids, (write, KEY_BOTH_A), ACK)
            .await
            .unwrap_or_else(|err| panic!("{write:?}: {err:?}"));
        assert_eq!(
            (done.event.outcome.as_str(), done.event.actor.clone()),
            (
                "success_single_actor",
                AuditActor::Operator("adm_both_a".into())
            ),
            "{write:?}"
        );
    }
    set_policy(&pool, true, false).await;
    for write in [Write::RemoveBinding, Write::RemoveAudience] {
        let done = run(&pool, &ids, (write, KEY_TRUST_A), false)
            .await
            .unwrap_or_else(|err| panic!("{write:?}: {err:?}"));
        assert_eq!(done.event.outcome, "success", "{write:?}");
    }
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;

    let (db, pool) = seeded_with(false).await;
    let ids = SequentialIds::with_seed(45);
    let before = snapshot(&pool).await;
    for write in additions {
        refused(
            run(&pool, &ids, (write, KEY_TRUST_A), ACK).await,
            "PolicyUnavailable",
        );
    }
    assert_eq!(snapshot(&pool).await, before);
    no_id_taken(&ids, 45);
    for write in [Write::RemoveBinding, Write::RemoveAudience] {
        let done = run(&pool, &ids, (write, KEY_TRUST_A), false)
            .await
            .unwrap_or_else(|err| panic!("{write:?}: {err:?}"));
        assert_eq!(done.event.outcome, "success", "{write:?}");
    }
    db.drop([pool]).await;
}

/// An addition holds the policy row `FOR SHARE` until its transaction ends,
/// so a toggle waits for it; a removal takes no policy row.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn a_list_addition_holds_the_policy_row() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(47);
    for write in WRITES {
        let expected = grant(&pool, "grt_1").await.revision;
        let mut tx = pool.begin().await.unwrap();
        call(&mut tx, &ids, (write, KEY_TRUST_A), expected, ACK)
            .await
            .unwrap_or_else(|err| panic!("{write:?}: {err:?}"));
        let mut toggle = pool.begin().await.unwrap();
        short_lock_timeout(&mut toggle).await;
        let result = sqlx::query(
            "UPDATE instance_security_policy SET widening_second_approver = true, \
             revision = revision + 1",
        )
        .execute(&mut *toggle)
        .await;
        match (write.is_addition(), result) {
            (true, Err(err)) => assert!(format!("{err:?}").contains("55P03"), "{err:?}"),
            (false, Ok(done)) => assert_eq!(done.rows_affected(), 1),
            (_, other) => panic!("{write:?}: {other:?}"),
        }
        toggle.rollback().await.unwrap();
        tx.commit().await.unwrap();
    }
    db.drop([pool]).await;
}

/// In a disabled tenant an addition is `TenantDisabled` (it widens the
/// grant), applied at once or pending alike (the tenant step follows the
/// gate on both paths, so the gate's own refusals come first), and writes
/// nothing; a removal applies (it narrows).
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn a_disabled_tenant_takes_only_removals() {
    let (db, pool) = seeded().await;
    set_tenant(&pool, "ten_a", Status::Disabled).await;
    let ids = SequentialIds::with_seed(51);
    let before = snapshot(&pool).await;
    for write in [Write::AddBinding, Write::AddAudience] {
        refused(
            run(&pool, &ids, (write, KEY_TRUST_A), ACK).await,
            "TenantDisabled",
        );
    }
    set_policy(&pool, true, false).await;
    for write in [Write::AddBinding, Write::AddAudience] {
        refused(
            run_gated(&pool, &ids, (write, KEY_TRUST_A), ACK).await,
            "TenantDisabled",
        );
        refused(
            run(&pool, &ids, (write, KEY_TRUST_A), false).await,
            "WideningNotAcknowledged",
        );
    }
    set_policy(&pool, false, false).await;
    let unchanged = |rows: Vec<String>| -> Vec<String> {
        rows.into_iter()
            .filter(|row| !row.starts_with("instance_"))
            .collect()
    };
    assert_eq!(unchanged(snapshot(&pool).await), unchanged(before));
    no_id_taken(&ids, 51);
    for write in [Write::RemoveBinding, Write::RemoveAudience] {
        let done = run(&pool, &ids, (write, KEY_TRUST_A), ACK)
            .await
            .unwrap_or_else(|err| panic!("{write:?}: {err:?}"));
        assert_eq!(done.event.outcome, "success", "{write:?}");
    }
    db.drop([pool]).await;
}

/// A list-set write at another revision is `StaleRevision` and writes
/// nothing; a replayed write (the same call again after it applied) is
/// `StaleRevision` too.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn a_stale_or_replayed_list_write_is_refused() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(53);
    for write in WRITES {
        let current = grant(&pool, "grt_1").await.revision;
        let before = snapshot(&pool).await;
        for expected in [current - 1, current + 1] {
            let mut tx = pool.begin().await.unwrap();
            refused(
                call(&mut tx, &ids, (write, KEY_TRUST_A), expected, ACK).await,
                "Registry(StaleRevision)",
            );
            tx.commit().await.unwrap();
        }
        assert_eq!(snapshot(&pool).await, before, "{write:?}");
        let mut tx = pool.begin().await.unwrap();
        call(&mut tx, &ids, (write, KEY_TRUST_A), current, ACK)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        let after = snapshot(&pool).await;
        let mut tx = pool.begin().await.unwrap();
        refused(
            call(&mut tx, &ids, (write, KEY_TRUST_A), current, ACK).await,
            "Registry(StaleRevision)",
        );
        tx.commit().await.unwrap();
        assert_eq!(snapshot(&pool).await, after, "{write:?}");
    }
    db.drop([pool]).await;
}

/// A generator that gives no event ID is `Id(...)`, and the savepoint
/// takes back the list row and the revision written before it.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn a_failing_generator_leaves_nothing() {
    let (db, pool) = seeded().await;
    let shared = SequentialIds::with_seed(7);
    for write in WRITES {
        let before = snapshot(&pool).await;
        for error in [IdError::SourceFailed, IdError::Exhausted] {
            let ids = FailingIds {
                inner: &shared,
                calls: AtomicUsize::new(0),
                fail_at: 1,
                error,
            };
            refused(
                run(&pool, &ids, (write, KEY_TRUST_A), ACK).await,
                &format!("Id({error:?})"),
            );
            assert_eq!(ids.calls.load(Ordering::SeqCst), 1, "{write:?}");
            assert_eq!(snapshot(&pool).await, before, "{write:?}");
        }
    }
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The audit append failing after the list statement (the chain head
/// locked by another transaction past a `lock_timeout`) rolls the write
/// back with the savepoint and releases every lock it took (the operator
/// rows, the tenant row, the policy row, the grant, the binding or the
/// assignment); a successful write holds the tenant row `FOR SHARE`, never
/// upgraded, until its transaction ends, so another share lock is granted
/// at once and a tenant status change waits for it.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn a_list_write_releases_its_locks_on_failure_and_holds_them_on_success() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::new();
    let before = snapshot(&pool).await;
    for write in WRITES {
        let expected = grant(&pool, "grt_1").await.revision;
        let mut holder = pool.begin().await.unwrap();
        sqlx::query("SELECT 1 FROM audit_chain_head FOR UPDATE")
            .execute(&mut *holder)
            .await
            .unwrap();
        let mut tx = pool.begin().await.unwrap();
        short_lock_timeout(&mut tx).await;
        let err = call(&mut tx, &ids, (write, KEY_TRUST_A), expected, ACK)
            .await
            .unwrap_err();
        assert!(format!("{err:?}").contains("55P03"), "{write:?}: {err:?}");
        let mut other = pool.begin().await.unwrap();
        short_lock_timeout(&mut other).await;
        for statement in [
            "SELECT 1 FROM instance_security_policy FOR UPDATE",
            "SELECT 1 FROM tenant WHERE id = 'ten_a' FOR UPDATE",
            "SELECT 1 FROM admin_identity WHERE id = 'adm_trust_a' FOR UPDATE",
            "SELECT 1 FROM admin_credential WHERE id = 'crd_adm_trust_a' FOR UPDATE",
            "SELECT 1 FROM admin_role_binding WHERE admin_id = 'adm_trust_a' FOR UPDATE",
            "SELECT 1 FROM principal_binding WHERE id IN ('bnd_2', 'bnd_3') FOR UPDATE",
            "SELECT 1 FROM audience_tenant_assignment WHERE id IN ('ata_1', 'ata_3') FOR UPDATE",
            "SELECT 1 FROM service_grant WHERE id = 'grt_1' FOR UPDATE",
        ] {
            sqlx::query(statement)
                .execute(&mut *other)
                .await
                .unwrap_or_else(|err| panic!("{write:?}: {statement}: {err:?}"));
        }
        other.rollback().await.unwrap();
        holder.rollback().await.unwrap();
        tx.commit().await.unwrap();
        assert_eq!(snapshot(&pool).await, before, "{write:?}");
    }
    for write in WRITES {
        let expected = grant(&pool, "grt_1").await.revision;
        let mut tx = pool.begin().await.unwrap();
        call(&mut tx, &ids, (write, KEY_TRUST_A), expected, ACK)
            .await
            .unwrap_or_else(|err| panic!("{write:?}: {err:?}"));
        // The write holds the tenant row `FOR SHARE`, never upgraded: a
        // share lock is granted at once (a `FOR NO KEY UPDATE` would refuse
        // it with `55P03`), a status change waits.
        let mut tenant = pool.begin().await.unwrap();
        sqlx::query("SELECT 1 FROM tenant WHERE id = 'ten_a' FOR SHARE NOWAIT")
            .execute(&mut *tenant)
            .await
            .unwrap_or_else(|err| panic!("{write:?}: {err:?}"));
        short_lock_timeout(&mut tenant).await;
        let err = sqlx::query("UPDATE tenant SET status = 'disabled' WHERE id = 'ten_a'")
            .execute(&mut *tenant)
            .await
            .unwrap_err();
        assert!(format!("{err:?}").contains("55P03"), "{write:?}: {err:?}");
        tenant.rollback().await.unwrap();
        tx.commit().await.unwrap();
    }
    db.drop([pool]).await;
}

/// Every list-set write runs only under `READ COMMITTED`.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn list_writes_run_only_at_read_committed() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(59);
    let before = snapshot(&pool).await;
    for level in ["REPEATABLE READ", "SERIALIZABLE"] {
        for write in WRITES {
            let expected = grant(&pool, "grt_1").await.revision;
            let mut tx = pool.begin().await.unwrap();
            sqlx::query(AssertSqlSafe(format!(
                "SET TRANSACTION ISOLATION LEVEL {level}"
            )))
            .execute(&mut *tx)
            .await
            .unwrap();
            refused(
                call(&mut tx, &ids, (write, KEY_TRUST_A), expected, ACK).await,
                "UnsupportedIsolation",
            );
            tx.commit().await.unwrap();
        }
    }
    assert_eq!(snapshot(&pool).await, before);
    no_id_taken(&ids, 59);
    db.drop([pool]).await;
}

/// The lock order of a list-set write against another connection, each
/// wait observed with `pg_blocking_pids`, never a sleep:
///
/// 1. two writes of one grant at one revision: the second waits for the
///    first's grant row (after its own tenant row `FOR SHARE`, which the
///    first's does not block) and, once the first commits, is
///    `StaleRevision`, writing nothing;
/// 2. a tenant status write that holds the tenant row: each of the four
///    writes waits for it at its tenant step, holding no grant, list,
///    binding or assignment row while it waits (the tenant row before every
///    domain row, checklist item 7), and once it commits an addition is
///    `TenantDisabled` and a removal applies;
/// 3. a binding delete that took the tenant row `FOR SHARE` and then the
///    binding (the gated order): an addition of that binding waits at its
///    foreign-key check and is `Invariant` once the delete commits, with no
///    deadlock;
/// 4. an addition of an audience holds the assignment `FOR SHARE` (the
///    `0010` guard) until it commits: an assignment disable waits for it,
///    then applies.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn the_lock_order_of_a_list_write() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(71);

    // 1. Two writes of `grt_1`.
    let revision = grant(&pool, "grt_1").await.revision;
    let count = event_count(&pool).await;
    let mut first_conn = pool.acquire().await.unwrap();
    let first_pid = backend_pid(&mut first_conn).await;
    let mut first = Connection::begin(&mut *first_conn).await.unwrap();
    call(
        &mut first,
        &ids,
        (Write::AddBinding, KEY_TRUST_A),
        revision,
        ACK,
    )
    .await
    .unwrap();
    let mut second_conn = pool.acquire().await.unwrap();
    let second_pid = backend_pid(&mut second_conn).await;
    let mut second = Connection::begin(&mut *second_conn).await.unwrap();
    let (result, ()) = tokio::join!(
        call(
            &mut second,
            &ids,
            (Write::AddAudience, KEY_TRUST_A),
            revision,
            ACK
        ),
        async {
            wait_until_blocked(&pool, second_pid, first_pid).await;
            // The second waits at the grant row, past its tenant row: the
            // first holds the tenant row `FOR SHARE` only, never upgraded.
            let waiting: String =
                sqlx::query_scalar("SELECT query FROM pg_stat_activity WHERE pid = $1")
                    .bind(second_pid)
                    .fetch_one(&pool)
                    .await
                    .unwrap();
            assert!(waiting.contains("UPDATE service_grant"), "{waiting}");
            first.commit().await.unwrap();
        }
    );
    refused(result, "Registry(StaleRevision)");
    second.commit().await.unwrap();
    let stored = grant(&pool, "grt_1").await;
    assert_eq!(
        (
            stored.revision,
            stored.allowed_binding_ids,
            stored.resource_server_ids
        ),
        (
            revision + 1,
            strings(&["bnd_1", "bnd_2", "bnd_3"]),
            strings(&["rs_1"])
        )
    );
    assert_eq!(event_count(&pool).await, count + 1);
    drop((first_conn, second_conn));

    // 2. A tenant status write first, for each write.
    for (write, member) in [
        (Write::AddBinding, "bnd_off"),
        (Write::RemoveBinding, "bnd_2"),
        (Write::AddAudience, "rs_3"),
        (Write::RemoveAudience, "rs_1"),
    ] {
        let revision = grant(&pool, "grt_1").await.revision;
        let mut tenant_conn = pool.acquire().await.unwrap();
        let tenant_pid = backend_pid(&mut tenant_conn).await;
        let mut tenant = Connection::begin(&mut *tenant_conn).await.unwrap();
        sqlx::query(
            "UPDATE tenant SET status = 'disabled', revision = revision + 1 WHERE id = 'ten_a'",
        )
        .execute(&mut *tenant)
        .await
        .unwrap();
        let mut writer_conn = pool.acquire().await.unwrap();
        let writer_pid = backend_pid(&mut writer_conn).await;
        let mut writer = Connection::begin(&mut *writer_conn).await.unwrap();
        let args = (write, KEY_TRUST_A, "ten_a", "grt_1");
        let (result, ()) = tokio::join!(
            call_on(&mut writer, &ids, args, Some(member), revision, ACK),
            async {
                wait_until_blocked(&pool, writer_pid, tenant_pid).await;
                // While it waits it holds no domain row.
                let mut other = pool.begin().await.unwrap();
                for statement in [
                    "SELECT 1 FROM service_grant WHERE id = 'grt_1' FOR UPDATE NOWAIT",
                    "SELECT 1 FROM service_grant_binding WHERE grant_id = 'grt_1' \
                     FOR UPDATE NOWAIT",
                    "SELECT 1 FROM service_grant_resource_server WHERE grant_id = 'grt_1' \
                     FOR UPDATE NOWAIT",
                    "SELECT 1 FROM audience_tenant_assignment WHERE tenant_id = 'ten_a' \
                     FOR UPDATE NOWAIT",
                    "SELECT 1 FROM principal_binding WHERE tenant_id = 'ten_a' FOR UPDATE NOWAIT",
                ] {
                    sqlx::query(statement)
                        .execute(&mut *other)
                        .await
                        .unwrap_or_else(|err| panic!("{write:?}: {statement}: {err:?}"));
                }
                other.rollback().await.unwrap();
                tenant.commit().await.unwrap();
            }
        );
        // An addition is refused in the tenant it waited for; a removal
        // applies there.
        if write.is_addition() {
            refused(result, "TenantDisabled");
            writer.commit().await.unwrap();
            assert_eq!(grant(&pool, "grt_1").await.revision, revision);
        } else {
            result.unwrap_or_else(|err| panic!("{write:?}: {err:?}"));
            writer.commit().await.unwrap();
            assert_eq!(grant(&pool, "grt_1").await.revision, revision + 1);
        }
        set_tenant(&pool, "ten_a", Status::Enabled).await;
        drop((tenant_conn, writer_conn));
    }
    let revision = grant(&pool, "grt_1").await.revision;

    // 3. A binding delete in the gated order first.
    let mut delete_conn = pool.acquire().await.unwrap();
    let delete_pid = backend_pid(&mut delete_conn).await;
    let mut delete = Connection::begin(&mut *delete_conn).await.unwrap();
    for statement in [
        "SELECT 1 FROM tenant WHERE id = 'ten_a' FOR SHARE",
        "DELETE FROM principal_binding WHERE id = 'bnd_off'",
    ] {
        sqlx::query(statement)
            .execute(&mut *delete)
            .await
            .unwrap_or_else(|err| panic!("{statement}: {err:?}"));
    }
    let mut writer_conn = pool.acquire().await.unwrap();
    let writer_pid = backend_pid(&mut writer_conn).await;
    let mut writer = Connection::begin(&mut *writer_conn).await.unwrap();
    let args = (Write::AddBinding, KEY_TRUST_A, "ten_a", "grt_1");
    let (result, ()) = tokio::join!(
        call_on(&mut writer, &ids, args, Some("bnd_off"), revision, ACK),
        async {
            wait_until_blocked(&pool, writer_pid, delete_pid).await;
            delete.commit().await.unwrap();
        }
    );
    invariant(
        result,
        InvariantKind::ForeignKey,
        "service_grant_binding_binding_id_fkey",
    );
    writer.commit().await.unwrap();
    assert_eq!(grant(&pool, "grt_1").await.revision, revision);
    drop((delete_conn, writer_conn));

    // 4. An audience addition first, then an assignment disable.
    let mut writer_conn = pool.acquire().await.unwrap();
    let writer_pid = backend_pid(&mut writer_conn).await;
    let mut writer = Connection::begin(&mut *writer_conn).await.unwrap();
    call(
        &mut writer,
        &ids,
        (Write::AddAudience, KEY_TRUST_A),
        revision,
        ACK,
    )
    .await
    .unwrap();
    let mut disable_conn = pool.acquire().await.unwrap();
    let disable_pid = backend_pid(&mut disable_conn).await;
    let disable = sqlx::query(
        "UPDATE audience_tenant_assignment SET status = 'disabled', revision = revision + 1 \
         WHERE id = 'ata_3'",
    );
    let (result, ()) = tokio::join!(disable.execute(&mut *disable_conn), async {
        wait_until_blocked(&pool, disable_pid, writer_pid).await;
        writer.commit().await.unwrap();
    });
    assert_eq!(result.unwrap().rows_affected(), 1);
    let stored = grant(&pool, "grt_1").await;
    assert_eq!(
        (stored.revision, stored.resource_server_ids),
        (revision + 1, strings(&["rs_3"]))
    );
    drop((writer_conn, disable_conn));
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}
