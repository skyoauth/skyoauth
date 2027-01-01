//! The audited, authorized service identity and grant writes of
//! `skyoauth_service::admin::workload` on a real database: the one role and
//! scope that may perform them (a `trust_admin` of the tenant) and every
//! other that may not, another tenant's object (the same `NotFound` as a
//! missing one), the D3 widening rule (a grant create, enable, update that
//! is not disable-only and delete gated; a disable-only update, a disable
//! and a dormant impersonation create applied directly; the service
//! identity writes never gated), the acknowledgement, the policy row
//! `FOR SHARE`, the outcome, the disabled-tenant rule, the expected
//! revision and a replayed write, the `0006` and `0009` guards, the audit
//! event and the chain, a refused or failed write that leaves nothing
//! behind and releases its locks, the isolation level, the locked lookup,
//! and errors that quote no ID, key or name.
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
    admin::{self, AdminRequest, AdminWriteError, Audited, GrantCreate, ServiceCreate},
    ids::{IdError, IdGenerator, IdKind, test_support::SequentialIds},
    operation::{Gated, OperationKind},
    persistence::{
        self, PgPool,
        registry::{
            self, ActivationState, AdminRole, AssertionProfile, AuditActor, AuditEvent,
            BindingProfile, BootstrapRequest, ChainVerdict, GrantMode, JsonObject,
            NewAdminCredential, NewAdminIdentity, NewAdminRoleBinding, NewAudienceTenantAssignment,
            NewPrincipal, NewPrincipalBinding, NewResourceServer, NewServiceGrant,
            NewServiceIdentity, NewTenant, NewTrustSource, PrincipalKind, Profile, RegistryError,
            ReplayMode, ServiceGrant, ServiceGrantChanges, ServiceIdentity, ServiceIdentityChanges,
            Status, TrustSourceKind, bootstrap_instance, verify_audit_chain,
        },
    },
};
use sqlx::{AssertSqlSafe, Connection, Postgres, Transaction};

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
/// No credential has it.
const KEY_UNKNOWN: &str = "key_unknown";

/// Every key that authorizes no write in `ten_a`: an instance
/// `security_admin` (roles do not inherit), `ten_b`'s `trust_admin`,
/// `ten_a`'s `auditor` and `client_admin`, an instance `auditor`, a revoked
/// credential, a disabled operator and disabled bindings (each of an
/// operator that holds or held `ten_a`'s `trust_admin`), and an unknown
/// key.
const NEITHER: [&str; 9] = [
    "key_sec",
    KEY_TRUST_B,
    "key_aud_a",
    "key_client_a",
    "key_aud_i",
    "key_revoked",
    "key_disabled",
    "key_bind_off",
    KEY_UNKNOWN,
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

async fn migrated() -> (TestDb, PgPool) {
    let db = TestDb::create().await;
    let pool = db.pool().await;
    persistence::migrate(&pool).await.unwrap();
    (db, pool)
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
        registry::test_support::create_admin_role_binding(
            pool,
            &NewAdminRoleBinding {
                id: format!("rb_{admin}_{index}"),
                admin_id: admin.into(),
                role,
                tenant_id: tenant_id.map(Into::into),
                status: if bindings_enabled {
                    Status::Enabled
                } else {
                    Status::Disabled
                },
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

/// A grant of `tenant_id` with the binding and audience of its tenant.
fn seed_grant(tenant_id: &str, id: &str, status: Status) -> NewServiceGrant {
    let (actor, binding, audience) = match tenant_id {
        "ten_a" => ("wld_1", "bnd_1", "rs_1"),
        _ => ("wld_b", "bnd_b", "rs_2"),
    };
    NewServiceGrant {
        id: id.into(),
        tenant_id: tenant_id.into(),
        name: format!("grant-{id}"),
        actor_principal_id: actor.into(),
        target_service_id: None,
        mode: GrantMode::Direct,
        scopes: strings(&["read"]),
        default_scopes: Some(strings(&["read"])),
        resource_constraints: object(json!({"version": ["1"]})),
        max_ttl: 300,
        valid_until: Some(UNIX_EPOCH + Duration::from_micros(T0 + 1_000_000)),
        status,
        activation_state: ActivationState::NotRequired,
        allowed_binding_ids: strings(&[binding]),
        resource_server_ids: strings(&[audience]),
    }
}

/// A bootstrapped instance (its policy row with both flags off) when
/// `bootstrap`, and: tenants `ten_a` and `ten_b`; in `ten_a` the workload
/// `wld_1`, the resource servers `rs_1` and `rs_3` assigned, the source
/// `src_a`, the binding `bnd_1` of `wld_1`, the service `svc_1` (principal
/// and identity, audience `rs_1`), the enabled grant `grt_1`, the disabled
/// grants `grt_off` and `grt_off2`, and the dormant impersonation grant
/// `grt_imp` (target `svc_1`); in `ten_b` the workload `wld_b`, `rs_2`
/// assigned, `src_b`, `bnd_b`, the service `svc_b` and the disabled grant
/// `grt_b`; and the operators of [`KEY_TRUST_A`], [`KEY_BOTH_A`] and
/// [`NEITHER`].
async fn seeded_with(bootstrap: bool) -> (TestDb, PgPool) {
    let (db, pool) = migrated().await;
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
    for (rs, assignment, tenant) in [
        ("rs_1", "ata_1", "ten_a"),
        ("rs_2", "ata_2", "ten_b"),
        ("rs_3", "ata_3", "ten_a"),
    ] {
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
        registry::test_support::create_audience_tenant_assignment(
            &pool,
            &NewAudienceTenantAssignment {
                id: assignment.into(),
                resource_server_id: rs.into(),
                tenant_id: tenant.into(),
                allowed_profiles: vec![Profile::Wif],
                allowed_scopes: strings(&["read"]),
                constraint_versions: vec![],
                status: Status::Enabled,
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
    for (tenant, src, binding, workload) in [
        ("ten_a", "src_a", "bnd_1", "wld_1"),
        ("ten_b", "src_b", "bnd_b", "wld_b"),
    ] {
        registry::test_support::create_trust_source(&pool, &source(tenant, src))
            .await
            .unwrap();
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
                status: Status::Enabled,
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
                max_resource_constraints: object(json!({"version": ["1"]})),
                resource_server_ids: strings(&[audience]),
                status: Status::Enabled,
            },
        )
        .await
        .unwrap();
    }
    for grant in [
        seed_grant("ten_a", "grt_1", Status::Enabled),
        seed_grant("ten_a", "grt_off", Status::Disabled),
        seed_grant("ten_a", "grt_off2", Status::Disabled),
        NewServiceGrant {
            target_service_id: Some("svc_1".into()),
            mode: GrantMode::Impersonation,
            activation_state: ActivationState::RequiresReapproval,
            resource_server_ids: vec![],
            ..seed_grant("ten_a", "grt_imp", Status::Disabled)
        },
        seed_grant("ten_b", "grt_b", Status::Disabled),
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
        ("adm_sec", "key_sec", SEC, inst),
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

/// Each write, with a fixed target in `ten_a` and a fixed input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Write {
    /// A service principal with its identity, audience `rs_1`.
    CreateService,
    /// `svc_1` renamed.
    UpdateIdentity,
    /// `svc_1` disabled through an update, nothing else changed.
    DisableOnlyIdentity,
    /// `svc_1` disabled.
    DisableIdentity,
    /// `rs_3` added to `svc_1`.
    AddAudience,
    /// `rs_1` removed from `svc_1`.
    RemoveAudience,
    /// An enabled direct grant of `wld_1`.
    CreateGrant,
    /// A disabled direct grant of `wld_1`: widening too.
    CreateDisabledGrant,
    /// A dormant impersonation grant of `wld_1` on `svc_1`.
    CreateDormant,
    /// `grt_1` renamed.
    UpdateGrant,
    /// `grt_1` with every column as stored.
    NoopGrantUpdate,
    /// `grt_1` disabled through an update, nothing else changed.
    DisableOnlyGrant,
    /// `grt_off2` enabled through an update.
    EnableGrant,
    /// `grt_1` disabled.
    DisableGrant,
    /// `grt_off` deleted.
    DeleteGrant,
}

/// In an order each applies in, one after the other, gate off.
const WRITES: [Write; 15] = [
    Write::CreateService,
    Write::UpdateIdentity,
    Write::AddAudience,
    Write::RemoveAudience,
    Write::DisableOnlyIdentity,
    Write::DisableIdentity,
    Write::CreateGrant,
    Write::CreateDisabledGrant,
    Write::CreateDormant,
    Write::UpdateGrant,
    Write::NoopGrantUpdate,
    Write::EnableGrant,
    Write::DeleteGrant,
    Write::DisableOnlyGrant,
    Write::DisableGrant,
];

/// D3's three groups.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Class {
    /// Gated while `widening_second_approver` is on.
    Widening,
    /// A grant write applied directly.
    Direct,
    /// A service identity write: the open group, not gated in M1a.
    Open,
}

impl Write {
    fn class(self) -> Class {
        match self {
            Self::CreateGrant
            | Self::CreateDisabledGrant
            | Self::UpdateGrant
            | Self::NoopGrantUpdate
            | Self::EnableGrant
            | Self::DeleteGrant => Class::Widening,
            Self::CreateDormant | Self::DisableOnlyGrant | Self::DisableGrant => Class::Direct,
            Self::CreateService
            | Self::UpdateIdentity
            | Self::DisableOnlyIdentity
            | Self::DisableIdentity
            | Self::AddAudience
            | Self::RemoveAudience => Class::Open,
        }
    }

    /// The written object, `None` for a create.
    fn target(self) -> Option<&'static str> {
        match self {
            Self::CreateService
            | Self::CreateGrant
            | Self::CreateDisabledGrant
            | Self::CreateDormant => None,
            Self::UpdateIdentity
            | Self::DisableOnlyIdentity
            | Self::DisableIdentity
            | Self::AddAudience
            | Self::RemoveAudience => Some("svc_1"),
            Self::UpdateGrant
            | Self::NoopGrantUpdate
            | Self::DisableOnlyGrant
            | Self::DisableGrant => Some("grt_1"),
            Self::EnableGrant => Some("grt_off2"),
            Self::DeleteGrant => Some("grt_off"),
        }
    }

    fn is_identity(self) -> bool {
        self.class() == Class::Open
    }

    /// The kind of its pending operation, `None` for a write never gated.
    fn kind(self) -> Option<OperationKind> {
        match self {
            Self::CreateGrant | Self::CreateDisabledGrant => {
                Some(OperationKind::ServiceGrantCreate)
            }
            Self::UpdateGrant | Self::NoopGrantUpdate | Self::EnableGrant => {
                Some(OperationKind::ServiceGrantUpdate)
            }
            Self::DeleteGrant => Some(OperationKind::ServiceGrantDelete),
            _ => None,
        }
    }

    fn action(self) -> &'static str {
        match self {
            Self::CreateService => "service_identity.create",
            Self::UpdateIdentity | Self::AddAudience | Self::RemoveAudience => {
                "service_identity.update"
            }
            Self::DisableOnlyIdentity | Self::DisableIdentity => "service_identity.disable",
            Self::CreateGrant | Self::CreateDisabledGrant | Self::CreateDormant => {
                "service_grant.create"
            }
            Self::UpdateGrant | Self::NoopGrantUpdate => "service_grant.update",
            Self::DisableOnlyGrant | Self::DisableGrant => "service_grant.disable",
            Self::EnableGrant => "service_grant.enable",
            Self::DeleteGrant => "service_grant.delete",
        }
    }

    /// The outcome with `widening_second_approver` off.
    fn outcome(self) -> &'static str {
        match self.class() {
            Class::Widening => "success_widening",
            Class::Direct | Class::Open => "success",
        }
    }

    /// The ID kinds its success takes, in order.
    fn ids(self) -> &'static [IdKind] {
        match self {
            Self::CreateService => &[
                IdKind::ServicePrincipal,
                IdKind::AuditEvent,
                IdKind::AuditEvent,
            ],
            Self::CreateGrant | Self::CreateDisabledGrant | Self::CreateDormant => {
                &[IdKind::ServiceGrant, IdKind::AuditEvent]
            }
            _ => &[IdKind::AuditEvent],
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

async fn identity(pool: &PgPool, id: &str) -> ServiceIdentity {
    registry::get_service_identity(pool, "ten_a", id)
        .await
        .unwrap()
}

async fn grant(pool: &PgPool, id: &str) -> ServiceGrant {
    registry::get_service_grant(pool, "ten_a", id)
        .await
        .unwrap()
}

/// The target's current revision, 0 for a create.
async fn revision(pool: &PgPool, write: Write) -> i64 {
    match write.target() {
        None => 0,
        Some(id) if write.is_identity() => identity(pool, id).await.revision,
        Some(id) => grant(pool, id).await.revision,
    }
}

fn identity_changes(row: &ServiceIdentity) -> ServiceIdentityChanges {
    ServiceIdentityChanges {
        name: row.name.clone(),
        max_scopes: row.max_scopes.clone(),
        max_resource_constraints: row.max_resource_constraints.clone(),
        status: row.status,
    }
}

fn grant_changes(row: &ServiceGrant) -> ServiceGrantChanges {
    ServiceGrantChanges {
        name: row.name.clone(),
        scopes: row.scopes.clone(),
        default_scopes: row.default_scopes.clone(),
        resource_constraints: row.resource_constraints.clone(),
        max_ttl: row.max_ttl,
        valid_until: row.valid_until,
        status: row.status,
        activation_state: row.activation_state,
    }
}

fn service_create(name: &str) -> ServiceCreate {
    ServiceCreate {
        name: name.into(),
        max_scopes: strings(&["read"]),
        max_resource_constraints: object(json!({"version": ["1"]})),
        resource_server_ids: strings(&["rs_1"]),
        status: Status::Enabled,
    }
}

fn grant_create(name: &str, status: Status) -> GrantCreate {
    GrantCreate {
        name: name.into(),
        actor_principal_id: "wld_1".into(),
        target_service_id: None,
        mode: GrantMode::Direct,
        scopes: strings(&["read"]),
        default_scopes: None,
        resource_constraints: JsonObject::new(),
        max_ttl: 120,
        valid_until: None,
        status,
        activation_state: ActivationState::NotRequired,
        allowed_binding_ids: strings(&["bnd_1"]),
        resource_server_ids: strings(&["rs_1"]),
    }
}

fn dormant_create(name: &str) -> GrantCreate {
    GrantCreate {
        target_service_id: Some("svc_1".into()),
        mode: GrantMode::Impersonation,
        activation_state: ActivationState::RequiresReapproval,
        resource_server_ids: vec![],
        ..grant_create(name, Status::Disabled)
    }
}

/// The applied write's event; a pending one panics.
#[track_caller]
fn applied(
    result: Result<Gated<AuditEvent>, AdminWriteError>,
) -> Result<AuditEvent, AdminWriteError> {
    result.map(|gated| match gated {
        Gated::Applied(event) => event,
        Gated::Pending(pending) => panic!("pending, not applied: {pending:?}"),
    })
}

/// The event of an applied gated grant write, or its pending operation.
fn gated_event(gated: Gated<Audited<ServiceGrant>>) -> Gated<AuditEvent> {
    match gated {
        Gated::Applied(done) => Gated::Applied(done.event),
        Gated::Pending(pending) => Gated::Pending(pending),
    }
}

/// [`call_gated`], applied (a pending result panics).
async fn call(
    transaction: &mut Transaction<'_, Postgres>,
    pool: &PgPool,
    ids: &dyn IdGenerator,
    target: (Write, &str, &str, &str),
    expected: i64,
    acknowledge: bool,
) -> Result<AuditEvent, AdminWriteError> {
    applied(call_gated(transaction, pool, ids, target, expected, acknowledge).await)
}

/// `write` by `key` in `tenant` at `expected`, with `acknowledge`; the
/// stored rows it changes are read from `pool` first. `tag` makes a
/// create's name unique. The write's last event when it applied, or its
/// pending operation.
async fn call_gated(
    transaction: &mut Transaction<'_, Postgres>,
    pool: &PgPool,
    ids: &dyn IdGenerator,
    (write, key, tenant, tag): (Write, &str, &str, &str),
    expected: i64,
    acknowledge: bool,
) -> Result<Gated<AuditEvent>, AdminWriteError> {
    let request = request(key, ids);
    let r = &request;
    let tx = transaction;
    let name = format!("{tag}-{}-{expected}", format!("{write:?}").to_lowercase());
    let event = match write {
        Write::CreateService => {
            admin::create_service_principal(tx, r, tenant, &service_create(&name))
                .await
                .map(|done| done.identity.event)
        }
        Write::UpdateIdentity | Write::DisableOnlyIdentity => {
            let mut changes = identity_changes(&identity(pool, "svc_1").await);
            if write == Write::UpdateIdentity {
                changes.name = format!("renamed-{name}");
            } else {
                changes.status = Status::Disabled;
            }
            admin::update_service_identity(tx, r, tenant, "svc_1", expected, &changes)
                .await
                .map(|done| done.event)
        }
        Write::DisableIdentity => admin::disable_service_identity(tx, r, tenant, "svc_1", expected)
            .await
            .map(|done| done.event),
        Write::AddAudience => {
            admin::add_service_identity_resource_server(tx, r, tenant, "svc_1", expected, "rs_3")
                .await
                .map(|done| done.event)
        }
        Write::RemoveAudience => {
            admin::remove_service_identity_resource_server(tx, r, tenant, "svc_1", expected, "rs_1")
                .await
                .map(|done| done.event)
        }
        Write::CreateGrant | Write::CreateDisabledGrant | Write::CreateDormant => {
            let new = match write {
                Write::CreateGrant => grant_create(&name, Status::Enabled),
                Write::CreateDisabledGrant => grant_create(&name, Status::Disabled),
                _ => dormant_create(&name),
            };
            return admin::create_service_grant(tx, r, tenant, &new, acknowledge)
                .await
                .map(gated_event);
        }
        Write::UpdateGrant
        | Write::NoopGrantUpdate
        | Write::DisableOnlyGrant
        | Write::EnableGrant => {
            let target = write.target().unwrap();
            let mut changes = grant_changes(&grant(pool, target).await);
            match write {
                Write::UpdateGrant => changes.name = format!("renamed-{name}"),
                Write::DisableOnlyGrant => changes.status = Status::Disabled,
                Write::EnableGrant => changes.status = Status::Enabled,
                _ => {}
            }
            return admin::update_service_grant(
                tx,
                r,
                (tenant, target, expected),
                &changes,
                acknowledge,
            )
            .await
            .map(gated_event);
        }
        Write::DisableGrant => admin::disable_service_grant(tx, r, tenant, "grt_1", expected)
            .await
            .map(|done| done.event),
        Write::DeleteGrant => {
            return admin::delete_service_grant(tx, r, (tenant, "grt_off", expected), acknowledge)
                .await
                .map(gated_event);
        }
    };
    event.map(Gated::Applied)
}

/// [`run_gated`], applied (a pending result panics).
async fn run(
    pool: &PgPool,
    ids: &dyn IdGenerator,
    target: (Write, &str, &str),
    acknowledge: bool,
) -> Result<AuditEvent, AdminWriteError> {
    applied(run_gated(pool, ids, target, acknowledge).await)
}

/// `write` by `key` in `ten_a` at the target's current revision, with
/// `acknowledge`, in a transaction committed either way.
async fn run_gated(
    pool: &PgPool,
    ids: &dyn IdGenerator,
    (write, key, tag): (Write, &str, &str),
    acknowledge: bool,
) -> Result<Gated<AuditEvent>, AdminWriteError> {
    let expected = revision(pool, write).await;
    let mut transaction = pool.begin().await.unwrap();
    let result = call_gated(
        &mut transaction,
        pool,
        ids,
        (write, key, "ten_a", tag),
        expected,
        acknowledge,
    )
    .await;
    transaction.commit().await.unwrap();
    result
}

/// A generator that gives the IDs of `inner` but fails its `fail_at`-th
/// call, counted from 1, with `error`.
struct FailingIds<'a> {
    inner: &'a SequentialIds,
    calls: AtomicUsize,
    fail_at: usize,
    error: IdError,
}

impl<'a> FailingIds<'a> {
    fn new(inner: &'a SequentialIds, fail_at: usize, error: IdError) -> Self {
        Self {
            inner,
            calls: AtomicUsize::new(0),
            fail_at,
            error,
        }
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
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
/// only when it differs and without a bump
/// (`docs/proposals/mirror-revision-rule.md`).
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

/// Every write refuses every operator but `ten_a`'s `trust_admin`, gate
/// off and acknowledged: one `Unauthorized`, nothing written, no ID taken.
/// `ten_b`'s `trust_admin` naming its own tenant still cannot reach
/// `ten_a`'s objects (see the cross-tenant test).
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn every_write_refuses_every_other_operator() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(9);
    let before = snapshot(&pool).await;
    for write in WRITES {
        for key in NEITHER {
            refused(
                run(&pool, &ids, (write, key, "x"), ACK).await,
                "Unauthorized",
            );
        }
    }
    assert_eq!(snapshot(&pool).await, before);
    no_id_taken(&ids, 9);
    db.drop([pool]).await;
}

/// With `widening_second_approver` off, every write applies by `ten_a`'s
/// `trust_admin` with its event: the action, the outcome of its D3 class,
/// the operator as actor, the object, `ten_a` as the event's tenant and the
/// revisions; the IDs it takes, in order; and the chain stays intact.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn every_write_applies_with_its_event() {
    let (db, pool) = seeded().await;
    for write in WRITES {
        let expected = revision(&pool, write).await;
        let seed = 100 + write as u64;
        let ids = SequentialIds::with_seed(seed);
        let count = event_count(&pool).await;
        let event = run(&pool, &ids, (write, KEY_TRUST_A, "a"), ACK)
            .await
            .unwrap_or_else(|err| panic!("{write:?}: {err:?}"));
        let fresh = SequentialIds::with_seed(seed);
        let taken: Vec<String> = write
            .ids()
            .iter()
            .map(|kind| fresh.new_id(*kind).unwrap())
            .collect();
        assert_eq!(event.id, *taken.last().unwrap(), "{write:?}");
        let object = write.target().map_or_else(|| taken[0].clone(), Into::into);
        assert_eq!(
            (
                event.action.as_str(),
                event.outcome.as_str(),
                event.tenant_id.as_deref(),
                event.object_id.as_str(),
                event.actor.clone(),
            ),
            (
                write.action(),
                write.outcome(),
                Some("ten_a"),
                object.as_str(),
                AuditActor::Operator("adm_trust_a".into()),
            ),
            "{write:?}"
        );
        let added = event_count(&pool).await - count;
        let previous = write.target().map(|_| expected);
        match write {
            Write::DeleteGrant => {
                assert_eq!(
                    (event.previous_revision, event.new_revision),
                    (previous, None)
                );
                assert!(matches!(
                    registry::get_service_grant(&pool, "ten_a", "grt_off").await,
                    Err(RegistryError::NotFound)
                ));
                let left: i64 = sqlx::query_scalar(
                    "SELECT (SELECT count(*) FROM service_grant_binding WHERE grant_id = 'grt_off') \
                     + (SELECT count(*) FROM service_grant_resource_server \
                        WHERE grant_id = 'grt_off')",
                )
                .fetch_one(&pool)
                .await
                .unwrap();
                assert_eq!(left, 0);
            }
            _ => {
                let new = revision(&pool, write).await;
                let new = if write.target().is_none() { 1 } else { new };
                assert_eq!(
                    (event.previous_revision, event.new_revision),
                    (previous, Some(new)),
                    "{write:?}"
                );
            }
        }
        if write == Write::CreateService {
            assert_eq!(added, 2);
            let id = &taken[0];
            assert!(id.starts_with("svc_"), "{id}");
            let principal = registry::get_principal(&pool, "ten_a", id).await.unwrap();
            assert_eq!(
                (principal.kind, principal.name.as_str(), principal.status),
                (PrincipalKind::Service, "a-createservice-0", Status::Enabled)
            );
            let row = identity(&pool, id).await;
            assert_eq!(
                (row.name.as_str(), row.resource_server_ids.clone()),
                ("a-createservice-0", strings(&["rs_1"]))
            );
            let first: (String, String) = sqlx::query_as(
                "SELECT action, object_id FROM audit_event ORDER BY sequence DESC OFFSET 1 LIMIT 1",
            )
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(first, ("principal.create".into(), id.clone()));
        } else {
            assert_eq!(added, 1, "{write:?}");
        }
    }
    let svc = identity(&pool, "svc_1").await;
    assert_eq!(
        (svc.status, svc.resource_server_ids.clone()),
        (Status::Disabled, strings(&["rs_3"]))
    );
    assert_eq!(grant(&pool, "grt_off2").await.status, Status::Enabled);
    assert_eq!(grant(&pool, "grt_1").await.status, Status::Disabled);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// Every write of the list above applies as the runtime role of
/// `docs/proposals/runtime-role-split.md` (section 4; PR 2b): a login
/// that inherits the test database's own runtime role, which holds only
/// the grants file's privileges. A grants file entry that lost an `UPDATE` column a
/// write sets (the review of PR 2a's J01 and J06), the `INSERT` or
/// `DELETE` of a list table, or the `SELECT` a `RETURNING` reads fails it
/// with SQLSTATE 42501. The chain then verifies as the runtime role too.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn every_write_applies_as_the_runtime_role() {
    let (mut db, pool) = seeded().await;
    let runtime = db.runtime_pool().await;
    for write in WRITES {
        let ids = SequentialIds::with_seed(300 + write as u64);
        let count = event_count(&pool).await;
        run(&runtime, &ids, (write, KEY_TRUST_A, "rt"), ACK)
            .await
            .unwrap_or_else(|err| panic!("{write:?} as the runtime role: {err:?}"));
        assert!(event_count(&pool).await > count, "{write:?}");
    }
    assert_eq!(grant(&pool, "grt_1").await.status, Status::Disabled);
    assert!(matches!(
        registry::get_service_grant(&pool, "ten_a", "grt_off").await,
        Err(RegistryError::NotFound)
    ));
    assert_chain_intact(&runtime).await;
    db.drop([pool, runtime]).await;
}

/// Whether `err` is a refusal for a missing privilege (SQLSTATE 42501).
fn denied(err: &AdminWriteError) -> bool {
    matches!(
        err,
        AdminWriteError::Registry(RegistryError::Other(error))
            if error.as_database_error().and_then(|e| e.code()).is_some_and(|code| code == "42501")
    )
}

/// The columns of `table` that `role` holds `UPDATE` on, inherited and
/// `PUBLIC` grants included, in column order.
async fn update_columns(pool: &PgPool, role: &str, table: &str) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT a.attname::text FROM pg_catalog.pg_attribute AS a \
         WHERE a.attrelid = to_regclass($2) AND a.attnum > 0 AND NOT a.attisdropped \
           AND pg_catalog.has_column_privilege($1, a.attrelid, a.attnum, 'UPDATE') \
         ORDER BY a.attnum",
    )
    .bind(role)
    .bind(table)
    .fetch_all(pool)
    .await
    .unwrap()
}

/// Runs `sql`, fixed test SQL with catalog names spliced in, on `pool`.
async fn owner_sql(pool: &PgPool, sql: String) {
    sqlx::raw_sql(AssertSqlSafe(sql.clone()))
        .execute(pool)
        .await
        .unwrap_or_else(|err| panic!("{sql}: {err}"));
}

/// The runtime role holds `UPDATE` on exactly the columns of
/// `service_identity` and `service_grant` that their update writes set:
/// with any one of its `UPDATE` columns revoked, the update write fails
/// with SQLSTATE 42501 (the write sets every mutable column, `revision`
/// included, as one compare-and-set). A grants file entry that gains a
/// column no writer sets, such as `actor_principal_kind` on
/// `service_grant` (the review of PR 2a's J04, which PR 2a's tests pass
/// since they take their expectation from the grants file), leaves the
/// write applying with that column revoked, and fails here. The other
/// direction, a column the write sets but the role lacks, fails
/// [`every_write_applies_as_the_runtime_role`].
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn the_runtime_role_updates_only_columns_a_writer_sets() {
    let (mut db, pool) = seeded().await;
    let runtime = db.runtime_pool().await;
    let group = db.runtime_role_name();
    let ids = SequentialIds::with_seed(500);
    for (table, write, expected) in [
        (
            "service_identity",
            Write::UpdateIdentity,
            &[
                "name",
                "max_scopes",
                "max_resource_constraints",
                "status",
                "revision",
            ][..],
        ),
        (
            "service_grant",
            Write::UpdateGrant,
            &[
                "name",
                "scopes",
                "default_scopes",
                "resource_constraints",
                "max_ttl",
                "valid_until",
                "status",
                "activation_state",
                "revision",
            ][..],
        ),
    ] {
        let columns = update_columns(&pool, &group, table).await;
        assert!(!columns.is_empty(), "{table}");
        let mut unneeded = Vec::new();
        for column in &columns {
            owner_sql(
                &pool,
                format!("REVOKE UPDATE ({column}) ON {table} FROM {group}"),
            )
            .await;
            let result = run(&runtime, &ids, (write, KEY_TRUST_A, "ko"), ACK).await;
            owner_sql(
                &pool,
                format!("GRANT UPDATE ({column}) ON {table} TO {group}"),
            )
            .await;
            match result {
                Err(err) if denied(&err) => {}
                Ok(_) => unneeded.push(column.as_str()),
                Err(err) => panic!("{table}.{column} revoked: {write:?}: {err:?}"),
            }
        }
        assert!(
            unneeded.is_empty(),
            "the runtime role holds UPDATE on {table}.{unneeded:?}, which {write:?} does not set"
        );
        // Section 4's list, so a column the write sets but the grants file
        // leaves out is named here too, not only by the write's 42501.
        let mut sorted = columns.clone();
        sorted.sort();
        let mut expected = expected.to_vec();
        expected.sort_unstable();
        assert_eq!(sorted, expected, "{table}");
        // Each write still applies with every column back.
        run(&runtime, &ids, (write, KEY_TRUST_A, "back"), ACK)
            .await
            .unwrap_or_else(|err| panic!("{write:?}: {err:?}"));
    }
    db.drop([pool, runtime]).await;
}

/// `ten_a`'s `trust_admin` naming one of `ten_b`'s objects under `ten_a`
/// gets the same `NotFound` as for an object that does not exist, writing
/// nothing; under `ten_b` it is `Unauthorized`. `ten_b`'s objects are
/// unchanged.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn another_tenants_object_is_not_found() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(31);
    let before = snapshot(&pool).await;
    let svc_b = registry::get_service_identity(&pool, "ten_b", "svc_b")
        .await
        .unwrap();
    let grt_b = registry::get_service_grant(&pool, "ten_b", "grt_b")
        .await
        .unwrap();
    for (tenant, expected) in [("ten_a", "Registry(NotFound)"), ("ten_b", "Unauthorized")] {
        for id in ["svc_b", "svc_none"] {
            let r = request(KEY_TRUST_A, &ids);
            let mut changes = identity_changes(&svc_b);
            changes.name = "taken-over".into();
            let mut tx = pool.begin().await.unwrap();
            refused(
                admin::update_service_identity(&mut tx, &r, tenant, id, 1, &changes).await,
                expected,
            );
            refused(
                admin::disable_service_identity(&mut tx, &r, tenant, id, 1).await,
                expected,
            );
            refused(
                admin::add_service_identity_resource_server(&mut tx, &r, tenant, id, 1, "rs_1")
                    .await,
                expected,
            );
            refused(
                admin::remove_service_identity_resource_server(&mut tx, &r, tenant, id, 1, "rs_2")
                    .await,
                expected,
            );
            tx.commit().await.unwrap();
        }
        for id in ["grt_b", "grt_none"] {
            let r = request(KEY_TRUST_A, &ids);
            for changes in [
                ServiceGrantChanges {
                    status: Status::Enabled,
                    ..grant_changes(&grt_b)
                },
                grant_changes(&grt_b),
            ] {
                let mut tx = pool.begin().await.unwrap();
                refused(
                    admin::update_service_grant(&mut tx, &r, (tenant, id, 1), &changes, ACK).await,
                    expected,
                );
                tx.commit().await.unwrap();
            }
            let mut tx = pool.begin().await.unwrap();
            refused(
                admin::disable_service_grant(&mut tx, &r, tenant, id, 1).await,
                expected,
            );
            refused(
                admin::delete_service_grant(&mut tx, &r, (tenant, id, 1), ACK).await,
                expected,
            );
            tx.commit().await.unwrap();
        }
    }
    // A create in `ten_a` cannot name `ten_b`'s binding, actor or audience:
    // the registry's same-tenant checks refuse it.
    let mut new = grant_create("cross", Status::Enabled);
    new.allowed_binding_ids = strings(&["bnd_b"]);
    let mut tx = pool.begin().await.unwrap();
    let r = request(KEY_TRUST_A, &ids);
    let err = admin::create_service_grant(&mut tx, &r, "ten_a", &new, ACK)
        .await
        .unwrap_err();
    assert!(matches!(err, AdminWriteError::Registry(_)), "{err:?}");
    tx.commit().await.unwrap();
    let mut new = service_create("cross");
    new.resource_server_ids = strings(&["rs_2"]);
    let mut tx = pool.begin().await.unwrap();
    let err = admin::create_service_principal(&mut tx, &r, "ten_a", &new)
        .await
        .unwrap_err();
    assert!(matches!(err, AdminWriteError::Registry(_)), "{err:?}");
    tx.commit().await.unwrap();
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}

/// With `widening_second_approver` off, a widening grant write without
/// `acknowledge_widening` is `WideningNotAcknowledged`, writing nothing
/// and taking no ID. A direct grant write and a service identity write take
/// no acknowledgement: each applies without it.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn a_widening_grant_write_needs_the_acknowledgement() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(41);
    let before = snapshot(&pool).await;
    for write in WRITES.into_iter().filter(|w| w.class() == Class::Widening) {
        refused(
            run(&pool, &ids, (write, KEY_TRUST_A, "n"), false).await,
            "WideningNotAcknowledged",
        );
    }
    assert_eq!(snapshot(&pool).await, before);
    no_id_taken(&ids, 41);
    for write in WRITES.into_iter().filter(|w| w.class() != Class::Widening) {
        let event = run(&pool, &ids, (write, KEY_TRUST_A, "n"), false)
            .await
            .unwrap_or_else(|err| panic!("{write:?}: {err:?}"));
        assert_eq!(event.outcome, "success", "{write:?}");
    }
    db.drop([pool]).await;
}

/// The grant rows of a [`snapshot`]: what a pending request leaves as it
/// was.
fn grant_rows(rows: Vec<String>) -> Vec<String> {
    rows.into_iter()
        .filter(|row| row.starts_with("service_grant"))
        .collect()
}

/// A widening write that went pending: an operation of its kind, of
/// `ten_a`, at the target's revision.
async fn pending(pool: &PgPool, write: Write, result: Result<Gated<AuditEvent>, AdminWriteError>) {
    let pending = match result {
        Ok(Gated::Pending(pending)) => pending,
        other => panic!("{write:?}: expected pending, got {other:?}"),
    };
    let tenant: Option<String> =
        sqlx::query_scalar("SELECT tenant_id FROM administrative_operation WHERE id = $1")
            .bind(&pending.id)
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(
        (
            Some(pending.kind),
            tenant.as_deref(),
            pending.expected_revision
        ),
        (write.kind(), Some("ten_a"), revision(pool, write).await),
        "{write:?}"
    );
}

/// With `widening_second_approver` on and `single_actor_mode` off, every
/// widening grant write without the acknowledgement is
/// `WideningNotAcknowledged`, writing nothing and taking no ID; the delete
/// of an enabled grant is still the `0006` `Guard`. Acknowledged, each goes
/// pending (an operation of its kind in `ten_a`, by either `trust_admin`)
/// and writes no grant row. The direct grant writes and the service
/// identity writes apply with `success`. With `single_actor_mode` on too, a
/// `trust_admin` without instance `security_admin` still goes pending, and
/// one with it applies every widening write with `success_single_actor`
/// (Q4).
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn with_the_gate_on_a_widening_grant_write_goes_pending() {
    let (db, pool) = seeded().await;
    set_policy(&pool, true, false).await;
    let ids = SequentialIds::with_seed(43);
    let before = snapshot(&pool).await;
    let widening: Vec<Write> = WRITES
        .into_iter()
        .filter(|w| w.class() == Class::Widening)
        .collect();
    for &write in &widening {
        for key in [KEY_TRUST_A, KEY_BOTH_A] {
            refused(
                run_gated(&pool, &ids, (write, key, "g"), false).await,
                "WideningNotAcknowledged",
            );
        }
    }
    let r = request(KEY_TRUST_A, &ids);
    let mut tx = pool.begin().await.unwrap();
    refused(
        admin::delete_service_grant(&mut tx, &r, ("ten_a", "grt_1", 1), ACK).await,
        "Registry(Guard)",
    );
    tx.commit().await.unwrap();
    assert_eq!(snapshot(&pool).await, before);
    no_id_taken(&ids, 43);
    for &write in &widening {
        for key in [KEY_TRUST_A, KEY_BOTH_A] {
            let result = run_gated(&pool, &ids, (write, key, "g"), ACK).await;
            pending(&pool, write, result).await;
        }
    }
    assert_eq!(grant_rows(snapshot(&pool).await), grant_rows(before));
    set_policy(&pool, true, true).await;
    for &write in &widening {
        let result = run_gated(&pool, &ids, (write, KEY_TRUST_A, "g"), ACK).await;
        pending(&pool, write, result).await;
    }
    for &write in &widening {
        let event = run(&pool, &ids, (write, KEY_BOTH_A, "s"), ACK)
            .await
            .unwrap_or_else(|err| panic!("{write:?}: {err:?}"));
        assert_eq!(
            (event.action.as_str(), event.outcome.as_str()),
            (write.action(), "success_single_actor"),
            "{write:?}"
        );
        assert_eq!(event.actor, AuditActor::Operator("adm_both_a".into()));
    }
    set_policy(&pool, true, false).await;
    for write in WRITES.into_iter().filter(|w| w.class() != Class::Widening) {
        let event = run(&pool, &ids, (write, KEY_TRUST_A, "g"), ACK)
            .await
            .unwrap_or_else(|err| panic!("{write:?}: {err:?}"));
        assert_eq!(
            (event.action.as_str(), event.outcome.as_str()),
            (write.action(), "success"),
            "{write:?}"
        );
    }
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// Before bootstrap there is no policy row: a widening grant write is
/// `PolicyUnavailable` (D18), writing nothing and taking no ID.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn a_widening_grant_write_needs_the_policy_row() {
    let (db, pool) = seeded_with(false).await;
    let ids = SequentialIds::with_seed(45);
    let before = snapshot(&pool).await;
    for write in WRITES.into_iter().filter(|w| w.class() == Class::Widening) {
        refused(
            run(&pool, &ids, (write, KEY_TRUST_A, "p"), ACK).await,
            "PolicyUnavailable",
        );
    }
    assert_eq!(snapshot(&pool).await, before);
    no_id_taken(&ids, 45);
    db.drop([pool]).await;
}

/// A widening grant write holds the policy row `FOR SHARE` until its
/// transaction ends, so a toggle waits for it; a direct grant write and a
/// service identity write take no policy row.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn a_widening_grant_write_holds_the_policy_row() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(47);
    for write in WRITES {
        let expected = revision(&pool, write).await;
        let mut tx = pool.begin().await.unwrap();
        call(
            &mut tx,
            &pool,
            &ids,
            (write, KEY_TRUST_A, "ten_a", "h"),
            expected,
            ACK,
        )
        .await
        .unwrap_or_else(|err| panic!("{write:?}: {err:?}"));
        let mut toggle = pool.begin().await.unwrap();
        sqlx::query("SET LOCAL lock_timeout = '200ms'")
            .execute(&mut *toggle)
            .await
            .unwrap();
        let result = sqlx::query(
            "UPDATE instance_security_policy SET widening_second_approver = true, \
             revision = revision + 1",
        )
        .execute(&mut *toggle)
        .await;
        match (write.class() == Class::Widening, result) {
            (true, Err(err)) => assert!(format!("{err:?}").contains("55P03"), "{err:?}"),
            (false, Ok(done)) => assert_eq!(done.rows_affected(), 1),
            (_, other) => panic!("{write:?}: {other:?}"),
        }
        toggle.rollback().await.unwrap();
        // Commit, so the next write finds the state it expects.
        tx.commit().await.unwrap();
    }
    db.drop([pool]).await;
}

/// In a disabled tenant every write that is not disable-only is
/// `TenantDisabled` and writes nothing (lead decision, 2026-11-24): a
/// service create, an identity rename, an audience addition, a grant
/// create (a dormant impersonation one too), a grant update that is not
/// disable-only and a delete. A disable-only update, a disable and an
/// audience removal apply. Gate off, acknowledged.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn a_disabled_tenant_takes_only_disable_only_writes() {
    let (db, pool) = seeded().await;
    set_tenant(&pool, "ten_a", Status::Disabled).await;
    let ids = SequentialIds::with_seed(51);
    let before = snapshot(&pool).await;
    let narrowing = |write: Write| {
        matches!(
            write,
            Write::DisableOnlyIdentity
                | Write::DisableIdentity
                | Write::RemoveAudience
                | Write::DisableOnlyGrant
                | Write::DisableGrant
        )
    };
    for write in WRITES.into_iter().filter(|w| !narrowing(*w)) {
        refused(
            run(&pool, &ids, (write, KEY_TRUST_A, "d"), ACK).await,
            "TenantDisabled",
        );
    }
    assert_eq!(snapshot(&pool).await, before);
    no_id_taken(&ids, 51);
    for write in WRITES.into_iter().filter(|w| narrowing(*w)) {
        let event = run(&pool, &ids, (write, KEY_TRUST_A, "d"), ACK)
            .await
            .unwrap_or_else(|err| panic!("{write:?}: {err:?}"));
        assert_eq!(event.action, write.action(), "{write:?}");
    }
    // A status-only enable is not disable-only either, for an identity as
    // for a grant (`EnableGrant` above).
    let svc = identity(&pool, "svc_1").await;
    assert_eq!(svc.status, Status::Disabled);
    let enable = ServiceIdentityChanges {
        status: Status::Enabled,
        ..identity_changes(&svc)
    };
    let before = snapshot(&pool).await;
    let mut tx = pool.begin().await.unwrap();
    let r = request(KEY_TRUST_A, &ids);
    refused(
        admin::update_service_identity(&mut tx, &r, "ten_a", "svc_1", svc.revision, &enable).await,
        "TenantDisabled",
    );
    tx.commit().await.unwrap();
    assert_eq!(snapshot(&pool).await, before);
    // A tenant that does not exist is `NotFound`, not `TenantDisabled`; the
    // authorization comes first, so only an operator of that tenant gets
    // that far, and none has one.
    let mut tx = pool.begin().await.unwrap();
    let r = request(KEY_TRUST_A, &ids);
    refused(
        admin::create_service_principal(&mut tx, &r, "ten_none", &service_create("x")).await,
        "Unauthorized",
    );
    tx.commit().await.unwrap();
    db.drop([pool]).await;
}

/// A write at another revision is `StaleRevision` and writes nothing; a
/// replayed write (the same call again after it applied) is
/// `StaleRevision` too, and a replayed delete `NotFound`.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn a_stale_or_replayed_write_is_refused() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(53);
    for write in WRITES.into_iter().filter(|w| w.target().is_some()) {
        let current = revision(&pool, write).await;
        let before = snapshot(&pool).await;
        for expected in [current - 1, current + 1] {
            let mut tx = pool.begin().await.unwrap();
            refused(
                call(
                    &mut tx,
                    &pool,
                    &ids,
                    (write, KEY_TRUST_A, "ten_a", "r"),
                    expected,
                    ACK,
                )
                .await,
                "Registry(StaleRevision)",
            );
            tx.commit().await.unwrap();
        }
        assert_eq!(snapshot(&pool).await, before, "{write:?}");
    }
    // Replays, each at the revision its first call used.
    for write in [
        Write::UpdateIdentity,
        Write::AddAudience,
        Write::UpdateGrant,
        Write::DisableGrant,
        Write::DeleteGrant,
    ] {
        let expected = revision(&pool, write).await;
        let mut tx = pool.begin().await.unwrap();
        let args = (write, KEY_TRUST_A, "ten_a", "replay");
        call(&mut tx, &pool, &ids, args, expected, ACK)
            .await
            .unwrap_or_else(|err| panic!("{write:?}: {err:?}"));
        tx.commit().await.unwrap();
        let before = snapshot(&pool).await;
        let mut tx = pool.begin().await.unwrap();
        let replay = call(&mut tx, &pool, &ids, args, expected, ACK).await;
        tx.commit().await.unwrap();
        let expected_err = match write {
            Write::DeleteGrant => "Registry(NotFound)",
            _ => "Registry(StaleRevision)",
        };
        refused(replay, expected_err);
        assert_eq!(snapshot(&pool).await, before, "{write:?}");
    }
    db.drop([pool]).await;
}

/// An impersonation grant is never updated (`0009`) nor deleted (`0006`),
/// an enabled grant is not deleted, and a grant create needs a binding:
/// each is the registry's `Guard`, writing nothing and taking no ID. The
/// update, disable and delete guards are checked on the stored row before
/// the gate, so they hold with the gate on or off. The empty-binding check
/// of a create comes after the gate's policy read and the tenant check, but
/// before any ID or the pending branch, so it holds with the gate on or off
/// too, a dormant create (never gated) included. An enabled impersonation
/// input, or one that does not require reapproval, is not dormant, and no
/// approve could insert it: the `0004` check's refusal before the gate,
/// with the gate on or off.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn the_grant_guards_refuse_before_the_gate() {
    let (db, pool) = seeded().await;
    let imp = grant(&pool, "grt_imp").await;
    let ids = SequentialIds::with_seed(55);
    let r = request(KEY_TRUST_A, &ids);
    for gate in [true, false] {
        set_policy(&pool, gate, false).await;
        let before = snapshot(&pool).await;
        let mut tx = pool.begin().await.unwrap();
        for changes in [
            grant_changes(&imp),
            ServiceGrantChanges {
                status: Status::Enabled,
                ..grant_changes(&imp)
            },
            ServiceGrantChanges {
                name: "renamed".into(),
                ..grant_changes(&imp)
            },
        ] {
            refused(
                admin::update_service_grant(&mut tx, &r, ("ten_a", "grt_imp", 1), &changes, ACK)
                    .await,
                "Registry(Guard)",
            );
        }
        refused(
            admin::disable_service_grant(&mut tx, &r, "ten_a", "grt_imp", 1).await,
            "Registry(Guard)",
        );
        for id in ["grt_imp", "grt_1"] {
            refused(
                admin::delete_service_grant(&mut tx, &r, ("ten_a", id, 1), ACK).await,
                "Registry(Guard)",
            );
        }
        let mut new = grant_create("empty", Status::Enabled);
        new.allowed_binding_ids.clear();
        refused(
            admin::create_service_grant(&mut tx, &r, "ten_a", &new, ACK).await,
            "Registry(Guard)",
        );
        let mut new = dormant_create("empty-dormant");
        new.allowed_binding_ids.clear();
        refused(
            admin::create_service_grant(&mut tx, &r, "ten_a", &new, ACK).await,
            "Registry(Guard)",
        );
        tx.commit().await.unwrap();
        assert_eq!(snapshot(&pool).await, before, "gate {gate}");
    }
    // An enabled impersonation create is not dormant, nor is one without
    // `requires_reapproval`; no approve could insert either (the `0004`
    // checks), so each is refused before the gate with the check's name,
    // with the gate on as with it off: nothing is queued, no ID is taken.
    let enabled_imp = GrantCreate {
        status: Status::Enabled,
        ..dormant_create("live-imp")
    };
    let not_dormant = GrantCreate {
        activation_state: ActivationState::NotRequired,
        ..dormant_create("nr-imp")
    };
    for gate in [true, false] {
        set_policy(&pool, gate, false).await;
        let before = snapshot(&pool).await;
        for (new, constraint) in [
            (&enabled_imp, "service_grant_impersonation_disabled_check"),
            (&not_dormant, "service_grant_activation_mode_check"),
        ] {
            let mut tx = pool.begin().await.unwrap();
            refused(
                admin::create_service_grant(&mut tx, &r, "ten_a", new, ACK).await,
                &format!("Registry(Invariant {{ kind: Check, constraint: Some({constraint:?}) }})"),
            );
            tx.commit().await.unwrap();
        }
        assert_eq!(snapshot(&pool).await, before, "gate {gate}");
    }
    no_id_taken(&ids, 55);
    db.drop([pool]).await;
}

/// A disabled grant that a `0017` policy snapshot names is disable-only:
/// its delete, applied or gated, is refused at the request (409 `conflict`
/// over HTTP) once the acknowledgement and the tenant are checked, writing
/// nothing; the grant and its lists stay.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn a_grant_a_policy_snapshot_names_is_not_deleted() {
    let (db, pool) = seeded().await;
    set_policy(&pool, false, false).await;
    let ids = SequentialIds::with_seed(56);
    let r = request(KEY_TRUST_A, &ids);
    let mut tx = pool.begin().await.unwrap();
    sqlx::query(
        "INSERT INTO policy_revision (id, tenant_id, profile, resource_server_id, \
         dependency_revisions, selected_binding_id, grant_id, effective_scopes, \
         effective_constraints, snapshot_digest) VALUES ('pr_1', 'ten_a', 'wif', 'rs_1', \
         '[{\"kind\": \"service_grant\", \"id\": \"grt_off\", \"revision\": 1}]', \
         'bnd_1', 'grt_off', '[\"read\"]', '{}', decode(repeat('01', 32), 'hex'))",
    )
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    // The acknowledgement and the tenant are checked before the snapshot.
    for (tenant, acknowledged, refusal) in [
        (Status::Enabled, false, "WideningNotAcknowledged"),
        (Status::Disabled, ACK, "TenantDisabled"),
    ] {
        set_tenant(&pool, "ten_a", tenant).await;
        let before = snapshot(&pool).await;
        let mut tx = pool.begin().await.unwrap();
        refused(
            admin::delete_service_grant(&mut tx, &r, ("ten_a", "grt_off", 1), acknowledged).await,
            refusal,
        );
        tx.commit().await.unwrap();
        assert_eq!(snapshot(&pool).await, before, "{refusal}");
    }
    set_tenant(&pool, "ten_a", Status::Enabled).await;
    // Applied directly or gated, refused at the request: nothing is written
    // or queued, so the transaction commits.
    for gated in [false, true] {
        set_policy(&pool, gated, false).await;
        let before = snapshot(&pool).await;
        let mut tx = pool.begin().await.unwrap();
        refused(
            admin::delete_service_grant(&mut tx, &r, ("ten_a", "grt_off", 1), ACK).await,
            "Registry(Guard)",
        );
        tx.commit().await.unwrap();
        assert_eq!(snapshot(&pool).await, before, "gated: {gated}");
        assert_eq!(grant(&pool, "grt_off").await.status, Status::Disabled);
    }
    db.drop([pool]).await;
}

/// A disable-only grant update compares the stored columns as the
/// registry stores them: a `valid_until` with sub-microsecond digits that
/// floor to the stored value and a constraint `1.0` for a stored `1` (a
/// grant stored before the constraint value check) are the same, so the
/// update applies directly with the gate on; a
/// `valid_until` a microsecond later, another `max_ttl`, other default
/// scopes, scopes, constraints or name make it widening: it goes pending,
/// its plan's `changed` naming that member and the status, and writes no
/// grant row. Another activation state is widening too, but one the stored
/// mode cannot take: refused before the gate, nothing queued.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn a_disable_only_grant_update_compares_as_stored() {
    let (db, pool) = seeded().await;
    set_policy(&pool, true, false).await;
    let ids = SequentialIds::with_seed(57);
    let r = request(KEY_TRUST_A, &ids);
    let stored = grant(&pool, "grt_1").await;
    let disable = ServiceGrantChanges {
        status: Status::Disabled,
        ..grant_changes(&stored)
    };
    let later = stored.valid_until.unwrap() + Duration::from_micros(1);
    let widening = [
        (
            ServiceGrantChanges {
                valid_until: Some(later),
                ..disable.clone()
            },
            "valid_until",
        ),
        (
            ServiceGrantChanges {
                valid_until: None,
                ..disable.clone()
            },
            "valid_until",
        ),
        (
            ServiceGrantChanges {
                max_ttl: 299,
                ..disable.clone()
            },
            "max_ttl",
        ),
        (
            ServiceGrantChanges {
                default_scopes: None,
                ..disable.clone()
            },
            "default_scopes",
        ),
        (
            ServiceGrantChanges {
                scopes: strings(&["read", "deploy:write"]),
                ..disable.clone()
            },
            "scopes",
        ),
        (
            ServiceGrantChanges {
                resource_constraints: object(json!({"version": ["2"]})),
                ..disable.clone()
            },
            "resource_constraints",
        ),
        (
            ServiceGrantChanges {
                name: "other".into(),
                ..disable.clone()
            },
            "name",
        ),
    ];
    let before = snapshot(&pool).await;
    // Another activation state is widening too, but one the stored mode
    // cannot take (`0004`): refused before the gate, nothing queued.
    let reapproval = ServiceGrantChanges {
        activation_state: ActivationState::RequiresReapproval,
        ..disable.clone()
    };
    let mut tx = pool.begin().await.unwrap();
    refused(
        admin::update_service_grant(&mut tx, &r, ("ten_a", "grt_1", 1), &reapproval, ACK).await,
        "Registry(Invariant { kind: Check, constraint: Some(\"service_grant_activation_mode_check\") })",
    );
    tx.commit().await.unwrap();
    assert_eq!(snapshot(&pool).await, before);
    for (changes, member) in &widening {
        let mut tx = pool.begin().await.unwrap();
        let result =
            admin::update_service_grant(&mut tx, &r, ("ten_a", "grt_1", 1), changes, ACK).await;
        tx.commit().await.unwrap();
        let Ok(Gated::Pending(operation)) = result else {
            panic!("{member}: expected pending, got {result:?}");
        };
        // The plan's `changed`: the member and the status, sorted
        // byte-wise.
        let changed: Value = sqlx::query_scalar(
            "SELECT immutable_plan -> 'changed' FROM administrative_operation WHERE id = $1",
        )
        .bind(&operation.id)
        .fetch_one(&pool)
        .await
        .unwrap();
        let mut expected = vec![*member, "status"];
        expected.sort_unstable();
        assert_eq!(changed, json!(expected), "{member}");
    }
    assert_eq!(grant_rows(snapshot(&pool).await), grant_rows(before));
    // The constraint `1` is stored before the constraint value check (the
    // registry's writer does not check it), at revision 2: no write here
    // takes a number.
    let stored = registry::test_support::update_service_grant(
        &pool,
        "ten_a",
        "grt_1",
        1,
        &ServiceGrantChanges {
            resource_constraints: object(json!({"version": 1})),
            ..grant_changes(&stored)
        },
    )
    .await
    .unwrap();
    let same = ServiceGrantChanges {
        valid_until: Some(stored.valid_until.unwrap() + Duration::from_nanos(999)),
        resource_constraints: object(json!({"version": 1.0})),
        ..disable
    };
    let mut tx = pool.begin().await.unwrap();
    let Gated::Applied(done) =
        admin::update_service_grant(&mut tx, &r, ("ten_a", "grt_1", 2), &same, false)
            .await
            .unwrap()
    else {
        panic!("a disable-only update applies directly");
    };
    tx.commit().await.unwrap();
    assert_eq!(
        (done.event.action.as_str(), done.event.outcome.as_str()),
        ("service_grant.disable", "success")
    );
    assert_eq!(done.row.valid_until, stored.valid_until);
    db.drop([pool]).await;
}

/// The refusal of a constraint value that is not a list of strings.
const NOT_STRING_LISTS: &str = "Registry(Invariant { kind: Check, constraint: None })";

/// Constraints with a member that is not a list of strings.
fn not_string_lists() -> [Value; 6] {
    [
        json!({"version": 1}),
        json!({"version": "1"}),
        json!({"version": null}),
        json!({"version": {}}),
        json!({"version": ["1"], "env": [1]}),
        json!({"env": [["prod"]]}),
    ]
}

/// A service identity's `max_resource_constraints` or a grant's
/// `resource_constraints` with a member that is not a list of strings is
/// refused by the create and the update, `Invariant { kind: Check }` with
/// no constraint: a service identity's update whatever its status, a
/// grant's create enabled, disabled or dormant and its update an enable, a
/// rename or a disable that also changes the constraints, with the gate off
/// and on, acknowledged or not. Nothing is written or queued and no ID is
/// taken.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn a_constraint_value_not_a_list_of_strings_is_refused() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(58);
    let r = request(KEY_TRUST_A, &ids);
    let svc_1 = identity(&pool, "svc_1").await;
    let grt_1 = grant(&pool, "grt_1").await;
    let grt_off2 = grant(&pool, "grt_off2").await;
    for gate in [false, true] {
        set_policy(&pool, gate, false).await;
        let before = snapshot(&pool).await;
        for value in not_string_lists() {
            let constraints = object(value.clone());
            let mut tx = pool.begin().await.unwrap();
            let new = ServiceCreate {
                max_resource_constraints: constraints.clone(),
                ..service_create("bad")
            };
            refused(
                admin::create_service_principal(&mut tx, &r, "ten_a", &new).await,
                NOT_STRING_LISTS,
            );
            for status in [Status::Enabled, Status::Disabled] {
                let changes = ServiceIdentityChanges {
                    max_resource_constraints: constraints.clone(),
                    status,
                    ..identity_changes(&svc_1)
                };
                refused(
                    admin::update_service_identity(&mut tx, &r, "ten_a", "svc_1", 1, &changes)
                        .await,
                    NOT_STRING_LISTS,
                );
            }
            for acknowledge in [true, false] {
                for new in [
                    grant_create("bad", Status::Enabled),
                    grant_create("bad", Status::Disabled),
                    dormant_create("bad"),
                ] {
                    let new = GrantCreate {
                        resource_constraints: constraints.clone(),
                        ..new
                    };
                    refused(
                        admin::create_service_grant(&mut tx, &r, "ten_a", &new, acknowledge).await,
                        NOT_STRING_LISTS,
                    );
                }
                for (target, row, status, name) in [
                    ("grt_1", &grt_1, Status::Enabled, "grant-grt_1"),
                    ("grt_1", &grt_1, Status::Enabled, "renamed"),
                    ("grt_1", &grt_1, Status::Disabled, "grant-grt_1"),
                    ("grt_off2", &grt_off2, Status::Enabled, "grant-grt_off2"),
                ] {
                    let changes = ServiceGrantChanges {
                        name: name.into(),
                        resource_constraints: constraints.clone(),
                        status,
                        ..grant_changes(row)
                    };
                    refused(
                        admin::update_service_grant(
                            &mut tx,
                            &r,
                            ("ten_a", target, 1),
                            &changes,
                            acknowledge,
                        )
                        .await,
                        NOT_STRING_LISTS,
                    );
                }
            }
            tx.commit().await.unwrap();
            assert_eq!(snapshot(&pool).await, before, "{value}");
        }
    }
    no_id_taken(&ids, 58);
    db.drop([pool]).await;
}

/// A service identity or a grant stored with a constraint value that is
/// not a list of strings (before the check; seeded through the registry's
/// writers, which do not check it) can always be disabled: by the short
/// disable and by an update that changes only the status, to `disabled`,
/// each keeping the stored value, with the gate on for the grant. Any other
/// update of it, an enable or a rename, is refused and writes nothing;
/// an update that also gives lists of strings repairs it.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn a_stored_constraint_value_not_a_list_of_strings_can_be_disabled_and_repaired() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(59);
    let r = request(KEY_TRUST_A, &ids);
    let stored_value = object(json!({"version": 1, "env": "prod"}));
    let repaired = object(json!({"version": ["1"], "env": ["prod"]}));

    // The service identity `svc_1`, at revision 2.
    let svc_1 = registry::test_support::update_service_identity(
        &pool,
        "ten_a",
        "svc_1",
        1,
        &ServiceIdentityChanges {
            max_resource_constraints: stored_value.clone(),
            ..identity_changes(&identity(&pool, "svc_1").await)
        },
    )
    .await
    .unwrap();
    assert_eq!(svc_1.revision, 2);
    let before = snapshot(&pool).await;
    let mut tx = pool.begin().await.unwrap();
    for changes in [
        ServiceIdentityChanges {
            name: "renamed".into(),
            ..identity_changes(&svc_1)
        },
        ServiceIdentityChanges {
            max_scopes: vec![],
            ..identity_changes(&svc_1)
        },
    ] {
        refused(
            admin::update_service_identity(&mut tx, &r, "ten_a", "svc_1", 2, &changes).await,
            NOT_STRING_LISTS,
        );
    }
    tx.commit().await.unwrap();
    assert_eq!(snapshot(&pool).await, before);
    let mut tx = pool.begin().await.unwrap();
    let disable = ServiceIdentityChanges {
        status: Status::Disabled,
        ..identity_changes(&svc_1)
    };
    let done = admin::update_service_identity(&mut tx, &r, "ten_a", "svc_1", 2, &disable)
        .await
        .unwrap();
    assert_eq!(done.event.action, "service_identity.disable");
    let done = admin::disable_service_identity(&mut tx, &r, "ten_a", "svc_1", 3)
        .await
        .unwrap();
    assert_eq!(done.event.action, "service_identity.disable");
    tx.commit().await.unwrap();
    let disabled = identity(&pool, "svc_1").await;
    assert_eq!(
        (
            disabled.status,
            &disabled.max_resource_constraints,
            disabled.revision
        ),
        (Status::Disabled, &stored_value, 4)
    );
    let before = snapshot(&pool).await;
    let mut tx = pool.begin().await.unwrap();
    for changes in [
        ServiceIdentityChanges {
            status: Status::Enabled,
            ..identity_changes(&disabled)
        },
        ServiceIdentityChanges {
            name: "renamed".into(),
            ..identity_changes(&disabled)
        },
    ] {
        refused(
            admin::update_service_identity(&mut tx, &r, "ten_a", "svc_1", 4, &changes).await,
            NOT_STRING_LISTS,
        );
    }
    tx.commit().await.unwrap();
    assert_eq!(snapshot(&pool).await, before);
    let mut tx = pool.begin().await.unwrap();
    let repair = ServiceIdentityChanges {
        status: Status::Enabled,
        max_resource_constraints: repaired.clone(),
        ..identity_changes(&disabled)
    };
    let done = admin::update_service_identity(&mut tx, &r, "ten_a", "svc_1", 4, &repair)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
        (
            done.row.status,
            &done.row.max_resource_constraints,
            done.row.revision
        ),
        (Status::Enabled, &repaired, 5)
    );

    // The grant `grt_1`, at revision 2, with the gate on.
    set_policy(&pool, true, false).await;
    let grt_1 = registry::test_support::update_service_grant(
        &pool,
        "ten_a",
        "grt_1",
        1,
        &ServiceGrantChanges {
            resource_constraints: stored_value.clone(),
            ..grant_changes(&grant(&pool, "grt_1").await)
        },
    )
    .await
    .unwrap();
    assert_eq!(grt_1.revision, 2);
    let before = snapshot(&pool).await;
    let mut tx = pool.begin().await.unwrap();
    let rename = ServiceGrantChanges {
        name: "renamed".into(),
        ..grant_changes(&grt_1)
    };
    refused(
        admin::update_service_grant(&mut tx, &r, ("ten_a", "grt_1", 2), &rename, ACK).await,
        NOT_STRING_LISTS,
    );
    tx.commit().await.unwrap();
    assert_eq!(snapshot(&pool).await, before);
    let mut tx = pool.begin().await.unwrap();
    let disable = ServiceGrantChanges {
        status: Status::Disabled,
        ..grant_changes(&grt_1)
    };
    let Gated::Applied(done) =
        admin::update_service_grant(&mut tx, &r, ("ten_a", "grt_1", 2), &disable, false)
            .await
            .unwrap()
    else {
        panic!("a disable-only update applies directly");
    };
    assert_eq!(
        (done.event.action.as_str(), done.event.outcome.as_str()),
        ("service_grant.disable", "success")
    );
    let done = admin::disable_service_grant(&mut tx, &r, "ten_a", "grt_1", 3)
        .await
        .unwrap();
    assert_eq!(done.event.action, "service_grant.disable");
    tx.commit().await.unwrap();
    let disabled = grant(&pool, "grt_1").await;
    assert_eq!(
        (
            disabled.status,
            &disabled.resource_constraints,
            disabled.revision
        ),
        (Status::Disabled, &stored_value, 4)
    );
    let before = snapshot(&pool).await;
    let mut tx = pool.begin().await.unwrap();
    for acknowledge in [true, false] {
        for changes in [
            ServiceGrantChanges {
                status: Status::Enabled,
                ..grant_changes(&disabled)
            },
            ServiceGrantChanges {
                name: "renamed".into(),
                ..grant_changes(&disabled)
            },
        ] {
            refused(
                admin::update_service_grant(
                    &mut tx,
                    &r,
                    ("ten_a", "grt_1", 4),
                    &changes,
                    acknowledge,
                )
                .await,
                NOT_STRING_LISTS,
            );
        }
    }
    tx.commit().await.unwrap();
    assert_eq!(snapshot(&pool).await, before);
    set_policy(&pool, false, false).await;
    let mut tx = pool.begin().await.unwrap();
    let repair = ServiceGrantChanges {
        status: Status::Enabled,
        resource_constraints: repaired.clone(),
        ..grant_changes(&disabled)
    };
    let Gated::Applied(done) =
        admin::update_service_grant(&mut tx, &r, ("ten_a", "grt_1", 4), &repair, ACK)
            .await
            .unwrap()
    else {
        panic!("with the gate off an update applies");
    };
    tx.commit().await.unwrap();
    assert_eq!(
        (
            done.row.status,
            &done.row.resource_constraints,
            done.row.revision
        ),
        (Status::Enabled, &repaired, 5)
    );
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// A generator that gives no ID, at any of the write's calls, is
/// `Id(...)`, and the savepoint takes back every row written before it.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn a_failing_generator_leaves_nothing() {
    let (db, pool) = seeded().await;
    let shared = SequentialIds::with_seed(7);
    for write in WRITES {
        let calls = write.ids().len();
        let before = snapshot(&pool).await;
        for fail_at in 1..=calls {
            for error in [IdError::SourceFailed, IdError::Exhausted] {
                let ids = FailingIds::new(&shared, fail_at, error);
                refused(
                    run(&pool, &ids, (write, KEY_TRUST_A, "f"), ACK).await,
                    &format!("Id({error:?})"),
                );
                assert_eq!(ids.calls(), fail_at, "{write:?}");
                assert_eq!(snapshot(&pool).await, before, "{write:?} at {fail_at}");
            }
        }
        let ids = FailingIds::new(&shared, usize::MAX, IdError::SourceFailed);
        run(&pool, &ids, (write, KEY_TRUST_A, "f"), ACK)
            .await
            .unwrap_or_else(|err| panic!("{write:?}: {err:?}"));
        assert_eq!(ids.calls(), calls, "{write:?}");
    }
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The audit append failing after the write (the chain head locked by
/// another transaction past a `lock_timeout`) rolls the write back with the
/// savepoint, releases every lock the write took in it (the operator rows,
/// the tenant row, the policy row, the target), and leaves the caller's
/// transaction usable.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn a_failed_write_rolls_back_and_releases_its_locks() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::new();
    let before = snapshot(&pool).await;
    for write in WRITES {
        let expected = revision(&pool, write).await;
        let mut holder = pool.begin().await.unwrap();
        sqlx::query("SELECT 1 FROM audit_chain_head FOR UPDATE")
            .execute(&mut *holder)
            .await
            .unwrap();
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("SET LOCAL lock_timeout = '200ms'")
            .execute(&mut *tx)
            .await
            .unwrap();
        let args = (write, KEY_TRUST_A, "ten_a", "l");
        let err = call(&mut tx, &pool, &ids, args, expected, ACK)
            .await
            .unwrap_err();
        assert!(
            matches!(err, AdminWriteError::Registry(RegistryError::Other(_))),
            "{write:?}: {err:?}"
        );
        assert!(format!("{err:?}").contains("55P03"), "{write:?}: {err:?}");
        // With `tx` still open, nothing of the write holds a lock.
        let mut other = pool.begin().await.unwrap();
        sqlx::query("SET LOCAL lock_timeout = '200ms'")
            .execute(&mut *other)
            .await
            .unwrap();
        for statement in [
            "SELECT 1 FROM instance_security_policy FOR UPDATE",
            "SELECT 1 FROM tenant WHERE id = 'ten_a' FOR UPDATE",
            "SELECT 1 FROM admin_identity WHERE id = 'adm_trust_a' FOR UPDATE",
            "SELECT 1 FROM admin_credential WHERE id = 'crd_adm_trust_a' FOR UPDATE",
            "SELECT 1 FROM admin_role_binding WHERE admin_id = 'adm_trust_a' FOR UPDATE",
            "SELECT 1 FROM principal WHERE id IN ('wld_1', 'svc_1') FOR UPDATE",
            "SELECT 1 FROM principal_binding WHERE id = 'bnd_1' FOR UPDATE",
            "SELECT 1 FROM resource_server WHERE id IN ('rs_1', 'rs_3') FOR UPDATE",
            "SELECT 1 FROM audience_tenant_assignment WHERE tenant_id = 'ten_a' FOR UPDATE",
            "SELECT 1 FROM service_identity WHERE id = 'svc_1' FOR UPDATE",
            "SELECT 1 FROM service_grant WHERE tenant_id = 'ten_a' FOR UPDATE",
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
    // The transaction stays usable after such an error: the write then
    // applies in it.
    let mut holder = pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM audit_chain_head FOR UPDATE")
        .execute(&mut *holder)
        .await
        .unwrap();
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL lock_timeout = '200ms'")
        .execute(&mut *tx)
        .await
        .unwrap();
    let args = (Write::DeleteGrant, KEY_TRUST_A, "ten_a", "l");
    call(&mut tx, &pool, &ids, args, 1, ACK).await.unwrap_err();
    holder.rollback().await.unwrap();
    call(&mut tx, &pool, &ids, args, 1, ACK).await.unwrap();
    tx.commit().await.unwrap();
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// A successful write holds its authorization and the tenant row until its
/// transaction ends: a revocation of the requester's credential and a
/// tenant status change wait for it.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn a_write_holds_its_locks_until_the_transaction_ends() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::new();
    for write in WRITES {
        let expected = revision(&pool, write).await;
        let mut tx = pool.begin().await.unwrap();
        let args = (write, KEY_TRUST_A, "ten_a", "k");
        call(&mut tx, &pool, &ids, args, expected, ACK)
            .await
            .unwrap_or_else(|err| panic!("{write:?}: {err:?}"));
        let mut other = pool.acquire().await.unwrap();
        let mut revoke = Connection::begin(&mut *other).await.unwrap();
        sqlx::query("SET LOCAL lock_timeout = '200ms'")
            .execute(&mut *revoke)
            .await
            .unwrap();
        let err =
            registry::test_support::revoke_admin_credential(&mut *revoke, "crd_adm_trust_a", at(9))
                .await
                .unwrap_err();
        assert!(format!("{err:?}").contains("55P03"), "{write:?}: {err:?}");
        revoke.rollback().await.unwrap();
        let mut tenant = pool.begin().await.unwrap();
        sqlx::query("SET LOCAL lock_timeout = '200ms'")
            .execute(&mut *tenant)
            .await
            .unwrap();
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

/// Every write runs only under `READ COMMITTED`.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn writes_run_only_at_read_committed() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(59);
    let before = snapshot(&pool).await;
    for level in ["REPEATABLE READ", "SERIALIZABLE"] {
        for write in WRITES {
            let expected = revision(&pool, write).await;
            let mut tx = pool.begin().await.unwrap();
            sqlx::query(AssertSqlSafe(format!(
                "SET TRANSACTION ISOLATION LEVEL {level}"
            )))
            .execute(&mut *tx)
            .await
            .unwrap();
            let args = (write, KEY_TRUST_A, "ten_a", "i");
            refused(
                call(&mut tx, &pool, &ids, args, expected, ACK).await,
                "UnsupportedIsolation",
            );
            tx.commit().await.unwrap();
        }
    }
    assert_eq!(snapshot(&pool).await, before);
    no_id_taken(&ids, 59);
    db.drop([pool]).await;
}

/// No error's `Display` or `Debug` quotes a key, a tenant, an object ID, a
/// name of the request or a generated ID.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn errors_omit_ids_keys_and_names() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(0x5ec7);
    let generated = SequentialIds::with_seed(0x5ec7);
    let mut errors = Vec::new();
    let mut collect = |result: Result<(), AdminWriteError>| {
        if let Err(err) = result {
            errors.push(err);
        }
    };
    for write in WRITES {
        collect(
            run(&pool, &ids, (write, "key-marker-7f3a", "marker-7f3a"), ACK)
                .await
                .map(drop),
        );
        collect(
            run(&pool, &ids, (write, KEY_TRUST_A, "marker-7f3a"), false)
                .await
                .map(drop),
        );
    }
    set_tenant(&pool, "ten_a", Status::Disabled).await;
    for write in WRITES {
        collect(
            run(&pool, &ids, (write, KEY_TRUST_A, "marker-7f3a"), ACK)
                .await
                .map(drop),
        );
    }
    set_tenant(&pool, "ten_a", Status::Enabled).await;
    set_policy(&pool, true, false).await;
    for write in WRITES {
        collect(
            run_gated(&pool, &ids, (write, KEY_TRUST_A, "marker-7f3a"), ACK)
                .await
                .map(drop),
        );
    }
    set_policy(&pool, false, false).await;
    let r = request(KEY_TRUST_A, &ids);
    let mut tx = pool.begin().await.unwrap();
    collect(
        admin::delete_service_grant(&mut tx, &r, ("ten_a", "grt-marker-7f3a", 1), ACK)
            .await
            .map(drop),
    );
    collect(
        admin::delete_service_grant(&mut tx, &r, ("ten_a", "grt_imp", 1), ACK)
            .await
            .map(drop),
    );
    collect(
        admin::create_service_principal(&mut tx, &r, "ten_a", &service_create("service-svc_1"))
            .await
            .map(drop),
    );
    collect(
        admin::create_service_grant(
            &mut tx,
            &r,
            "ten_a",
            &grant_create("grant-grt_1", Status::Enabled),
            ACK,
        )
        .await
        .map(drop),
    );
    tx.commit().await.unwrap();
    for (n, failing) in [(1, IdError::SourceFailed), (2, IdError::Exhausted)] {
        let shared = SequentialIds::with_seed(0x5ec8);
        let ids = FailingIds::new(&shared, n, failing);
        collect(
            run(
                &pool,
                &ids,
                (Write::CreateGrant, KEY_TRUST_A, "marker-7f3a"),
                ACK,
            )
            .await
            .map(drop),
        );
    }
    let variants: Vec<String> = errors.iter().map(|err| format!("{err:?}")).collect();
    for expected in [
        "Unauthorized",
        "WideningNotAcknowledged",
        "TenantDisabled",
        "Registry(NotFound)",
        "Registry(Guard)",
        "Id(SourceFailed)",
    ] {
        assert!(
            variants.iter().any(|v| v == expected),
            "{expected}: {variants:?}"
        );
    }
    let mut secrets: Vec<String> = [
        "marker-7f3a",
        "7f3a",
        KEY_TRUST_A,
        "ten_a",
        "svc_1",
        "grt_",
        "wld_1",
        "bnd_1",
        "rs_1",
        "adm_",
        "crd_",
    ]
    .into_iter()
    .map(Into::into)
    .collect();
    for kind in [
        IdKind::ServicePrincipal,
        IdKind::ServiceGrant,
        IdKind::AuditEvent,
    ] {
        for _ in 0..64 {
            secrets.push(generated.new_id(kind).unwrap());
        }
    }
    for err in &errors {
        for text in [format!("{err}"), format!("{err:?}")] {
            for secret in &secrets {
                assert!(
                    !text.contains(secret.as_str()),
                    "{text:?} contains {secret:?}"
                );
            }
        }
    }
    db.drop([pool]).await;
}

/// The registry's delete on its own (the write `crate::admin` calls after
/// its own checks): another tenant's grant is `NotFound`, another revision
/// `StaleRevision`, an enabled grant and an impersonation grant the `0006`
/// `Guard`, each deleting nothing; a disabled direct grant goes with its
/// binding and audience rows, in one statement, and the commit-time
/// binding check passes.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn the_registry_delete_checks_tenant_revision_and_guard() {
    let (db, pool) = seeded().await;
    let before = snapshot(&pool).await;
    for (tenant, id, revision, expected) in [
        ("ten_b", "grt_off", 1, "NotFound"),
        ("ten_a", "grt_b", 1, "NotFound"),
        ("ten_a", "grt_none", 1, "NotFound"),
        ("ten_a", "grt_off", 2, "StaleRevision"),
        ("ten_a", "grt_1", 1, "Guard"),
        ("ten_a", "grt_imp", 1, "Guard"),
    ] {
        let mut tx = pool.begin().await.unwrap();
        refused(
            registry::test_support::delete_service_grant(&mut *tx, tenant, id, revision).await,
            expected,
        );
        tx.rollback().await.unwrap();
    }
    assert_eq!(snapshot(&pool).await, before);
    let mut tx = pool.begin().await.unwrap();
    registry::test_support::delete_service_grant(&mut *tx, "ten_a", "grt_off", 1)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let left: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM service_grant WHERE id = 'grt_off') \
         + (SELECT count(*) FROM service_grant_binding WHERE grant_id = 'grt_off') \
         + (SELECT count(*) FROM service_grant_resource_server WHERE grant_id = 'grt_off')",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(left, 0);
    assert_eq!(
        grant(&pool, "grt_off2").await.allowed_binding_ids,
        strings(&["bnd_1"])
    );
    db.drop([pool]).await;
}
