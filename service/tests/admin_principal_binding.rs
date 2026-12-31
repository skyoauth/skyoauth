//! The audited, authorized principal binding writes of
//! `skyoauth_service::admin::workload` on a real database
//! (`docs/proposals/workload-admin-routes.md`, S3c-1): the one role and
//! scope that may perform them (a `trust_admin` of the tenant) and every
//! other that may not, another tenant's binding (the same `NotFound` as a
//! missing one), the D3 widening rule (a create, an update that is not
//! disable-only, an enable and a delete gated; a disable-only update and a
//! disable applied directly), the acknowledgement, the policy row, the
//! outcome, the gate's modes (with the gate on, a widening write goes
//! pending, S3c-3b; a single-actor `trust_admin` with instance
//! `security_admin` applies it at once), the disabled-tenant rule,
//! the expected revision and a replayed write, the required predicates, the
//! `0006` delete guard, the foreign keys, every reference the delete checks
//! (a grant's binding row and the open operations that name the binding),
//! the order of the checks, the audit event and the chain, the locks, the
//! isolation level, and errors that quote no ID, key or name.
//!
//! The approve of a pending binding write, and what happens between a
//! request and its approve, are `binding_approval.rs`'s (S3c-3b); here an
//! operation that names the binding is counted, and an operation of the
//! delete's own kind that names it is not.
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
    admin::{self, AdminRequest, AdminWriteError, Audited, BindingCreate},
    ids::{IdError, IdGenerator, IdKind, test_support::SequentialIds},
    operation::{Gated, OperationKind},
    persistence::{
        self, PgPool,
        registry::{
            self, ActivationState, AdminRole, AssertionProfile, AuditActor, AuditEvent,
            BindingProfile, BootstrapRequest, ChainVerdict, GrantMode, InvariantKind, JsonObject,
            NewAdminCredential, NewAdminIdentity, NewAdminRoleBinding, NewAdministrativeOperation,
            NewAudienceTenantAssignment, NewAuditEvent, NewPrincipal, NewPrincipalBinding,
            NewResourceServer, NewServiceGrant, NewTenant, NewTrustSource, PrincipalBinding,
            PrincipalBindingChanges, PrincipalKind, Profile, RegistryError, ReplayMode, Status,
            TrustSource, TrustSourceChanges, TrustSourceKind, bootstrap_instance,
            verify_audit_chain,
        },
    },
    trust::{SourceAudit, test_support::update_source},
};
use sqlx::{AssertSqlSafe, Postgres, Transaction};

const INSTANCE_ID: &str = "019a9f3c-5b2e-7c41-9d8e-0123456789ab";
const T0: u64 = 1_790_000_000_123_456;
const DAY: u64 = 86_400_000_000;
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
    "key_unknown",
];

const ACK: bool = true;

/// The operation kinds and plan members that name a binding
/// (`docs/proposals/workload-admin-routes.md`, "The binding delete"), by
/// the kinds' own names. `service/tests/binding_approval.rs` repeats the
/// open cases through real pending requests of both kinds.
const CREATE: &str = OperationKind::ServiceGrantCreate.as_str();
const ADD: &str = OperationKind::ServiceGrantBindingAdd.as_str();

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

fn seed_binding(tenant_id: &str, id: &str, status: Status) -> NewPrincipalBinding {
    let (src, workload) = match tenant_id {
        "ten_a" => ("src_a", "wld_1"),
        _ => ("src_b", "wld_b"),
    };
    NewPrincipalBinding {
        id: id.into(),
        tenant_id: tenant_id.into(),
        name: format!("binding-{id}"),
        trust_source_id: src.into(),
        profile: BindingProfile::GithubProduction,
        claim_match_policy: github_claims(),
        workload_principal_id: workload.into(),
        status,
    }
}

/// A direct grant of `wld_1` in `ten_a` with the binding `binding` and the
/// audience `rs_1`.
fn grant_of(id: &str, binding: &str) -> NewServiceGrant {
    NewServiceGrant {
        id: id.into(),
        tenant_id: "ten_a".into(),
        name: format!("grant-{id}"),
        actor_principal_id: "wld_1".into(),
        target_service_id: None,
        mode: GrantMode::Direct,
        scopes: strings(&["read"]),
        default_scopes: None,
        resource_constraints: object(json!({"version": 1})),
        max_ttl: 300,
        valid_until: None,
        status: Status::Disabled,
        activation_state: ActivationState::NotRequired,
        allowed_binding_ids: strings(&[binding]),
        resource_server_ids: strings(&["rs_1"]),
    }
}

/// A bootstrapped instance (its policy row with both flags off) when
/// `bootstrap`, and: tenants `ten_a` and `ten_b`; in `ten_a` the workload
/// `wld_1`, the service principal `svc_1`, `rs_1` assigned, the source
/// `src_a`, the enabled bindings `bnd_1` to `bnd_5` (`bnd_5` on the
/// non-GitHub source `src_g`, its policy with `sub` too, so that the generic
/// profile fits it), the disabled bindings `bnd_off`,
/// `bnd_off2` and `bnd_op`, the disabled binding `bnd_ref` that the
/// disabled grant `grt_ref` names; in `ten_b` the workload `wld_b`, `src_b`
/// and the disabled binding `bnd_b`; and the operators of [`KEY_TRUST_A`],
/// [`KEY_BOTH_A`] and [`NEITHER`].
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
        ("ten_a", "svc_1", PrincipalKind::Service),
        ("ten_b", "wld_b", PrincipalKind::Workload),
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
    registry::test_support::create_resource_server(
        &pool,
        &NewResourceServer {
            id: "rs_1".into(),
            audience: "rs_1-api".into(),
            name: "Server rs_1".into(),
            allowed_profiles: vec![Profile::Wif],
            scopes: strings(&["read"]),
            constraint_versions: vec![],
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    registry::test_support::create_audience_tenant_assignment(
        &pool,
        &NewAudienceTenantAssignment {
            id: "ata_1".into(),
            resource_server_id: "rs_1".into(),
            tenant_id: "ten_a".into(),
            allowed_profiles: vec![Profile::Wif],
            allowed_scopes: strings(&["read"]),
            constraint_versions: vec![],
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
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
    // A source that is not GitHub's, where every template fits: `bnd_5`'s,
    // whose profile one write changes.
    let partner = NewTrustSource {
        name: "partner".into(),
        exact_issuer: "https://ci.partner.example".into(),
        ..source("ten_a", "src_g")
    };
    registry::test_support::create_trust_source(&pool, &partner)
        .await
        .unwrap();
    for (tenant, id, status) in [
        ("ten_a", "bnd_1", Status::Enabled),
        ("ten_a", "bnd_2", Status::Enabled),
        ("ten_a", "bnd_3", Status::Enabled),
        ("ten_a", "bnd_4", Status::Enabled),
        ("ten_a", "bnd_5", Status::Enabled),
        ("ten_a", "bnd_off", Status::Disabled),
        ("ten_a", "bnd_off2", Status::Disabled),
        ("ten_a", "bnd_op", Status::Disabled),
        ("ten_a", "bnd_ref", Status::Enabled),
        ("ten_b", "bnd_b", Status::Disabled),
    ] {
        let mut new = seed_binding(tenant, id, status);
        if id == "bnd_5" {
            new.trust_source_id = "src_g".into();
            new.claim_match_policy.insert(
                "sub".into(),
                "repo:acme/platform:environment:production".into(),
            );
        }
        registry::test_support::create_principal_binding(&pool, &new)
            .await
            .unwrap();
    }
    registry::test_support::create_service_grant(&pool, &grant_of("grt_ref", "bnd_ref"))
        .await
        .unwrap();
    let bnd_ref = binding(&pool, "bnd_ref").await;
    registry::test_support::update_principal_binding(
        &pool,
        "ten_a",
        "bnd_ref",
        bnd_ref.revision,
        &PrincipalBindingChanges {
            status: Status::Disabled,
            ..changes_of(&bnd_ref)
        },
    )
    .await
    .unwrap();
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
    /// An enabled binding of `wld_1` on `src_a`.
    Create,
    /// A disabled one: widening too.
    CreateDisabled,
    /// `bnd_1` renamed.
    Update,
    /// `bnd_1` without its `environment` predicate (and so another
    /// profile's policy would not pass; GitHub's needs it): here a value
    /// changed, which widens or narrows, gated either way.
    PolicyUpdate,
    /// `bnd_1` with every column as stored.
    NoopUpdate,
    /// `bnd_1` disabled through an update, nothing else changed.
    DisableOnly,
    /// `bnd_2` disabled through an update that also changes its
    /// `environment` predicate: not disable-only, so widening (gated, its
    /// acknowledgement needed, refused in a disabled tenant) and recorded as
    /// an update, not a disable.
    DisableAndPolicy,
    /// `bnd_4` disabled through an update that also renames it: as
    /// [`Write::DisableAndPolicy`].
    DisableAndRename,
    /// `bnd_5` disabled through an update that also changes its profile to
    /// the generic one (its policy, as stored, meets both): as
    /// [`Write::DisableAndPolicy`].
    DisableAndProfile,
    /// `bnd_off2` enabled through an update.
    Enable,
    /// `bnd_3`, enabled, disabled.
    Disable,
    /// `bnd_off` deleted.
    Delete,
}

/// In an order each applies in, one after the other, gate off.
const WRITES: [Write; 12] = [
    Write::Create,
    Write::CreateDisabled,
    Write::Update,
    Write::PolicyUpdate,
    Write::DisableAndPolicy,
    Write::DisableAndRename,
    Write::DisableAndProfile,
    Write::NoopUpdate,
    Write::Enable,
    Write::Delete,
    Write::DisableOnly,
    Write::Disable,
];

impl Write {
    /// Gated while `widening_second_approver` is on (D3).
    fn widening(self) -> bool {
        !matches!(self, Self::DisableOnly | Self::Disable)
    }

    /// The written binding, `None` for a create.
    fn target(self) -> Option<&'static str> {
        match self {
            Self::Create | Self::CreateDisabled => None,
            Self::Update | Self::PolicyUpdate | Self::NoopUpdate | Self::DisableOnly => {
                Some("bnd_1")
            }
            Self::Disable => Some("bnd_3"),
            Self::DisableAndPolicy => Some("bnd_2"),
            Self::DisableAndRename => Some("bnd_4"),
            Self::DisableAndProfile => Some("bnd_5"),
            Self::Enable => Some("bnd_off2"),
            Self::Delete => Some("bnd_off"),
        }
    }

    fn action(self) -> &'static str {
        match self {
            Self::Create | Self::CreateDisabled => "principal_binding.create",
            Self::Update
            | Self::PolicyUpdate
            | Self::NoopUpdate
            | Self::DisableAndPolicy
            | Self::DisableAndRename
            | Self::DisableAndProfile => "principal_binding.update",
            Self::DisableOnly | Self::Disable => "principal_binding.disable",
            Self::Enable => "principal_binding.enable",
            Self::Delete => "principal_binding.delete",
        }
    }

    /// The outcome with `widening_second_approver` off.
    fn outcome(self) -> &'static str {
        if self.widening() {
            "success_widening"
        } else {
            "success"
        }
    }

    /// The kind of its pending operation, `None` for a write never gated.
    fn kind(self) -> Option<OperationKind> {
        match self {
            Self::Create | Self::CreateDisabled => Some(OperationKind::PrincipalBindingCreate),
            Self::Update
            | Self::PolicyUpdate
            | Self::NoopUpdate
            | Self::DisableAndPolicy
            | Self::DisableAndRename
            | Self::DisableAndProfile
            | Self::Enable => Some(OperationKind::PrincipalBindingUpdate),
            Self::Delete => Some(OperationKind::PrincipalBindingDelete),
            Self::DisableOnly | Self::Disable => None,
        }
    }

    /// The ID kinds its success takes, in order.
    fn ids(self) -> &'static [IdKind] {
        match self {
            Self::Create | Self::CreateDisabled => &[IdKind::PrincipalBinding, IdKind::AuditEvent],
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

async fn binding(pool: &PgPool, id: &str) -> PrincipalBinding {
    registry::get_principal_binding(pool, "ten_a", id)
        .await
        .unwrap()
}

/// The target's current revision, 0 for a create.
async fn revision(pool: &PgPool, write: Write) -> i64 {
    match write.target() {
        None => 0,
        Some(id) => binding(pool, id).await.revision,
    }
}

fn changes_of(row: &PrincipalBinding) -> PrincipalBindingChanges {
    PrincipalBindingChanges {
        name: row.name.clone(),
        profile: row.profile,
        claim_match_policy: row.claim_match_policy.clone(),
        status: row.status,
    }
}

fn binding_create(name: &str, status: Status) -> BindingCreate {
    BindingCreate {
        name: name.into(),
        trust_source_id: "src_a".into(),
        profile: BindingProfile::GithubProduction,
        claim_match_policy: github_claims(),
        workload_principal_id: "wld_1".into(),
        status,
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

/// The event of an applied gated binding write, or its pending operation.
fn gated_event(gated: Gated<Audited<PrincipalBinding>>) -> Gated<AuditEvent> {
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
/// stored row it changes is read from `pool` first. `tag` makes a create's
/// name unique. The write's event when it applied, or its pending
/// operation.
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
    match write {
        Write::Create | Write::CreateDisabled => {
            let status = match write {
                Write::Create => Status::Enabled,
                _ => Status::Disabled,
            };
            let new = binding_create(&name, status);
            admin::create_principal_binding(tx, r, tenant, &new, acknowledge)
                .await
                .map(gated_event)
        }
        Write::Update
        | Write::PolicyUpdate
        | Write::NoopUpdate
        | Write::DisableOnly
        | Write::DisableAndPolicy
        | Write::DisableAndRename
        | Write::DisableAndProfile
        | Write::Enable => {
            let target = write.target().unwrap();
            let mut changes = changes_of(&binding(pool, target).await);
            match write {
                Write::Update => changes.name = format!("renamed-{name}"),
                Write::PolicyUpdate => {
                    changes
                        .claim_match_policy
                        .insert("environment".into(), format!("staging-{name}"));
                }
                Write::DisableAndPolicy => {
                    changes.status = Status::Disabled;
                    changes
                        .claim_match_policy
                        .insert("environment".into(), format!("staging-{name}"));
                }
                Write::DisableAndRename => {
                    changes.status = Status::Disabled;
                    changes.name = format!("renamed-{name}");
                }
                Write::DisableAndProfile => {
                    changes.status = Status::Disabled;
                    changes.profile = BindingProfile::GenericProduction;
                }
                Write::DisableOnly => changes.status = Status::Disabled,
                Write::Enable => changes.status = Status::Enabled,
                _ => {}
            }
            admin::update_principal_binding(
                tx,
                r,
                (tenant, target, expected),
                &changes,
                acknowledge,
            )
            .await
            .map(gated_event)
        }
        Write::Disable => admin::disable_principal_binding(tx, r, tenant, "bnd_3", expected)
            .await
            .map(|done| Gated::Applied(done.event)),
        Write::Delete => {
            admin::delete_principal_binding(tx, r, (tenant, "bnd_off", expected), acknowledge)
                .await
                .map(gated_event)
        }
    }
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

/// The delete of `id` in `ten_a` by [`KEY_TRUST_A`] at its current
/// revision, acknowledged, in the caller's transaction.
async fn delete_in(
    transaction: &mut Transaction<'_, Postgres>,
    pool: &PgPool,
    ids: &dyn IdGenerator,
    id: &str,
) -> Result<AuditEvent, AdminWriteError> {
    let expected = binding(pool, id).await.revision;
    let r = request(KEY_TRUST_A, ids);
    applied(
        admin::delete_principal_binding(transaction, &r, ("ten_a", id, expected), ACK)
            .await
            .map(gated_event),
    )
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
    for kind in [IdKind::PrincipalBinding, IdKind::AuditEvent] {
        assert_eq!(ids.new_id(kind), fresh.new_id(kind), "{kind:?}");
    }
}

/// Every row a write here may change, as text.
async fn snapshot(pool: &PgPool) -> Vec<String> {
    let mut rows = Vec::new();
    for table in [
        "tenant",
        "principal",
        "principal_binding",
        "service_grant",
        "service_grant_binding",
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

/// Sets the policy row's flags in SQL, as the grant writes' tests do.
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

/// The operation `id` of `tenant` by `adm_trust_a`, of `kind` with `plan`,
/// expiring `expires` after `T0`, inserted with its event in `transaction`.
async fn operation(
    transaction: &mut Transaction<'_, Postgres>,
    (id, tenant, kind): (&str, &str, &str),
    plan: Value,
    expires: Option<u64>,
) {
    let audit_id = format!("evt_{id}");
    registry::test_support::append_audit_event(
        transaction,
        &NewAuditEvent {
            id: audit_id.clone(),
            tenant_id: Some(tenant.into()),
            timestamp: at(0),
            actor: AuditActor::Operator("adm_trust_a".into()),
            action: "administrative_operation.create".into(),
            object_id: id.into(),
            previous_revision: None,
            new_revision: Some(1),
            outcome: "success".into(),
        },
    )
    .await
    .unwrap();
    registry::test_support::insert_administrative_operation(
        transaction,
        &NewAdministrativeOperation {
            id: id.into(),
            tenant_id: Some(tenant.into()),
            actor_id: "adm_trust_a".into(),
            kind: kind.into(),
            request_digest: vec![0x5a; 32],
            expected_revision: 0,
            immutable_plan: object(plan),
            expires_at: expires.map(at),
            approves_operation_id: None,
            outcome: if expires.is_some() {
                "pending".into()
            } else {
                "success".into()
            },
            audit_id,
        },
    )
    .await
    .unwrap();
}

/// Every write refuses every operator but `ten_a`'s `trust_admin`, gate
/// off and acknowledged: one `Unauthorized`, nothing written, no ID taken.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn every_binding_write_refuses_every_other_operator() {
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

/// ADR-016 item 4: `src_a` is GitHub's, so no write gives a binding of it
/// another template. The refusal writes nothing.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn a_binding_write_refuses_a_template_that_misfits_its_source() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(9);
    let before = snapshot(&pool).await;
    let mut claims = github_claims();
    claims.insert("sub".into(), "repo:acme/platform".into());
    let request = request(KEY_TRUST_A, &ids);

    let new = BindingCreate {
        profile: BindingProfile::GenericProduction,
        claim_match_policy: claims.clone(),
        ..binding_create("misfit", Status::Disabled)
    };
    let mut transaction = pool.begin().await.unwrap();
    refused(
        admin::create_principal_binding(&mut transaction, &request, "ten_a", &new, ACK).await,
        "Registry(TemplateMisfit)",
    );
    transaction.commit().await.unwrap();

    let stored = binding(&pool, "bnd_1").await;
    let changes = PrincipalBindingChanges {
        profile: BindingProfile::GenericProduction,
        claim_match_policy: claims,
        ..changes_of(&stored)
    };
    let mut transaction = pool.begin().await.unwrap();
    refused(
        admin::update_principal_binding(
            &mut transaction,
            &request,
            ("ten_a", "bnd_1", stored.revision),
            &changes,
            ACK,
        )
        .await,
        "Registry(TemplateMisfit)",
    );
    transaction.commit().await.unwrap();

    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}

/// A binding write holds its source `FOR KEY SHARE`, so the short disable's
/// `FOR NO KEY UPDATE` does not wait for it, and a full replace's
/// `FOR UPDATE` does, for a create and for an update. (Two audited writes
/// still queue on the audit chain head, so the source row's lock is probed
/// on its own.)
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn a_binding_write_leaves_its_source_to_the_short_disable() {
    let (db, pool) = seeded().await;
    set_policy(&pool, false, false).await;
    let ids = SequentialIds::with_seed(9);
    let create = BindingCreate {
        trust_source_id: "src_g".into(),
        ..binding_create("held", Status::Enabled)
    };
    let request = request(KEY_TRUST_A, &ids);
    let mut held = pool.begin().await.unwrap();
    admin::create_principal_binding(&mut held, &request, "ten_a", &create, ACK)
        .await
        .unwrap();
    let stored = binding(&pool, "bnd_5").await;
    let renamed = PrincipalBindingChanges {
        name: "renamed".into(),
        ..changes_of(&stored)
    };
    for (mode, free) in [("FOR NO KEY UPDATE", true), ("FOR UPDATE", false)] {
        let mut probe = pool.begin().await.unwrap();
        let locked = sqlx::query(AssertSqlSafe(format!(
            "SELECT 1 FROM trust_source WHERE id = 'src_g' {mode} NOWAIT"
        )))
        .execute(&mut *probe)
        .await;
        assert_eq!(locked.is_ok(), free, "create: {mode}: {locked:?}");
        probe.rollback().await.unwrap();
    }
    held.rollback().await.unwrap();
    let mut updating = pool.begin().await.unwrap();
    admin::update_principal_binding(
        &mut updating,
        &request,
        ("ten_a", "bnd_5", stored.revision),
        &renamed,
        ACK,
    )
    .await
    .unwrap();
    for (mode, free) in [("FOR NO KEY UPDATE", true), ("FOR UPDATE", false)] {
        let mut probe = pool.begin().await.unwrap();
        let locked = sqlx::query(AssertSqlSafe(format!(
            "SELECT 1 FROM trust_source WHERE id = 'src_g' {mode} NOWAIT"
        )))
        .execute(&mut *probe)
        .await;
        assert_eq!(locked.is_ok(), free, "update: {mode}: {locked:?}");
        probe.rollback().await.unwrap();
    }
    updating.rollback().await.unwrap();
    db.drop([pool]).await;
}

/// The changes that move the exact issuer of `source` to GitHub's.
fn to_github(source: &TrustSource) -> TrustSourceChanges {
    TrustSourceChanges {
        name: source.name.clone(),
        exact_issuer: "https://token.actions.githubusercontent.com/moved".into(),
        discovery_url: source.discovery_url.clone(),
        token_review_endpoint: source.token_review_endpoint.clone(),
        ca_bundle_ref: source.ca_bundle_ref.clone(),
        ca_fingerprint: source.ca_fingerprint.clone(),
        reviewer_credential_ref: source.reviewer_credential_ref.clone(),
        review_timeout_ms: source.review_timeout_ms,
        audiences: source.audiences.clone(),
        algorithms: source.algorithms.clone(),
        proof_bounds: source.proof_bounds.clone(),
        assertion_profile: source.assertion_profile,
        stale_revocation_acknowledged: source.stale_revocation_acknowledged,
        replay_mode: source.replay_mode,
        status: source.status,
    }
}

/// A `generic_production` binding of `src_g`, which fits it while it is no
/// GitHub source.
fn generic_on_partner() -> BindingCreate {
    BindingCreate {
        trust_source_id: "src_g".into(),
        profile: BindingProfile::GenericProduction,
        claim_match_policy: [("sub".to_string(), "x".to_string())].into(),
        ..binding_create("generic", Status::Enabled)
    }
}

/// A source update that would leave a binding misfit and a binding create
/// serialize in both orders. The update that starts while the create is
/// uncommitted waits, then sees the binding and is refused. The create
/// that starts while an update is uncommitted waits, then reads the
/// updated source and is refused.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn a_source_update_and_a_binding_create_serialize_on_the_fit() {
    for create_first in [true, false] {
        let (db, pool) = seeded().await;
        set_policy(&pool, false, false).await;
        // `bnd_5`, the only binding of `src_g`, is `github_production`: it
        // fits after the move too, so only the create's binding would not.
        let source = registry::get_trust_source(&pool, "ten_a", "src_g")
            .await
            .unwrap();
        let change = to_github(&source);
        let audit = SourceAudit {
            event_id: "evt_move",
            now: at(5),
        };
        let mut first = pool.begin().await.unwrap();
        let first_pid = backend_pid(&mut first).await;
        let mut second = pool.begin().await.unwrap();
        let second_pid = backend_pid(&mut second).await;
        if create_first {
            let ids = SequentialIds::with_seed(9);
            let request = request(KEY_TRUST_A, &ids);
            let create = generic_on_partner();
            admin::create_principal_binding(&mut first, &request, "ten_a", &create, ACK)
                .await
                .unwrap();
            let update = tokio::spawn(async move {
                let target = ("ten_a", "src_g", 1);
                let result = update_source(
                    &mut second,
                    KEY_TRUST_A,
                    target.0,
                    target.1,
                    target.2,
                    &change,
                    &audit,
                )
                .await;
                second.rollback().await.unwrap();
                result.map(|_| ())
            });
            wait_until_blocked(&pool, second_pid, first_pid).await;
            first.commit().await.unwrap();
            refused(update.await.unwrap(), "Registry(TemplateMisfit)");
        } else {
            update_source(
                &mut first,
                KEY_TRUST_A,
                "ten_a",
                "src_g",
                1,
                &change,
                &audit,
            )
            .await
            .unwrap();
            let create = tokio::spawn(async move {
                let ids = SequentialIds::with_seed(9);
                let request = request(KEY_TRUST_A, &ids);
                let create = generic_on_partner();
                let result =
                    admin::create_principal_binding(&mut second, &request, "ten_a", &create, ACK)
                        .await;
                second.rollback().await.unwrap();
                result.map(|_| ())
            });
            wait_until_blocked(&pool, second_pid, first_pid).await;
            first.commit().await.unwrap();
            refused(create.await.unwrap(), "Registry(TemplateMisfit)");
        }
        db.drop([pool]).await;
    }
}

/// With `widening_second_approver` off, every write applies by `ten_a`'s
/// `trust_admin` with its event: the action, the outcome of its D3 class,
/// the operator as actor, the object, `ten_a` as the event's tenant and the
/// revisions (a delete: the expected one as previous, none new); the IDs it
/// takes, in order; and the chain stays intact.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn every_binding_write_applies_with_its_event() {
    let (db, pool) = seeded().await;
    for write in WRITES {
        let expected = revision(&pool, write).await;
        let before = match write.target() {
            Some(id) => Some(binding(&pool, id).await.status),
            None => None,
        };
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
        assert_eq!(event_count(&pool).await - count, 1, "{write:?}");
        match write {
            Write::Delete => {
                assert_eq!(
                    (event.previous_revision, event.new_revision),
                    (Some(expected), None)
                );
                assert!(matches!(
                    registry::get_principal_binding(&pool, "ten_a", "bnd_off").await,
                    Err(RegistryError::NotFound)
                ));
            }
            Write::Create | Write::CreateDisabled => {
                assert_eq!(
                    (event.previous_revision, event.new_revision),
                    (None, Some(1))
                );
                let row = binding(&pool, &object).await;
                let status = match write {
                    Write::Create => Status::Enabled,
                    _ => Status::Disabled,
                };
                assert_eq!(
                    (
                        row.name.as_str(),
                        row.trust_source_id.as_str(),
                        row.workload_principal_id.as_str(),
                        row.profile,
                        row.claim_match_policy.clone(),
                        row.status,
                    ),
                    (
                        format!("a-{}-0", format!("{write:?}").to_lowercase()).as_str(),
                        "src_a",
                        "wld_1",
                        BindingProfile::GithubProduction,
                        github_claims(),
                        status,
                    )
                );
            }
            _ => {
                assert_eq!(
                    (event.previous_revision, event.new_revision),
                    (Some(expected), Some(revision(&pool, write).await)),
                    "{write:?}"
                );
                if write == Write::Disable {
                    // An enabled binding, disabled, its revision bumped.
                    let after = binding(&pool, "bnd_3").await;
                    assert_eq!(
                        (before, after.status, after.revision),
                        (Some(Status::Enabled), Status::Disabled, expected + 1)
                    );
                }
            }
        }
    }
    assert_eq!(binding(&pool, "bnd_off2").await.status, Status::Enabled);
    let bnd_3 = binding(&pool, "bnd_3").await;
    assert_eq!(
        (bnd_3.status, bnd_3.name.as_str()),
        (Status::Disabled, "binding-bnd_3")
    );
    let bnd_4 = binding(&pool, "bnd_4").await;
    assert_eq!(bnd_4.status, Status::Disabled);
    assert!(bnd_4.name.starts_with("renamed-"), "{}", bnd_4.name);
    assert_eq!(bnd_4.claim_match_policy, github_claims());
    let bnd_5 = binding(&pool, "bnd_5").await;
    assert_eq!(
        (bnd_5.status, bnd_5.profile, bnd_5.name.as_str()),
        (
            Status::Disabled,
            BindingProfile::GenericProduction,
            "binding-bnd_5"
        )
    );
    assert_eq!(
        bnd_5.claim_match_policy["sub"],
        "repo:acme/platform:environment:production"
    );
    let bnd_1 = binding(&pool, "bnd_1").await;
    assert_eq!(bnd_1.status, Status::Disabled);
    assert!(bnd_1.name.starts_with("renamed-"), "{}", bnd_1.name);
    assert!(bnd_1.claim_match_policy["environment"].starts_with("staging-"));
    let bnd_2 = binding(&pool, "bnd_2").await;
    assert_eq!(bnd_2.status, Status::Disabled);
    assert!(bnd_2.claim_match_policy["environment"].starts_with("staging-"));
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// Every write applies as the runtime role of
/// `docs/proposals/runtime-role-split.md` (section 4): the binding delete
/// needs the `DELETE` on `principal_binding` that S3c-1 grants (F6) and the
/// `SELECT`s its reference check reads.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn every_binding_write_applies_as_the_runtime_role() {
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
    assert!(matches!(
        registry::get_principal_binding(&pool, "ten_a", "bnd_off").await,
        Err(RegistryError::NotFound)
    ));
    // A referenced binding is refused by the reference check, as the
    // runtime role too.
    let ids = SequentialIds::with_seed(399);
    let mut tx = runtime.begin().await.unwrap();
    refused(
        delete_in(&mut tx, &pool, &ids, "bnd_ref").await,
        "Registry(Guard)",
    );
    tx.commit().await.unwrap();
    assert_chain_intact(&runtime).await;
    db.drop([pool, runtime]).await;
}

/// Another tenant's binding is the same `NotFound` as a missing one, and a
/// tenant the operator holds no role in is `Unauthorized`. A create cannot
/// name another tenant's source or workload, nor a service principal as
/// its workload: the composite foreign keys refuse it.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn another_tenants_binding_is_not_found() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(31);
    let before = snapshot(&pool).await;
    let bnd_b = registry::get_principal_binding(&pool, "ten_b", "bnd_b")
        .await
        .unwrap();
    for (tenant, expected) in [("ten_a", "Registry(NotFound)"), ("ten_b", "Unauthorized")] {
        for id in ["bnd_b", "bnd_none"] {
            let r = request(KEY_TRUST_A, &ids);
            let mut tx = pool.begin().await.unwrap();
            for changes in [
                PrincipalBindingChanges {
                    status: Status::Enabled,
                    ..changes_of(&bnd_b)
                },
                changes_of(&bnd_b),
            ] {
                refused(
                    admin::update_principal_binding(&mut tx, &r, (tenant, id, 1), &changes, ACK)
                        .await,
                    expected,
                );
            }
            refused(
                admin::disable_principal_binding(&mut tx, &r, tenant, id, 1).await,
                expected,
            );
            refused(
                admin::delete_principal_binding(&mut tx, &r, (tenant, id, 1), ACK).await,
                expected,
            );
            tx.commit().await.unwrap();
        }
    }
    let r = request(KEY_TRUST_A, &ids);
    for (source, workload, constraint) in [
        ("src_b", "wld_1", "principal_binding_trust_source_id_fkey"),
        (
            "src_a",
            "wld_b",
            "principal_binding_workload_principal_id_fkey",
        ),
    ] {
        let new = BindingCreate {
            trust_source_id: source.into(),
            workload_principal_id: workload.into(),
            ..binding_create("cross", Status::Disabled)
        };
        let mut tx = pool.begin().await.unwrap();
        let err = admin::create_principal_binding(&mut tx, &r, "ten_a", &new, ACK)
            .await
            .unwrap_err();
        assert!(
            matches!(
                &err,
                AdminWriteError::Registry(RegistryError::Invariant {
                    kind: InvariantKind::ForeignKey,
                    constraint: found,
                }) if *found == Some(constraint)
            ),
            "{err:?}"
        );
        tx.commit().await.unwrap();
    }
    let new = BindingCreate {
        workload_principal_id: "svc_1".into(),
        ..binding_create("service", Status::Disabled)
    };
    let mut tx = pool.begin().await.unwrap();
    let err = admin::create_principal_binding(&mut tx, &r, "ten_a", &new, ACK)
        .await
        .unwrap_err();
    assert!(matches!(err, AdminWriteError::Registry(_)), "{err:?}");
    tx.commit().await.unwrap();
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}

/// With `widening_second_approver` off, a widening binding write without
/// `acknowledge_widening` is `WideningNotAcknowledged`, writing nothing
/// and taking no ID; a disable-only update and a disable take no
/// acknowledgement.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn a_widening_binding_write_needs_the_acknowledgement() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(41);
    let before = snapshot(&pool).await;
    for write in WRITES.into_iter().filter(|w| w.widening()) {
        refused(
            run(&pool, &ids, (write, KEY_TRUST_A, "n"), false).await,
            "WideningNotAcknowledged",
        );
    }
    assert_eq!(snapshot(&pool).await, before);
    no_id_taken(&ids, 41);
    for write in WRITES.into_iter().filter(|w| !w.widening()) {
        let event = run(&pool, &ids, (write, KEY_TRUST_A, "n"), false)
            .await
            .unwrap_or_else(|err| panic!("{write:?}: {err:?}"));
        assert_eq!(event.outcome, "success", "{write:?}");
    }
    db.drop([pool]).await;
}

/// The binding rows of a [`snapshot`]: what a pending request leaves as it
/// was.
fn binding_rows(rows: Vec<String>) -> Vec<String> {
    rows.into_iter()
        .filter(|row| row.starts_with("principal_binding"))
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
/// widening binding write without the acknowledgement is
/// `WideningNotAcknowledged`, by a `trust_admin` with or without instance
/// `security_admin`, writing nothing and taking no ID; the delete of an
/// enabled binding is still the `0006` `Guard`. Acknowledged, each goes
/// pending (an operation of its kind in `ten_a`, by either `trust_admin`)
/// and writes no binding row. With `single_actor_mode` on too, a
/// single-actor `trust_admin` without instance `security_admin` still goes
/// pending, and one with it applies every widening write with
/// `success_single_actor` (Q4). The direct writes apply with `success`.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn with_the_gate_on_a_widening_binding_write_goes_pending() {
    let (db, pool) = seeded().await;
    set_policy(&pool, true, false).await;
    let ids = SequentialIds::with_seed(43);
    let before = snapshot(&pool).await;
    let widening: Vec<Write> = WRITES.into_iter().filter(|w| w.widening()).collect();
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
        admin::delete_principal_binding(&mut tx, &r, ("ten_a", "bnd_1", 1), ACK).await,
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
    assert_eq!(binding_rows(snapshot(&pool).await), binding_rows(before));
    set_policy(&pool, true, true).await;
    let before = snapshot(&pool).await;
    for &write in &widening {
        let result = run_gated(&pool, &ids, (write, KEY_TRUST_A, "g"), ACK).await;
        pending(&pool, write, result).await;
    }
    assert_eq!(binding_rows(snapshot(&pool).await), binding_rows(before));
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
    for write in WRITES.into_iter().filter(|w| !w.widening()) {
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

/// Before bootstrap there is no policy row: a widening binding write is
/// `PolicyUnavailable` (D18), writing nothing and taking no ID; a disable
/// reads no policy row and applies.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn a_widening_binding_write_needs_the_policy_row() {
    let (db, pool) = seeded_with(false).await;
    let ids = SequentialIds::with_seed(45);
    let before = snapshot(&pool).await;
    for write in WRITES.into_iter().filter(|w| w.widening()) {
        refused(
            run(&pool, &ids, (write, KEY_TRUST_A, "p"), ACK).await,
            "PolicyUnavailable",
        );
    }
    assert_eq!(snapshot(&pool).await, before);
    no_id_taken(&ids, 45);
    run(&pool, &ids, (Write::Disable, KEY_TRUST_A, "p"), ACK)
        .await
        .unwrap();
    assert_eq!(binding(&pool, "bnd_3").await.status, Status::Disabled);
    db.drop([pool]).await;
}

/// In a disabled tenant every binding write that is not disable-only is
/// `TenantDisabled` and writes nothing: a create, a rename, a policy
/// change, a disable that also changes the policy, the name or the profile,
/// an unchanged update, an enable and a delete. A disable-only
/// update and a disable apply. Gate off, acknowledged.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn a_disabled_tenant_takes_only_disable_only_binding_writes() {
    let (db, pool) = seeded().await;
    set_tenant(&pool, "ten_a", Status::Disabled).await;
    let ids = SequentialIds::with_seed(51);
    let before = snapshot(&pool).await;
    for write in WRITES.into_iter().filter(|w| w.widening()) {
        refused(
            run(&pool, &ids, (write, KEY_TRUST_A, "d"), ACK).await,
            "TenantDisabled",
        );
    }
    assert_eq!(snapshot(&pool).await, before);
    no_id_taken(&ids, 51);
    for write in WRITES.into_iter().filter(|w| !w.widening()) {
        let event = run(&pool, &ids, (write, KEY_TRUST_A, "d"), ACK)
            .await
            .unwrap_or_else(|err| panic!("{write:?}: {err:?}"));
        assert_eq!(event.action, write.action(), "{write:?}");
    }
    db.drop([pool]).await;
}

/// A write at another revision is `StaleRevision` and writes nothing; a
/// replayed write (the same call again after it applied) is
/// `StaleRevision` too, and a replayed delete `NotFound`.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn a_stale_or_replayed_binding_write_is_refused() {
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
    for write in [Write::Update, Write::Disable, Write::Delete] {
        let expected = revision(&pool, write).await;
        let args = (write, KEY_TRUST_A, "ten_a", "replay");
        let mut tx = pool.begin().await.unwrap();
        call(&mut tx, &pool, &ids, args, expected, ACK)
            .await
            .unwrap_or_else(|err| panic!("{write:?}: {err:?}"));
        tx.commit().await.unwrap();
        let before = snapshot(&pool).await;
        let mut tx = pool.begin().await.unwrap();
        let replay = call(&mut tx, &pool, &ids, args, expected, ACK).await;
        tx.commit().await.unwrap();
        let expected_err = match write {
            Write::Delete => "Registry(NotFound)",
            _ => "Registry(StaleRevision)",
        };
        refused(replay, expected_err);
        assert_eq!(snapshot(&pool).await, before, "{write:?}");
    }
    db.drop([pool]).await;
}

/// A policy without a predicate its profile requires, or with it empty,
/// is the registry's `RequiredPredicate` (400 at the route): for a create
/// before any ID is taken, for an update before its statement, writing
/// nothing either way.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn a_binding_needs_its_required_predicates() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(61);
    let r = request(KEY_TRUST_A, &ids);
    let before = snapshot(&pool).await;
    let mut missing = github_claims();
    missing.remove("ref");
    let mut empty = github_claims();
    empty.insert("workflow_ref".into(), String::new());
    let stored = binding(&pool, "bnd_1").await;
    for (policy, expected) in [
        (
            missing,
            "Registry(RequiredPredicate { claim: \"ref\", problem: Missing })",
        ),
        (
            empty,
            "Registry(RequiredPredicate { claim: \"workflow_ref\", problem: Empty })",
        ),
    ] {
        let new = BindingCreate {
            claim_match_policy: policy.clone(),
            ..binding_create("partial", Status::Enabled)
        };
        let changes = PrincipalBindingChanges {
            claim_match_policy: policy,
            ..changes_of(&stored)
        };
        let mut tx = pool.begin().await.unwrap();
        refused(
            admin::create_principal_binding(&mut tx, &r, "ten_a", &new, ACK).await,
            expected,
        );
        refused(
            admin::update_principal_binding(
                &mut tx,
                &r,
                ("ten_a", "bnd_1", stored.revision),
                &changes,
                ACK,
            )
            .await,
            expected,
        );
        tx.commit().await.unwrap();
    }
    // A profile change is checked against the new profile's predicates.
    let changes = PrincipalBindingChanges {
        profile: BindingProfile::GenericProduction,
        ..changes_of(&stored)
    };
    let mut tx = pool.begin().await.unwrap();
    refused(
        admin::update_principal_binding(
            &mut tx,
            &r,
            ("ten_a", "bnd_1", stored.revision),
            &changes,
            ACK,
        )
        .await,
        "Registry(RequiredPredicate { claim: \"sub\", problem: Missing })",
    );
    tx.commit().await.unwrap();
    assert_eq!(snapshot(&pool).await, before);
    no_id_taken(&ids, 61);
    db.drop([pool]).await;
}

/// The delete's references (`docs/proposals/workload-admin-routes.md`,
/// "The binding delete"): a grant's binding row, and an operation of the
/// tenant, neither consumed nor revoked (an expired one counted), of kind
/// `service_grant_create` whose plan's `allowed_binding_ids` holds the
/// binding or `service_grant_binding_add` whose plan's `binding_id` is it,
/// and a `0017` policy snapshot that selected it.
/// Each is the registry's `Guard`, writing nothing. A consumed or revoked
/// operation, another kind, another member, another binding or another
/// tenant's operation is no reference: the delete applies. Each case runs
/// in its own transaction, rolled back.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn the_binding_delete_refuses_a_referenced_binding() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(63);
    let before = snapshot(&pool).await;
    let mut tx = pool.begin().await.unwrap();
    refused(
        delete_in(&mut tx, &pool, &ids, "bnd_ref").await,
        "Registry(Guard)",
    );
    tx.commit().await.unwrap();
    assert_eq!(snapshot(&pool).await, before);
    // (kind, plan member, its value, state, referenced). `expired` is open
    // but past its expiry; `other_tenant` is open, in `ten_b`.
    let (ids_member, id_member) = ("allowed_binding_ids", "binding_id");
    let (update, delete) = ("service_grant_update", "principal_binding_delete");
    let cases: [(&str, &str, &str, &str, bool); 17] = [
        (CREATE, ids_member, r#"["bnd_op"]"#, "open", true),
        (CREATE, ids_member, r#"["bnd_1", "bnd_op"]"#, "open", true),
        (CREATE, ids_member, r#"["bnd_op"]"#, "expired", true),
        (ADD, id_member, r#""bnd_op""#, "open", true),
        (ADD, id_member, r#""bnd_op""#, "expired", true),
        (CREATE, ids_member, r#"["bnd_op"]"#, "consumed", false),
        (CREATE, ids_member, r#"["bnd_op"]"#, "revoked", false),
        (ADD, id_member, r#""bnd_op""#, "consumed", false),
        (ADD, id_member, r#""bnd_op""#, "revoked", false),
        (CREATE, ids_member, r#"["bnd_1"]"#, "open", false),
        (ADD, id_member, r#""bnd_1""#, "open", false),
        (CREATE, id_member, r#""bnd_op""#, "open", false),
        (ADD, ids_member, r#"["bnd_op"]"#, "open", false),
        (update, ids_member, r#"["bnd_op"]"#, "open", false),
        (delete, id_member, r#""bnd_op""#, "open", false),
        (CREATE, ids_member, r#"["bnd_op"]"#, "other_tenant", false),
        (ADD, id_member, r#""bnd_op""#, "other_tenant", false),
    ];
    for (index, (kind, member, value, state, referenced)) in cases.into_iter().enumerate() {
        let case = format!("{index}: {kind} {member} {value} {state}");
        let id = format!("op_{index}");
        let (tenant, expires) = match state {
            "other_tenant" => ("ten_b", DAY),
            "expired" => ("ten_a", 1),
            _ => ("ten_a", DAY),
        };
        let value: Value = serde_json::from_str(value).unwrap();
        let plan = json!({ member: value });
        let mut tx = pool.begin().await.unwrap();
        operation(&mut tx, (&id, tenant, kind), plan, Some(expires)).await;
        match state {
            "consumed" => {
                registry::test_support::consume_administrative_operation(
                    &mut tx,
                    &id,
                    at(2),
                    "success",
                )
                .await
                .unwrap();
            }
            "revoked" => {
                let cancel = format!("op_{index}_cancel");
                operation(&mut tx, (&cancel, tenant, "cancel"), json!({}), None).await;
                registry::test_support::revoke_administrative_operation(
                    &mut tx,
                    &id,
                    &cancel,
                    at(2),
                    "cancelled",
                )
                .await
                .unwrap();
            }
            _ => {}
        }
        let result = delete_in(&mut tx, &pool, &ids, "bnd_op").await;
        if referenced {
            refused(result, "Registry(Guard)");
            let left: i64 =
                sqlx::query_scalar("SELECT count(*) FROM principal_binding WHERE id = 'bnd_op'")
                    .fetch_one(&mut *tx)
                    .await
                    .unwrap();
            assert_eq!(left, 1, "{case}");
        } else {
            let event = result.unwrap_or_else(|err| panic!("{case}: {err:?}"));
            assert_eq!(event.action, "principal_binding.delete", "{case}");
        }
        tx.rollback().await.unwrap();
    }
    // A policy snapshot of `0017` naming the binding is a reference too,
    // whatever its grant.
    let mut tx = pool.begin().await.unwrap();
    sqlx::query(
        "INSERT INTO policy_revision (id, tenant_id, profile, resource_server_id, \
         dependency_revisions, selected_binding_id, grant_id, effective_scopes, \
         effective_constraints, snapshot_digest) VALUES ('pr_1', 'ten_a', 'wif', 'rs_1', \
         '[{\"kind\": \"principal_binding\", \"id\": \"bnd_op\", \"revision\": 1}]', \
         'bnd_op', 'grt_ref', '[\"read\"]', '{}', decode(repeat('01', 32), 'hex'))",
    )
    .execute(&mut *tx)
    .await
    .unwrap();
    refused(
        delete_in(&mut tx, &pool, &ids, "bnd_op").await,
        "Registry(Guard)",
    );
    // Committed, so that a write of the refused delete would show.
    tx.commit().await.unwrap();
    assert_eq!(snapshot(&pool).await, before);
    // The acknowledgement and the tenant are checked first.
    let r = request(KEY_TRUST_A, &ids);
    for (tenant, acknowledged, refusal) in [
        (Status::Enabled, false, "WideningNotAcknowledged"),
        (Status::Disabled, ACK, "TenantDisabled"),
    ] {
        set_tenant(&pool, "ten_a", tenant).await;
        let before = snapshot(&pool).await;
        let mut tx = pool.begin().await.unwrap();
        refused(
            admin::delete_principal_binding(&mut tx, &r, ("ten_a", "bnd_op", 1), acknowledged)
                .await,
            refusal,
        );
        tx.commit().await.unwrap();
        assert_eq!(snapshot(&pool).await, before, "{refusal}");
    }
    set_tenant(&pool, "ten_a", Status::Enabled).await;
    // Gated, the request is refused too: nothing is queued.
    set_policy(&pool, true, false).await;
    let before = snapshot(&pool).await;
    let mut tx = pool.begin().await.unwrap();
    refused(
        delete_in(&mut tx, &pool, &ids, "bnd_op").await,
        "Registry(Guard)",
    );
    tx.commit().await.unwrap();
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}

/// The checks run in the documented order: the authorization, the stored
/// row and its revision, the `0006` guard of an enabled binding, the
/// acknowledgement, the policy row and the mode, the tenant, then the
/// references. So an unacknowledged delete in a disabled tenant is
/// `WideningNotAcknowledged`, a referenced one with the gate on the
/// request's own reference `Guard` (no operation is queued), an enabled one
/// unacknowledged `Guard`, a stale enabled one `StaleRevision`, and a
/// referenced one in a disabled tenant `TenantDisabled`.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn the_binding_delete_checks_run_in_order() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(65);
    let r = request(KEY_TRUST_A, &ids);
    let before = snapshot(&pool).await;
    let delete = async |id: &str, revision: i64, acknowledge: bool| {
        let mut tx = pool.begin().await.unwrap();
        let result =
            admin::delete_principal_binding(&mut tx, &r, ("ten_a", id, revision), acknowledge)
                .await
                .map(gated_event);
        tx.commit().await.unwrap();
        result
    };
    refused(delete("bnd_1", 1, false).await, "Registry(Guard)");
    refused(delete("bnd_1", 2, ACK).await, "Registry(StaleRevision)");
    set_tenant(&pool, "ten_a", Status::Disabled).await;
    refused(delete("bnd_off", 1, false).await, "WideningNotAcknowledged");
    let bnd_ref = binding(&pool, "bnd_ref").await.revision;
    refused(delete("bnd_ref", bnd_ref, ACK).await, "TenantDisabled");
    set_tenant(&pool, "ten_a", Status::Enabled).await;
    set_policy(&pool, true, false).await;
    refused(delete("bnd_ref", bnd_ref, ACK).await, "Registry(Guard)");
    set_policy(&pool, false, false).await;
    refused(delete("bnd_ref", bnd_ref, ACK).await, "Registry(Guard)");
    let after = snapshot(&pool).await;
    let changed: Vec<&String> = after
        .iter()
        .filter(|row| !before.contains(row))
        .filter(|row| !row.starts_with("tenant ") && !row.starts_with("instance_security_policy "))
        .collect();
    assert!(changed.is_empty(), "{changed:?}");
    no_id_taken(&ids, 65);
    db.drop([pool]).await;
}

/// The backend of `transaction`'s connection.
async fn backend_pid(transaction: &mut Transaction<'_, Postgres>) -> i32 {
    sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut **transaction)
        .await
        .unwrap()
}

/// Waits, up to ten seconds, until the backend `blocked` waits for a lock
/// that the backend `holder` holds. A local copy of the helper of
/// `schema_operator.rs` (`common/mod.rs` does not share one).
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
    .expect("the delete never waited for the holder");
}

/// The delete reads the tenant before it locks the binding: with a tenant
/// status write uncommitted, the delete waits in the tenant's `FOR SHARE`
/// read (`pg_blocking_pids`), and meanwhile another connection takes the
/// binding `FOR UPDATE NOWAIT`. Once the tenant write rolls back, the
/// delete applies.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn the_binding_delete_takes_the_tenant_before_the_binding() {
    let (db, pool) = seeded().await;
    let mut tenant_tx = pool.begin().await.unwrap();
    let tenant_pid = backend_pid(&mut tenant_tx).await;
    sqlx::query(
        "UPDATE tenant SET status = 'disabled', revision = revision + 1 WHERE id = 'ten_a'",
    )
    .execute(&mut *tenant_tx)
    .await
    .unwrap();
    let mut delete_tx = pool.begin().await.unwrap();
    let delete_pid = backend_pid(&mut delete_tx).await;
    let waiting = tokio::spawn({
        let pool = pool.clone();
        async move {
            let ids = SequentialIds::with_seed(69);
            let result = delete_in(&mut delete_tx, &pool, &ids, "bnd_off").await;
            delete_tx.commit().await.unwrap();
            result
        }
    });
    wait_until_blocked(&pool, delete_pid, tenant_pid).await;
    let statement: String = sqlx::query_scalar("SELECT query FROM pg_stat_activity WHERE pid = $1")
        .bind(delete_pid)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(
        statement.contains("FROM tenant") && statement.contains("FOR SHARE"),
        "{statement}"
    );
    let mut other = pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM principal_binding WHERE id = 'bnd_off' FOR UPDATE NOWAIT")
        .execute(&mut *other)
        .await
        .unwrap_or_else(|err| panic!("the binding is locked already: {err:?}"));
    other.rollback().await.unwrap();
    assert!(!waiting.is_finished());
    tenant_tx.rollback().await.unwrap();
    let event = waiting.await.unwrap().unwrap();
    assert_eq!(
        (event.action.as_str(), event.object_id.as_str()),
        ("principal_binding.delete", "bnd_off")
    );
    assert!(matches!(
        registry::get_principal_binding(&pool, "ten_a", "bnd_off").await,
        Err(RegistryError::NotFound)
    ));
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The reference check reads what committed while its lock waited: a
/// grant that names a disabled binding, uncommitted when the delete starts,
/// holds the binding `FOR KEY SHARE` (its binding row's foreign key), so
/// the delete's `FOR UPDATE` of the binding waits for it. The test commits
/// the grant only once the delete is seen blocked by the grant's
/// transaction (`pg_blocking_pids`) in that statement, so the reference
/// read starts after the commit only if it is a statement of its own: the
/// delete then sees the grant's binding row and is the `Guard`. A check
/// that locked and read in one statement would read with a snapshot taken
/// before the commit, miss the grant, and reach the foreign key's
/// `Invariant` instead. A delete that applied holds the binding, the tenant
/// row and the policy row until its transaction ends, so a grant naming the
/// binding and a tenant or policy change wait for it.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn the_binding_delete_locks_the_binding() {
    let (db, pool) = seeded().await;
    let mut grant_tx = pool.begin().await.unwrap();
    let grant_pid = backend_pid(&mut grant_tx).await;
    registry::test_support::create_service_grant(&mut *grant_tx, &grant_of("grt_new", "bnd_off"))
        .await
        .unwrap();
    let mut delete_tx = pool.begin().await.unwrap();
    let delete_pid = backend_pid(&mut delete_tx).await;
    let waiting = tokio::spawn({
        let pool = pool.clone();
        async move {
            let ids = SequentialIds::with_seed(67);
            let result = delete_in(&mut delete_tx, &pool, &ids, "bnd_off").await;
            delete_tx.commit().await.unwrap();
            result
        }
    });
    wait_until_blocked(&pool, delete_pid, grant_pid).await;
    // The statement the delete waits in is the lock of the binding, not an
    // earlier one (the operator, policy and tenant rows take no lock the
    // grant's foreign keys conflict with).
    let statement: String = sqlx::query_scalar("SELECT query FROM pg_stat_activity WHERE pid = $1")
        .bind(delete_pid)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(
        statement.contains("FROM principal_binding") && statement.contains("FOR UPDATE"),
        "{statement}"
    );
    assert!(!waiting.is_finished());
    grant_tx.commit().await.unwrap();
    refused(waiting.await.unwrap(), "Registry(Guard)");
    assert_eq!(binding(&pool, "bnd_off").await.status, Status::Disabled);

    let ids = SequentialIds::with_seed(68);
    let mut tx = pool.begin().await.unwrap();
    delete_in(&mut tx, &pool, &ids, "bnd_off2").await.unwrap();
    for statement in [
        "SELECT 1 FROM principal_binding WHERE id = 'bnd_off2' FOR KEY SHARE",
        "UPDATE tenant SET status = 'disabled' WHERE id = 'ten_a'",
        "UPDATE instance_security_policy SET widening_second_approver = true, \
         revision = revision + 1",
    ] {
        let mut other = pool.begin().await.unwrap();
        sqlx::query("SET LOCAL lock_timeout = '200ms'")
            .execute(&mut *other)
            .await
            .unwrap();
        let err = sqlx::query(statement)
            .execute(&mut *other)
            .await
            .unwrap_err();
        assert!(format!("{err:?}").contains("55P03"), "{statement}: {err:?}");
        other.rollback().await.unwrap();
    }
    let mut other = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL lock_timeout = '200ms'")
        .execute(&mut *other)
        .await
        .unwrap();
    let err = registry::test_support::create_service_grant(
        &mut *other,
        &grant_of("grt_late", "bnd_off2"),
    )
    .await
    .unwrap_err();
    assert!(format!("{err:?}").contains("55P03"), "{err:?}");
    other.rollback().await.unwrap();
    tx.commit().await.unwrap();
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// A generator that gives no ID, at any of the write's calls, is
/// `Id(...)`, and the savepoint takes back every row written before it.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn a_failing_generator_leaves_no_binding_write() {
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

/// Every binding write runs only under `READ COMMITTED`.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn binding_writes_run_only_at_read_committed() {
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

/// No error's `Display` or `Debug` quotes a key, a tenant, a binding, a
/// source, a principal, a name of the request or a generated ID.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn binding_errors_omit_ids_keys_and_names() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(0x5ec7);
    let generated = SequentialIds::with_seed(0x5ec7);
    let mut errors = Vec::new();
    let mut collect = |result: Result<Gated<AuditEvent>, AdminWriteError>| {
        if let Err(err) = result {
            errors.push(err);
        }
    };
    for write in WRITES {
        collect(run_gated(&pool, &ids, (write, "key-marker-7f3a", "marker-7f3a"), ACK).await);
        collect(run_gated(&pool, &ids, (write, KEY_TRUST_A, "marker-7f3a"), false).await);
    }
    set_tenant(&pool, "ten_a", Status::Disabled).await;
    for write in WRITES {
        collect(run_gated(&pool, &ids, (write, KEY_TRUST_A, "marker-7f3a"), ACK).await);
    }
    set_tenant(&pool, "ten_a", Status::Enabled).await;
    let r = request(KEY_TRUST_A, &ids);
    for gate in [true, false] {
        set_policy(&pool, gate, false).await;
        if gate {
            for write in WRITES {
                collect(run_gated(&pool, &ids, (write, KEY_TRUST_A, "marker-7f3a"), ACK).await);
            }
        }
        let mut tx = pool.begin().await.unwrap();
        for id in ["bnd-marker-7f3a", "bnd_1", "bnd_ref"] {
            let revision = if id == "bnd_ref" { 2 } else { 1 };
            collect(
                admin::delete_principal_binding(&mut tx, &r, ("ten_a", id, revision), ACK)
                    .await
                    .map(gated_event),
            );
        }
        // The pending request reads the source and the principal as the
        // applied create does: the same refusals, on either path.
        for (source, workload) in [("src_b", "wld_1"), ("src_a", "wld_b")] {
            let new = BindingCreate {
                trust_source_id: source.into(),
                workload_principal_id: workload.into(),
                ..binding_create("binding-bnd_1", Status::Enabled)
            };
            collect(
                admin::create_principal_binding(&mut tx, &r, "ten_a", &new, ACK)
                    .await
                    .map(gated_event),
            );
        }
        tx.commit().await.unwrap();
    }
    for (n, failing) in [(1, IdError::SourceFailed), (2, IdError::Exhausted)] {
        let shared = SequentialIds::with_seed(0x5ec8);
        let ids = FailingIds::new(&shared, n, failing);
        collect(
            run_gated(
                &pool,
                &ids,
                (Write::Create, KEY_TRUST_A, "marker-7f3a"),
                ACK,
            )
            .await,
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
        "bnd_",
        "src_",
        "wld_",
        "grt_",
        "adm_",
        "crd_",
    ]
    .into_iter()
    .map(Into::into)
    .collect();
    for kind in [IdKind::PrincipalBinding, IdKind::AuditEvent] {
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
/// its own checks): another tenant's binding is `NotFound`, another
/// revision `StaleRevision`, an enabled binding the `0006` `Guard`, a
/// binding a grant names the foreign key's `Invariant`, each deleting
/// nothing; a disabled, unreferenced binding goes. The operation
/// references are the service's: the registry deletes a binding an open
/// operation names.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn the_registry_binding_delete_checks_tenant_revision_guard_and_key() {
    let (db, pool) = seeded().await;
    let before = snapshot(&pool).await;
    let bnd_ref = binding(&pool, "bnd_ref").await.revision;
    for (tenant, id, revision, expected) in [
        ("ten_b", "bnd_off", 1, "NotFound"),
        ("ten_a", "bnd_b", 1, "NotFound"),
        ("ten_a", "bnd_none", 1, "NotFound"),
        ("ten_a", "bnd_off", 2, "StaleRevision"),
        ("ten_a", "bnd_1", 1, "Guard"),
        (
            "ten_a",
            "bnd_ref",
            bnd_ref,
            "Invariant { kind: ForeignKey, constraint: Some(\"service_grant_binding_binding_id_fkey\") }",
        ),
    ] {
        let mut tx = pool.begin().await.unwrap();
        refused(
            registry::test_support::delete_principal_binding(&mut *tx, tenant, id, revision).await,
            expected,
        );
        tx.rollback().await.unwrap();
    }
    assert_eq!(snapshot(&pool).await, before);
    let mut tx = pool.begin().await.unwrap();
    operation(
        &mut tx,
        ("op_add", "ten_a", ADD),
        json!({"binding_id": "bnd_op"}),
        Some(DAY),
    )
    .await;
    for id in ["bnd_off", "bnd_op"] {
        registry::test_support::delete_principal_binding(&mut *tx, "ten_a", id, 1)
            .await
            .unwrap_or_else(|err| panic!("{id}: {err:?}"));
    }
    tx.commit().await.unwrap();
    let left: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM principal_binding WHERE id IN ('bnd_off', 'bnd_op')",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(left, 0);
    db.drop([pool]).await;
}
