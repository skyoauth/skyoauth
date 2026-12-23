//! A43 through the audited admin writers: tenant B's admins write, assign or
//! grant on an audience. Expected: an audience and its assignments are
//! instance objects that only instance `security_admin` registers, assigns
//! or changes (identity-registry IR-070, the role table of §5.2;
//! public-api API-147), so tenants do not self-assign an existing audience
//! or create a competing registration (IR-071; T14.1, "scoped tenant admins
//! cannot self-assign or shadow another audience"); a grant's audiences are
//! the tenant's own `trust_admin`'s write (the role table; workload admin
//! routes proposal, the writers table), and no role implies another
//! (API-120); a grant may name an audience only through a same-tenant
//! assignment (IR-080; T14.2).
//!
//! **A43 partial: the tenant-admin negative at the library writers only;
//! A43 M1a stays planned (scope "write").** These tests are registered on
//! A43's planned M1a stage, beside `security::a43`'s, so they are no
//! evidence for it: the reporter lists their results as not counted. They
//! call the audited writers of `skyoauth_service::admin`
//! (`create_resource_server`, `create_audience_tenant_assignment`,
//! `update_audience_tenant_assignment`, `add_service_grant_resource_server`)
//! against a real PostgreSQL, one fresh database per test, with
//! `widening_second_approver` off, and compare the whole database before and
//! after each refused call ([`super::ledger`]: every table's rows and the
//! audit chain head). Every call runs in a transaction of its own that is
//! committed, after a check that it is not aborted, whatever the writer
//! returned, so a refusal that left a row in its savepoint would show.
//!
//! The fixture is local ([`fixture`], written with `registry::test_support`):
//! the bootstrapped instance, whose first operator is the instance
//! `security_admin` ([`SEC`]); tenants `ten_a` and `ten_b`, each with a
//! workload, a GitHub source, a binding and a direct grant on its own
//! audience; resource servers `rs_a` (assigned to A), `rs_b` and `rs_b2`
//! (assigned to B) and `rs_free` (assigned to no tenant); and the operators
//! of [`Op`]: each tenant role of B alone and all four together, A's
//! `trust_admin`, an instance `auditor` and a key with no credential.
//!
//! - **Negative, registering an audience.** Every operator but the instance
//!   `security_admin` asks `create_resource_server` for A's audience (a
//!   shadow), for the unassigned audience and for an audience never
//!   registered (a self-registration): each is `AdminWriteError::Unauthorized`
//!   and writes nothing; the instance `security_admin`'s create of the new
//!   audience applies, the control
//!   (`a43_neg_tenant_admin_cannot_register_or_shadow_an_audience`).
//! - **Negative, assigning an audience.** The same operators ask
//!   `create_audience_tenant_assignment` for A's audience to B (a
//!   self-assignment of an existing audience), the unassigned audience to
//!   B and to A: each `Unauthorized`, nothing written; the instance
//!   `security_admin`'s assignment of the unassigned audience to B applies
//!   (`a43_neg_tenant_admin_cannot_self_assign_an_audience`).
//! - **Negative, changing an assignment.** The same operators ask
//!   `update_audience_tenant_assignment` to widen B's own assignment of
//!   `rs_b` to every profile and scope of the resource server, to widen A's
//!   assignment of `rs_a`, and to disable A's (status only): each
//!   `Unauthorized`, nothing written; the instance `security_admin`'s
//!   widening of B's assignment applies
//!   (`a43_neg_tenant_admin_cannot_change_an_assignment`).
//! - **Negative, a grant's audience.** `add_service_grant_resource_server`
//!   on B's grant, adding `rs_b2` (an audience B is assigned), by every
//!   operator that is not B's `trust_admin`: B's `client_admin`,
//!   `provider_admin` and `auditor`, A's `trust_admin`, the instance
//!   `security_admin` (no tenant role), the instance `auditor` and the
//!   unknown key; and B's `trust_admin`, and the operator with every role
//!   of B, on A's grant under `ten_a`, adding `rs_a2` (an audience A is
//!   assigned, not yet on the grant). Each is `Unauthorized`, acknowledged as widening or not (the
//!   authorization comes before the flag), and writes nothing. B's
//!   `trust_admin` adding A's audience, or the unassigned one, to B's own
//!   grant is refused by the assignment key,
//!   `Invariant { ForeignKey, service_grant_resource_server_assignment_fkey }`,
//!   compared by variant, kind and constraint, and writes nothing; B's
//!   `trust_admin` adding `rs_b2` applies, and A's adding `rs_a2`, the
//!   controls
//!   (`a43_neg_grant_audience_add_needs_its_tenants_trust_admin`).
//! - **Positive.** Each writer applied by its own role reads back as
//!   written, appends one audit event of its action, actor and object at
//!   the next chain sequence, and changes only its own tables: a resource
//!   server and its assignment to B by the instance `security_admin`, B's
//!   assignment widened at revision 2, and the new audience added to B's
//!   grant by B's `trust_admin` (outcome `success_widening`, the toggle
//!   off; IR-052), in B's audit scope
//!   (`a43_pos_instance_and_tenant_admins_write_their_own_audience_records`).
//!
//! # Not covered here
//!
//! - **The endpoint negative.** No admin route serves these four writers
//!   (the workload admin routes proposal's S10a slices); the refusals here
//!   are typed library errors, not wire answers. The tenant-admin negative
//!   at the T13.8 endpoints (T13.2's scoped roles, API-147) is unowned until
//!   the maintainer rules between widening A43's harness (PG and RB, no
//!   operator endpoint) and crediting it to A22 M1a; these tests do not
//!   claim it.
//! - **The gate on.** With `widening_second_approver` on, a grant's
//!   audience add by B's `trust_admin` goes pending; its refusal of A's
//!   audience before an operation is stored, and the approve's recheck, are
//!   not tested here. The authorization refusals come before the mode, so
//!   they do not depend on it.
//! - **The other writers of an audience** through `admin`
//!   (`update_resource_server`, `disable_resource_server`,
//!   `disable_audience_tenant_assignment`, the checker writers,
//!   `create_service_grant`, `create_service_principal`,
//!   `add_service_identity_resource_server`), and revoked credentials,
//!   disabled operators and disabled bindings. Every writer's role refusal
//!   is in the service tests (`every_write_refuses_every_other_operator`,
//!   `every_list_write_refuses_every_other_operator`), which are no
//!   scenario tests; the registry-level refusals are `security::a43`'s and
//!   A29's.
//!
//! # Overlap
//!
//! `a49_neg_a_refused_create_consumes_no_id` refuses one `trust_admin`'s
//! `create_resource_server`, for the ID generator; the demo journey M1a-2
//! (step 9) shows it as a walk-through, not evidence.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use serde_json::json;
use skyoauth_scenarios::pg::TestDb;
use skyoauth_service::{
    admin::{self, AdminRequest, AdminWriteError, AssignmentCreate, Audited, ResourceServerCreate},
    ids::test_support::SequentialIds,
    operation::{Gated, OUTCOME_SUCCESS, OUTCOME_SUCCESS_WIDENING},
    persistence::{
        PgPool,
        registry::{
            self, ActivationState, AdminRole, AssertionProfile, AudienceTenantAssignment,
            AudienceTenantAssignmentChanges, AuditActor, AuditEvent, BindingProfile,
            BootstrapRequest, GrantMode, InvariantKind, JsonObject, NewAdminCredential,
            NewAdminIdentity, NewAdminRoleBinding, NewAudienceTenantAssignment, NewPrincipal,
            NewPrincipalBinding, NewResourceServer, NewServiceGrant, NewTenant, NewTrustSource,
            PrincipalKind, Profile, RegistryError, ReplayMode, ResourceServer, Status,
            TrustSourceKind, bootstrap_instance,
        },
    },
};
use sqlx::{Postgres, Transaction};

use super::egress_fixture::Egress;
use super::ledger::{Ledger, assert_unchanged, changed_tables, ledger};

const GITHUB_ISSUER: &str = "https://token.actions.githubusercontent.com";
const TEN_A: &str = "ten_a";
const TEN_B: &str = "ten_b";
/// A's audience: assigned to A only.
const RS_A: &str = "rs_a";
const AUD_A: &str = "https://api-a.a43.example";
/// A's second audience: assigned to A, on no grant.
const RS_A2: &str = "rs_a2";
/// B's audience on B's grant in the fixture.
const RS_B: &str = "rs_b";
/// B's second audience: assigned to B, on no grant.
const RS_B2: &str = "rs_b2";
/// Registered, assigned to no tenant.
const RS_FREE: &str = "rs_free";
const AUD_FREE: &str = "https://unassigned.a43.example";
/// Never registered before a test registers it.
const AUD_NEW: &str = "https://new.a43.example";
const ASSIGNMENT_A: &str = "ata_a";
const ASSIGNMENT_B: &str = "ata_b";
const GRANT_A: &str = "grt_a";
const GRANT_B: &str = "grt_b";
const GRANT_ASSIGNMENT_KEY: &str = "service_grant_resource_server_assignment_fkey";

/// An operator of the fixture, by its credential key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    /// The bootstrapped first operator: instance `security_admin` only.
    Sec,
    TrustB,
    ClientB,
    ProviderB,
    AuditorB,
    /// `trust_admin`, `client_admin`, `provider_admin` and `auditor` of B.
    AllRolesB,
    TrustA,
    /// Instance `auditor`.
    AuditorInstance,
    /// A key no credential has.
    Unknown,
}

const SEC: Op = Op::Sec;

/// An operator's role bindings: each role with its tenant, `None` for the
/// instance.
type Bindings = Vec<(AdminRole, Option<&'static str>)>;

impl Op {
    fn key(self) -> &'static str {
        match self {
            Op::Sec => "spki-sha256:a43-sec",
            Op::TrustB => "spki-sha256:a43-trust-b",
            Op::ClientB => "spki-sha256:a43-client-b",
            Op::ProviderB => "spki-sha256:a43-provider-b",
            Op::AuditorB => "spki-sha256:a43-auditor-b",
            Op::AllRolesB => "spki-sha256:a43-all-b",
            Op::TrustA => "spki-sha256:a43-trust-a",
            Op::AuditorInstance => "spki-sha256:a43-auditor-i",
            Op::Unknown => "spki-sha256:a43-unknown",
        }
    }

    /// The operator's ID and its role bindings; `None` for [`Op::Sec`],
    /// which bootstrap writes, and [`Op::Unknown`], which has no rows.
    fn bindings(self) -> Option<(&'static str, Bindings)> {
        let b = Some(TEN_B);
        Some(match self {
            Op::Sec | Op::Unknown => return None,
            Op::TrustB => ("adm_trust_b", vec![(AdminRole::TrustAdmin, b)]),
            Op::ClientB => ("adm_client_b", vec![(AdminRole::ClientAdmin, b)]),
            Op::ProviderB => ("adm_provider_b", vec![(AdminRole::ProviderAdmin, b)]),
            Op::AuditorB => ("adm_auditor_b", vec![(AdminRole::Auditor, b)]),
            Op::AllRolesB => (
                "adm_all_b",
                vec![
                    (AdminRole::TrustAdmin, b),
                    (AdminRole::ClientAdmin, b),
                    (AdminRole::ProviderAdmin, b),
                    (AdminRole::Auditor, b),
                ],
            ),
            Op::TrustA => ("adm_trust_a", vec![(AdminRole::TrustAdmin, Some(TEN_A))]),
            Op::AuditorInstance => ("adm_auditor_i", vec![(AdminRole::Auditor, None)]),
        })
    }
}

/// Every operator that may not perform an instance write: every tenant
/// role, alone and all together, either tenant's, the instance `auditor`
/// and an unknown key.
const NOT_SECURITY_ADMIN: [Op; 8] = [
    Op::TrustB,
    Op::ClientB,
    Op::ProviderB,
    Op::AuditorB,
    Op::AllRolesB,
    Op::TrustA,
    Op::AuditorInstance,
    Op::Unknown,
];

/// Every operator that may not change B's grant: B's other tenant roles,
/// A's `trust_admin`, the instance `security_admin` without a tenant role,
/// the instance `auditor` and an unknown key.
const NOT_TRUST_ADMIN_OF_B: [Op; 7] = [
    Op::ClientB,
    Op::ProviderB,
    Op::AuditorB,
    Op::TrustA,
    Op::Sec,
    Op::AuditorInstance,
    Op::Unknown,
];

fn at(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_795_000_000 + seconds)
}

fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| value.to_string()).collect()
}

struct Fixture {
    db: TestDb,
    pool: PgPool,
    ids: SequentialIds,
}

impl Fixture {
    fn request(&self, op: Op) -> AdminRequest<'_> {
        AdminRequest {
            public_identity: op.key(),
            ids: &self.ids,
            now: at(10),
        }
    }

    async fn drop(self) {
        self.db.drop([self.pool]).await;
    }
}

/// Runs `steps` in a transaction of its own, checks that the transaction
/// is still usable (a statement that failed outside the writer's savepoint
/// would have aborted it) and commits it whatever `steps` returned.
async fn committed<T>(
    pool: &PgPool,
    steps: impl AsyncFnOnce(&mut Transaction<'_, Postgres>) -> Result<T, AdminWriteError>,
) -> Result<T, AdminWriteError> {
    let mut transaction = pool.begin().await.unwrap();
    let result = steps(&mut transaction).await;
    sqlx::query("SELECT 1")
        .execute(&mut *transaction)
        .await
        .expect("the writer left its transaction aborted");
    transaction.commit().await.unwrap();
    result
}

#[track_caller]
fn assert_unauthorized<T: std::fmt::Debug>(what: &str, result: Result<T, AdminWriteError>) {
    assert!(
        matches!(result, Err(AdminWriteError::Unauthorized)),
        "{what}: {result:?}"
    );
}

/// Panics, naming `what`, unless the database is as `before` left it.
async fn assert_nothing_written(pool: &PgPool, what: &str, before: &Ledger) {
    assert_unchanged(what, before, &ledger(pool).await);
}

async fn operator(pool: &PgPool, op: Op) {
    let Some((admin, bindings)) = op.bindings() else {
        return;
    };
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
            public_identity: op.key().into(),
            trust_anchor_ref: "deployment/operator-ca".into(),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    for (index, (role, tenant)) in bindings.into_iter().enumerate() {
        registry::test_support::create_admin_role_binding(
            pool,
            &NewAdminRoleBinding {
                id: format!("rb_{admin}_{index}"),
                admin_id: admin.into(),
                role,
                tenant_id: tenant.map(Into::into),
                status: Status::Enabled,
            },
        )
        .await
        .unwrap();
    }
}

/// The narrow terms of every fixture assignment: `wif` and `read`, schema
/// version 1, within the resource server's `wif`, `human_cli`, `read`,
/// `write`, 1 and 2.
fn narrow() -> AudienceTenantAssignmentChanges {
    AudienceTenantAssignmentChanges {
        allowed_profiles: vec![Profile::Wif],
        allowed_scopes: strings(&["read"]),
        constraint_versions: vec![json!(1)],
        status: Status::Enabled,
    }
}

/// Every profile, scope and schema version of the resource server.
fn wide() -> AudienceTenantAssignmentChanges {
    AudienceTenantAssignmentChanges {
        allowed_profiles: vec![Profile::Wif, Profile::HumanCli],
        allowed_scopes: strings(&["read", "write"]),
        constraint_versions: vec![json!(1), json!(2)],
        status: Status::Enabled,
    }
}

fn server_create(audience: &str) -> ResourceServerCreate {
    ResourceServerCreate {
        audience: audience.into(),
        name: "API".into(),
        allowed_profiles: vec![Profile::Wif, Profile::HumanCli],
        scopes: strings(&["read", "write"]),
        constraint_versions: vec![json!(1), json!(2)],
        status: Status::Enabled,
    }
}

fn assignment_create(resource_server_id: &str, tenant_id: &str) -> AssignmentCreate {
    let terms = narrow();
    AssignmentCreate {
        resource_server_id: resource_server_id.into(),
        tenant_id: tenant_id.into(),
        allowed_profiles: terms.allowed_profiles,
        allowed_scopes: terms.allowed_scopes,
        constraint_versions: terms.constraint_versions,
        status: Status::Enabled,
    }
}

fn github_source(tenant: &str, suffix: &str) -> NewTrustSource {
    NewTrustSource {
        id: format!("src_{suffix}"),
        tenant_id: tenant.into(),
        name: "github".into(),
        kind: TrustSourceKind::OidcDiscovery,
        exact_issuer: GITHUB_ISSUER.into(),
        discovery_url: Some(format!("{GITHUB_ISSUER}/.well-known/openid-configuration")),
        jwks_keyset_id: None,
        cluster_id: None,
        token_review_endpoint: None,
        ca_bundle_ref: None,
        ca_fingerprint: None,
        reviewer_credential_ref: None,
        review_timeout_ms: None,
        audiences: strings(&["https://skyoauth.example"]),
        algorithms: Some(strings(&["RS256"])),
        proof_bounds: JsonObject::new(),
        assertion_profile: AssertionProfile::ReusableJwt,
        stale_revocation_acknowledged: None,
        replay_mode: ReplayMode::Reusable,
        status: Status::Enabled,
    }
}

/// The bootstrapped instance, the two tenants with their records, the four
/// resource servers, the three assignments and the operators (module
/// docs). The GitHub sources' destination is allowed through the audited
/// egress writer, by [`SEC`].
async fn fixture() -> Fixture {
    let db = TestDb::create().await;
    let pool = db.pool().await;
    let mut transaction = pool.begin().await.unwrap();
    bootstrap_instance(
        &mut transaction,
        &BootstrapRequest {
            instance_id: "019a9f3c-5b2e-7c41-9d8e-000000000a43",
            admin_id: "adm_sec",
            credential_id: "crd_sec",
            public_identity: SEC.key(),
            trust_anchor_ref: "deployment/operator-ca",
            binding_id: "rb_sec",
            recovery_public_key: &SigningKey::from_bytes(&[0x43; 32])
                .verifying_key()
                .to_bytes(),
            audit_event_id: "aud_a43_bootstrap",
            now: at(0),
        },
    )
    .await
    .unwrap();
    transaction.commit().await.unwrap();
    for (id, suffix) in [(TEN_A, "a"), (TEN_B, "b")] {
        registry::test_support::create_tenant(
            &pool,
            &NewTenant {
                id: id.into(),
                name: format!("Tenant {suffix}"),
                secret_namespace: format!("ns_{suffix}"),
                status: Status::Enabled,
            },
        )
        .await
        .unwrap();
    }
    for op in NOT_SECURITY_ADMIN {
        operator(&pool, op).await;
    }
    for (id, audience) in [
        (RS_A, AUD_A),
        (RS_A2, "https://api-a2.a43.example"),
        (RS_B, "https://api-b.a43.example"),
        (RS_B2, "https://api-b2.a43.example"),
        (RS_FREE, AUD_FREE),
    ] {
        let create = server_create(audience);
        registry::test_support::create_resource_server(
            &pool,
            &NewResourceServer {
                id: id.into(),
                audience: create.audience,
                name: create.name,
                allowed_profiles: create.allowed_profiles,
                scopes: create.scopes,
                constraint_versions: create.constraint_versions,
                status: Status::Enabled,
            },
        )
        .await
        .unwrap();
    }
    for (id, resource_server_id, tenant_id) in [
        (ASSIGNMENT_A, RS_A, TEN_A),
        (ASSIGNMENT_B, RS_B, TEN_B),
        ("ata_a2", RS_A2, TEN_A),
        ("ata_b2", RS_B2, TEN_B),
    ] {
        let create = assignment_create(resource_server_id, tenant_id);
        registry::test_support::create_audience_tenant_assignment(
            &pool,
            &NewAudienceTenantAssignment {
                id: id.into(),
                resource_server_id: create.resource_server_id,
                tenant_id: create.tenant_id,
                allowed_profiles: create.allowed_profiles,
                allowed_scopes: create.allowed_scopes,
                constraint_versions: create.constraint_versions,
                status: Status::Enabled,
            },
        )
        .await
        .unwrap();
    }
    let egress = Egress::adopt(SEC.key());
    for (tenant, suffix, audience, grant) in
        [(TEN_A, "a", RS_A, GRANT_A), (TEN_B, "b", RS_B, GRANT_B)]
    {
        let workload = format!("wld_{suffix}");
        registry::test_support::create_principal(
            &pool,
            &NewPrincipal {
                id: workload.clone(),
                tenant_id: tenant.into(),
                kind: PrincipalKind::Workload,
                name: "ci".into(),
                status: Status::Enabled,
            },
        )
        .await
        .unwrap();
        let source = github_source(tenant, suffix);
        egress.allow_destinations(&pool, &source).await;
        registry::test_support::create_trust_source(&pool, &source)
            .await
            .unwrap();
        let binding = format!("bnd_{suffix}");
        registry::test_support::create_principal_binding(
            &pool,
            &NewPrincipalBinding {
                id: binding.clone(),
                tenant_id: tenant.into(),
                name: "release".into(),
                trust_source_id: source.id.clone(),
                profile: BindingProfile::GithubProduction,
                claim_match_policy: super::grant_fixture::github_policy(),
                workload_principal_id: workload.clone(),
                status: Status::Enabled,
            },
        )
        .await
        .unwrap();
        registry::test_support::create_service_grant(
            &pool,
            &NewServiceGrant {
                id: grant.into(),
                tenant_id: tenant.into(),
                name: "deploy".into(),
                actor_principal_id: workload,
                target_service_id: None,
                mode: GrantMode::Direct,
                scopes: strings(&["read"]),
                default_scopes: Some(strings(&["read"])),
                resource_constraints: JsonObject::new(),
                max_ttl: 300,
                valid_until: None,
                status: Status::Enabled,
                activation_state: ActivationState::NotRequired,
                allowed_binding_ids: vec![binding],
                resource_server_ids: strings(&[audience]),
            },
        )
        .await
        .unwrap();
    }
    Fixture {
        db,
        pool,
        ids: SequentialIds::with_seed(0x0a43_0000),
    }
}

async fn create_server(
    f: &Fixture,
    op: Op,
    audience: &str,
) -> Result<Audited<ResourceServer>, AdminWriteError> {
    let request = f.request(op);
    let new = server_create(audience);
    committed(&f.pool, async |tx| {
        admin::create_resource_server(tx, &request, &new).await
    })
    .await
}

async fn create_assignment(
    f: &Fixture,
    op: Op,
    resource_server_id: &str,
    tenant_id: &str,
) -> Result<Audited<AudienceTenantAssignment>, AdminWriteError> {
    let request = f.request(op);
    let new = assignment_create(resource_server_id, tenant_id);
    committed(&f.pool, async |tx| {
        admin::create_audience_tenant_assignment(tx, &request, &new).await
    })
    .await
}

async fn update_assignment(
    f: &Fixture,
    op: Op,
    id: &str,
    changes: &AudienceTenantAssignmentChanges,
) -> Result<Audited<AudienceTenantAssignment>, AdminWriteError> {
    let request = f.request(op);
    committed(&f.pool, async |tx| {
        admin::update_audience_tenant_assignment(tx, &request, id, 1, changes).await
    })
    .await
}

async fn add_grant_audience(
    f: &Fixture,
    op: Op,
    (tenant_id, grant_id): (&str, &str),
    resource_server_id: &str,
    acknowledge_widening: bool,
) -> Result<Gated<Audited<registry::ServiceGrant>>, AdminWriteError> {
    let request = f.request(op);
    committed(&f.pool, async |tx| {
        admin::add_service_grant_resource_server(
            tx,
            &request,
            (tenant_id, grant_id, 1),
            resource_server_id,
            acknowledge_widening,
        )
        .await
    })
    .await
}

/// Checks an applied write's event (its action, operator actor and object,
/// its tenant scope and outcome, at the chain's next sequence, which is now
/// its head) and that the write changed exactly `tables` since `before`.
/// Returns the ledger after it.
async fn assert_applied(
    pool: &PgPool,
    (before, tables): (Ledger, &[&str]),
    event: &AuditEvent,
    (action, actor, object_id): (&str, &str, &str),
    (tenant_id, outcome): (Option<&str>, &str),
) -> Ledger {
    assert_eq!(event.action, action);
    assert_eq!(event.actor, AuditActor::Operator(actor.into()));
    assert_eq!(event.object_id, object_id);
    assert_eq!(event.tenant_id.as_deref(), tenant_id);
    assert_eq!(event.outcome, outcome);
    assert_eq!(event.sequence, before.head + 1);
    let after = ledger(pool).await;
    assert_eq!(after.head, event.sequence);
    assert_eq!(changed_tables(&before, &after), tables, "{action}");
    after
}

/// The stored form of an assignment of `terms`.
fn stored_assignment(
    (id, resource_server_id, tenant_id): (&str, &str, &str),
    terms: AudienceTenantAssignmentChanges,
    revision: i64,
) -> AudienceTenantAssignment {
    AudienceTenantAssignment {
        id: id.into(),
        resource_server_id: resource_server_id.into(),
        tenant_id: tenant_id.into(),
        allowed_profiles: terms.allowed_profiles,
        allowed_scopes: terms.allowed_scopes,
        constraint_versions: terms.constraint_versions,
        status: terms.status,
        revision,
    }
}

#[tokio::test]
async fn a43_neg_tenant_admin_cannot_register_or_shadow_an_audience() {
    let f = fixture().await;
    let before = ledger(&f.pool).await;
    for op in NOT_SECURITY_ADMIN {
        for audience in [AUD_A, AUD_FREE, AUD_NEW] {
            let what = format!("create_resource_server({audience}) by {op:?}");
            assert_unauthorized(&what, create_server(&f, op, audience).await);
            assert_nothing_written(&f.pool, &what, &before).await;
        }
    }
    let applied = create_server(&f, SEC, AUD_NEW).await.unwrap();
    assert_eq!(applied.row.audience, AUD_NEW);
    f.drop().await;
}

#[tokio::test]
async fn a43_neg_tenant_admin_cannot_self_assign_an_audience() {
    let f = fixture().await;
    let before = ledger(&f.pool).await;
    for op in NOT_SECURITY_ADMIN {
        for (resource_server_id, tenant_id) in [(RS_A, TEN_B), (RS_FREE, TEN_B), (RS_FREE, TEN_A)] {
            let what = format!(
                "create_audience_tenant_assignment({resource_server_id}, {tenant_id}) by {op:?}"
            );
            let result = create_assignment(&f, op, resource_server_id, tenant_id).await;
            assert_unauthorized(&what, result);
            assert_nothing_written(&f.pool, &what, &before).await;
        }
    }
    let applied = create_assignment(&f, SEC, RS_FREE, TEN_B).await.unwrap();
    assert_eq!(
        (
            applied.row.resource_server_id.as_str(),
            applied.row.tenant_id.as_str()
        ),
        (RS_FREE, TEN_B)
    );
    f.drop().await;
}

#[tokio::test]
async fn a43_neg_tenant_admin_cannot_change_an_assignment() {
    let f = fixture().await;
    let before = ledger(&f.pool).await;
    let disable = AudienceTenantAssignmentChanges {
        status: Status::Disabled,
        ..narrow()
    };
    for op in NOT_SECURITY_ADMIN {
        for (id, changes, label) in [
            (ASSIGNMENT_B, wide(), "widen B's own"),
            (ASSIGNMENT_A, wide(), "widen A's"),
            (ASSIGNMENT_A, disable.clone(), "disable A's"),
        ] {
            let what = format!("update_audience_tenant_assignment({label}) by {op:?}");
            assert_unauthorized(&what, update_assignment(&f, op, id, &changes).await);
            assert_nothing_written(&f.pool, &what, &before).await;
        }
    }
    let applied = update_assignment(&f, SEC, ASSIGNMENT_B, &wide())
        .await
        .unwrap();
    assert_eq!(applied.row.allowed_scopes, wide().allowed_scopes);
    f.drop().await;
}

#[tokio::test]
async fn a43_neg_grant_audience_add_needs_its_tenants_trust_admin() {
    let f = fixture().await;
    let before = ledger(&f.pool).await;
    let mut attempts = Vec::new();
    for op in NOT_TRUST_ADMIN_OF_B {
        attempts.push((op, (TEN_B, GRANT_B), RS_B2));
    }
    // B's trust_admin, and the operator with every role of B, in A: an add
    // that A's own trust_admin can make (the control below).
    for op in [Op::TrustB, Op::AllRolesB] {
        attempts.push((op, (TEN_A, GRANT_A), RS_A2));
    }
    for (op, target, resource_server_id) in attempts {
        for acknowledge in [true, false] {
            let what = format!(
                "add_service_grant_resource_server({target:?}, {resource_server_id}, \
                 acknowledged {acknowledge}) by {op:?}"
            );
            let result = add_grant_audience(&f, op, target, resource_server_id, acknowledge).await;
            assert_unauthorized(&what, result);
            assert_nothing_written(&f.pool, &what, &before).await;
        }
    }
    // B's own trust_admin naming an audience B is not assigned on B's grant:
    // A's, and the unassigned one.
    for op in [Op::TrustB, Op::AllRolesB] {
        for resource_server_id in [RS_A, RS_FREE] {
            let what = format!("B's grant adding {resource_server_id} by {op:?}");
            let result =
                add_grant_audience(&f, op, (TEN_B, GRANT_B), resource_server_id, true).await;
            assert!(
                matches!(
                    result,
                    Err(AdminWriteError::Registry(RegistryError::Invariant {
                        kind: InvariantKind::ForeignKey,
                        constraint: Some(GRANT_ASSIGNMENT_KEY),
                    }))
                ),
                "{what}: {result:?}"
            );
            assert_nothing_written(&f.pool, &what, &before).await;
        }
    }
    let applied = add_grant_audience(&f, Op::TrustB, (TEN_B, GRANT_B), RS_B2, true)
        .await
        .unwrap();
    let Gated::Applied(applied) = applied else {
        panic!("the control went pending: {applied:?}");
    };
    assert_eq!(applied.row.resource_server_ids, strings(&[RS_B, RS_B2]));
    let applied = add_grant_audience(&f, Op::TrustA, (TEN_A, GRANT_A), RS_A2, true)
        .await
        .unwrap();
    let Gated::Applied(applied) = applied else {
        panic!("A's control went pending: {applied:?}");
    };
    assert_eq!(applied.row.resource_server_ids, strings(&[RS_A, RS_A2]));
    f.drop().await;
}

#[tokio::test]
async fn a43_pos_instance_and_tenant_admins_write_their_own_audience_records() {
    let f = fixture().await;
    let instance = (None, OUTCOME_SUCCESS);
    let assignment_tables: &[&str] = &[
        "audience_tenant_assignment",
        "audit_chain_head",
        "audit_event",
    ];

    // A new audience, by the instance security_admin.
    let before = ledger(&f.pool).await;
    let server = create_server(&f, SEC, AUD_NEW).await.unwrap();
    let rs = server.row.id.as_str();
    let stored = registry::get_resource_server(&f.pool, rs).await.unwrap();
    let new = server_create(AUD_NEW);
    let expected = ResourceServer {
        id: rs.into(),
        audience: new.audience,
        name: new.name,
        allowed_profiles: new.allowed_profiles,
        scopes: new.scopes,
        constraint_versions: new.constraint_versions,
        status: Status::Enabled,
        revision: 1,
    };
    assert_eq!((&server.row, &stored), (&expected, &expected));
    let tables: &[&str] = &["audit_chain_head", "audit_event", "resource_server"];
    let action = ("resource_server.create", "adm_sec", rs);
    let before = assert_applied(&f.pool, (before, tables), &server.event, action, instance).await;

    // Its assignment to B, by the instance security_admin.
    let assignment = create_assignment(&f, SEC, rs, TEN_B).await.unwrap();
    let id = assignment.row.id.as_str();
    let stored = registry::get_audience_tenant_assignment(&f.pool, id)
        .await
        .unwrap();
    let expected = stored_assignment((id, rs, TEN_B), narrow(), 1);
    assert_eq!((&assignment.row, &stored), (&expected, &expected));
    let action = ("audience_tenant_assignment.create", "adm_sec", id);
    let before = assert_applied(
        &f.pool,
        (before, assignment_tables),
        &assignment.event,
        action,
        instance,
    )
    .await;

    // B's assignment of rs_b widened, by the instance security_admin.
    let widened = update_assignment(&f, SEC, ASSIGNMENT_B, &wide())
        .await
        .unwrap();
    let stored = registry::get_audience_tenant_assignment(&f.pool, ASSIGNMENT_B)
        .await
        .unwrap();
    let expected = stored_assignment((ASSIGNMENT_B, RS_B, TEN_B), wide(), 2);
    assert_eq!((&widened.row, &stored), (&expected, &expected));
    let action = ("audience_tenant_assignment.update", "adm_sec", ASSIGNMENT_B);
    let before = assert_applied(
        &f.pool,
        (before, assignment_tables),
        &widened.event,
        action,
        instance,
    )
    .await;

    // The new audience added to B's grant, by B's trust_admin.
    let added = add_grant_audience(&f, Op::TrustB, (TEN_B, GRANT_B), rs, true)
        .await
        .unwrap();
    let Gated::Applied(added) = added else {
        panic!("the toggle is off, yet the add went pending: {added:?}");
    };
    let stored = registry::get_service_grant(&f.pool, TEN_B, GRANT_B)
        .await
        .unwrap();
    assert_eq!(added.row, stored);
    let mut audiences = strings(&[RS_B, rs]);
    audiences.sort();
    assert_eq!(
        (stored.resource_server_ids, stored.revision),
        (audiences, 2)
    );
    let tables: &[&str] = &[
        "audit_chain_head",
        "audit_event",
        "service_grant",
        "service_grant_resource_server",
    ];
    let action = ("service_grant.update", "adm_trust_b", GRANT_B);
    let scope = (Some(TEN_B), OUTCOME_SUCCESS_WIDENING);
    assert_applied(&f.pool, (before, tables), &added.event, action, scope).await;
    // A's grant is untouched by B's write.
    let a_grant = registry::get_service_grant(&f.pool, TEN_A, GRANT_A)
        .await
        .unwrap();
    assert_eq!(
        (a_grant.resource_server_ids, a_grant.revision),
        (strings(&[RS_A]), 1)
    );
    f.drop().await;
}
