//! The audited, authorized workload writes of `skyoauth_service::admin` on
//! a real database: for every write, the one role and scope that may
//! perform it and every other that may not (another role, another tenant's
//! role, an instance `auditor`, a revoked credential, a disabled operator,
//! a disabled binding, an unknown credential: no role inherits another),
//! the expected revision, the generated IDs, the audit event (its action,
//! actor, object, tenant and revisions) and the chain, the action of an
//! update, the principal kinds and tenant scope, the isolation level, the
//! locked lookup, and that a refused or failed write, a generator that
//! gives no ID included, leaves nothing behind.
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
mod log_capture;

use std::{
    sync::atomic::{AtomicUsize, Ordering},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use common::TestDb;
use ed25519_dalek::SigningKey;
use log_capture::{Captured, warn};
use serde_json::json;
use skyoauth_service::{
    admin::{
        self, ActionCreate, AdminRequest, AdminWriteError, AssignmentCreate, Audited,
        CheckerChanges, CheckerCreate, GeneratedNamespace, PrincipalCreate, ResourceServerCreate,
        TenantCreate,
    },
    admin_http::{AdminHttpError, from_admin_write},
    algorithm_policy::{AlgorithmPolicy, AlgorithmState, PolicyKey},
    identity::{IdentityError, canonical_public_identity},
    ids::{IdError, IdGenerator, IdKind, test_support::SequentialIds},
    persistence::{
        self, PgPool,
        registry::{
            self, AdminRole, AudienceTenantAssignment, AudienceTenantAssignmentChanges, AuditActor,
            AuditEvent, BootstrapRequest, ChainVerdict, KeyAlgorithm, NewAdminCredential,
            NewAdminIdentity, NewAdminRoleBinding, NewAudienceTenantAssignment, NewPrincipal,
            NewResourceAction, NewResourceServer, NewResourceServerChecker, NewTenant, Principal,
            PrincipalKind, PrincipalPatch, Profile, RegistryError, Rendered, ResourceAction,
            ResourceActionChanges, ResourceServer, ResourceServerChanges, ResourceServerChecker,
            Status, Tenant, TenantPatch, bootstrap_instance, verify_audit_chain,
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

fn micros(micros: u64) -> i64 {
    i64::try_from(T0 + micros).unwrap()
}

/// The instance `security_admin` that may perform every instance write.
const KEY_SEC: &str = "key_sec";
/// The `trust_admin` of `ten_a`, who may perform the principal writes of
/// `ten_a`.
const KEY_TRUST_A: &str = "key_trust_a";
/// The `trust_admin` of `ten_b`.
const KEY_TRUST_B: &str = "key_trust_b";
/// No credential has it.
const KEY_UNKNOWN: &str = "key_unknown";

/// The DER `SubjectPublicKeyInfo` of a P-256 key (`id-ecPublicKey`, named
/// curve, uncompressed point), generated with `openssl genpkey -algorithm
/// EC -pkeyopt ec_paramgen_curve:P-256` and exported with `openssl pkey
/// -pubout -outform DER`; its PEM body is
/// `MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE0MiOvSGD6ffnGhciKbOKaTPw49aB`
/// `RlDZtg60VkOvhIdf1Yf3T5ng5nNMEml/czhJj6N0+o/BDc74uqaizbqp5Q==`. The key
/// a checker create gives.
const P256_SPKI: [u8; 91] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0xd0, 0xc8, 0x8e, 0xbd, 0x21,
    0x83, 0xe9, 0xf7, 0xe7, 0x1a, 0x17, 0x22, 0x29, 0xb3, 0x8a, 0x69, 0x33, 0xf0, 0xe3, 0xd6, 0x81,
    0x46, 0x50, 0xd9, 0xb6, 0x0e, 0xb4, 0x56, 0x43, 0xaf, 0x84, 0x87, 0x5f, 0xd5, 0x87, 0xf7, 0x4f,
    0x99, 0xe0, 0xe6, 0x73, 0x4c, 0x12, 0x69, 0x7f, 0x73, 0x38, 0x49, 0x8f, 0xa3, 0x74, 0xfa, 0x8f,
    0xc1, 0x0d, 0xce, 0xf8, 0xba, 0xa6, 0xa2, 0xcd, 0xba, 0xa9, 0xe5,
];

/// The SHA-256 of [`P256_SPKI`], computed outside this code with
/// `sha256sum`, `openssl dgst -sha256` and Python's `hashlib`, which agree.
const P256_IDENTITY: &str =
    "spki-sha256:ab852f30034f1945fb547e5228559defe8c777b064c2194bc7a1c10b518aa0db";

/// The DER `SubjectPublicKeyInfo` of an Ed25519 key (parameters absent),
/// generated with `openssl genpkey -algorithm ED25519`; as PEM,
/// `MCowBQYDK2VwAyEAUfRYmkzHj6GwuLYsI+tTkGiXTCnuDGoilEBRjZFj8OQ=`. The key
/// a checker rotation gives.
const ED25519_SPKI: [u8; 44] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00, 0x51, 0xf4, 0x58, 0x9a,
    0x4c, 0xc7, 0x8f, 0xa1, 0xb0, 0xb8, 0xb6, 0x2c, 0x23, 0xeb, 0x53, 0x90, 0x68, 0x97, 0x4c, 0x29,
    0xee, 0x0c, 0x6a, 0x22, 0x94, 0x40, 0x51, 0x8d, 0x91, 0x63, 0xf0, 0xe4,
];

/// The SHA-256 of [`ED25519_SPKI`], computed as [`P256_IDENTITY`].
const ED25519_IDENTITY: &str =
    "spki-sha256:280292eab9838fde657039d990410c3525af3bcf2882b2cbee438d905d6e877f";

/// Every enrolled key but the two that authorize something here, and the
/// unknown one: an instance `auditor`; `ten_a`'s `auditor`, `client_admin`
/// and `provider_admin`; a revoked credential, a disabled operator and
/// disabled bindings, each of an operator that holds (or held) both
/// instance `security_admin` and `ten_a`'s `trust_admin`.
const NEITHER: [&str; 8] = [
    "key_aud_i",
    "key_aud_a",
    "key_client_a",
    "key_prov_a",
    "key_revoked",
    "key_disabled",
    "key_bind_off",
    KEY_UNKNOWN,
];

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

fn server(id: &str, audience: &str) -> NewResourceServer {
    NewResourceServer {
        id: id.into(),
        audience: audience.into(),
        name: format!("Server {id}"),
        allowed_profiles: vec![Profile::Wif],
        scopes: vec!["projects:read".into(), "projects:write".into()],
        // The actions of `rs_1` require `project`.
        constraint_versions: vec![project_schema()],
        status: Status::Enabled,
    }
}

/// A resource server schema whose version 1 defines `project`.
fn project_schema() -> serde_json::Value {
    json!({"version": 1, "dimensions": {"project": {"required": true}}})
}

fn assignment(id: &str, resource_server_id: &str, tenant_id: &str) -> NewAudienceTenantAssignment {
    NewAudienceTenantAssignment {
        id: id.into(),
        resource_server_id: resource_server_id.into(),
        tenant_id: tenant_id.into(),
        allowed_profiles: vec![Profile::Wif],
        allowed_scopes: vec!["projects:read".into()],
        constraint_versions: vec![json!(1)],
        status: Status::Enabled,
    }
}

fn action(id: &str, action_name: &str) -> NewResourceAction {
    NewResourceAction {
        id: id.into(),
        resource_server_id: "rs_1".into(),
        action_name: action_name.into(),
        required_scopes: vec!["projects:read".into()],
        accepted_profiles: vec![Profile::Wif],
        required_resource_dimensions: vec!["project".into()],
        live_check_required: true,
        stream_capable: false,
        max_stream_duration_seconds: None,
        max_session_lease_seconds: 15,
        status: Status::Enabled,
    }
}

/// A bootstrapped instance (`adm_first`, key `spki-sha256:first`, an
/// instance `security_admin`), and, written with the bare registry
/// writers:
///
/// - the tenants `ten_a` and `ten_b`, and `ten_c`, which holds nothing (the
///   target of the tenant disable, so that the writes after it run in
///   enabled tenants);
/// - in `ten_a` the workload principals `wld_a` and `wld_a2`, the service
///   principal `svc_a` and the human principal `usr_a`; in `ten_b` the
///   workload principal `wld_b`;
/// - the resource servers `rs_1`, `rs_2` and `rs_3`; the assignments
///   `asgn_a` (`rs_1`, `ten_a`), `asgn_b` (`rs_1`, `ten_b`) and `asgn_a3`
///   (`rs_3`, `ten_a`); the checkers `chk_1` (`rs_1`, tenant set `ten_a`,
///   recorded `ed25519`) and `chk_2` (`rs_1`, recorded `p256`); the actions
///   `act_1` and `act_2` of `rs_1`;
/// - the operators of [`KEY_SEC`], [`KEY_TRUST_A`], [`KEY_TRUST_B`] and
///   [`NEITHER`].
async fn seeded() -> (TestDb, PgPool) {
    let (db, pool) = migrated().await;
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
    for (id, ns) in [("ten_a", "ns_a"), ("ten_b", "ns_b"), ("ten_c", "ns_c")] {
        registry::test_support::create_tenant(
            &pool,
            &NewTenant {
                id: id.into(),
                name: format!("Tenant {id}"),
                secret_namespace: ns.into(),
                status: Status::Enabled,
            },
        )
        .await
        .unwrap();
    }
    for (id, tenant_id, kind) in [
        ("wld_a", "ten_a", PrincipalKind::Workload),
        ("wld_a2", "ten_a", PrincipalKind::Workload),
        ("svc_a", "ten_a", PrincipalKind::Service),
        ("usr_a", "ten_a", PrincipalKind::Human),
        ("wld_b", "ten_b", PrincipalKind::Workload),
    ] {
        registry::test_support::create_principal(
            &pool,
            &NewPrincipal {
                id: id.into(),
                tenant_id: tenant_id.into(),
                kind,
                name: format!("principal-{id}"),
                status: Status::Enabled,
            },
        )
        .await
        .unwrap();
    }
    for (id, audience) in [
        ("rs_1", "https://api1.example"),
        ("rs_2", "https://api2.example"),
        ("rs_3", "https://api3.example"),
    ] {
        registry::test_support::create_resource_server(&pool, &server(id, audience))
            .await
            .unwrap();
    }
    for (id, rs, tenant) in [
        ("asgn_a", "rs_1", "ten_a"),
        ("asgn_b", "rs_1", "ten_b"),
        ("asgn_a3", "rs_3", "ten_a"),
    ] {
        registry::test_support::create_audience_tenant_assignment(
            &pool,
            &assignment(id, rs, tenant),
        )
        .await
        .unwrap();
    }
    for (id, identity, key_algorithm) in [
        ("chk_1", "spki-sha256:chk1", KeyAlgorithm::Ed25519),
        ("chk_2", "spki-sha256:chk2", KeyAlgorithm::P256),
    ] {
        registry::test_support::create_resource_server_checker(
            &pool,
            &NewResourceServerChecker {
                id: id.into(),
                resource_server_id: "rs_1".into(),
                public_mtls_identity: identity.into(),
                key_algorithm,
                status: Status::Enabled,
            },
        )
        .await
        .unwrap();
    }
    registry::test_support::add_resource_server_checker_tenant(&pool, "chk_1", 1, "ten_a")
        .await
        .unwrap();
    for (id, name) in [("act_1", "projects.read"), ("act_2", "projects.list")] {
        registry::test_support::create_resource_action(&pool, &action(id, name))
            .await
            .unwrap();
    }
    let (ten_a, inst) = (Some("ten_a"), None);
    let both = [(SEC, inst), (TRUST, ten_a)];
    operator(&pool, "adm_sec", KEY_SEC, &[(SEC, inst)], true).await;
    operator(&pool, "adm_trust_a", KEY_TRUST_A, &[(TRUST, ten_a)], true).await;
    operator(
        &pool,
        "adm_trust_b",
        KEY_TRUST_B,
        &[(TRUST, Some("ten_b"))],
        true,
    )
    .await;
    operator(
        &pool,
        "adm_aud_i",
        "key_aud_i",
        &[(AdminRole::Auditor, inst)],
        true,
    )
    .await;
    operator(
        &pool,
        "adm_aud_a",
        "key_aud_a",
        &[(AdminRole::Auditor, ten_a)],
        true,
    )
    .await;
    operator(
        &pool,
        "adm_client_a",
        "key_client_a",
        &[(AdminRole::ClientAdmin, ten_a)],
        true,
    )
    .await;
    operator(
        &pool,
        "adm_prov_a",
        "key_prov_a",
        &[(AdminRole::ProviderAdmin, ten_a)],
        true,
    )
    .await;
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

/// Each write of `skyoauth_service::admin`, with a fixed target and input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Write {
    CreateTenant,
    UpdateTenant,
    DisableTenant,
    CreatePrincipal,
    UpdatePrincipal,
    DisablePrincipal,
    CreateResourceServer,
    UpdateResourceServer,
    DisableResourceServer,
    CreateAssignment,
    UpdateAssignment,
    DisableAssignment,
    CreateChecker,
    UpdateChecker,
    DisableChecker,
    AddCheckerTenant,
    RemoveCheckerTenant,
    CreateAction,
    UpdateAction,
    DisableAction,
}

const WRITES: [Write; 20] = [
    Write::CreateTenant,
    Write::UpdateTenant,
    Write::DisableTenant,
    Write::CreatePrincipal,
    Write::UpdatePrincipal,
    Write::DisablePrincipal,
    Write::CreateResourceServer,
    Write::UpdateResourceServer,
    Write::DisableResourceServer,
    Write::CreateAssignment,
    Write::UpdateAssignment,
    Write::DisableAssignment,
    Write::CreateChecker,
    Write::UpdateChecker,
    Write::DisableChecker,
    Write::AddCheckerTenant,
    Write::RemoveCheckerTenant,
    Write::CreateAction,
    Write::UpdateAction,
    Write::DisableAction,
];

impl Write {
    /// Whether the write is a principal write (a `trust_admin` of `ten_a`)
    /// rather than an instance write (instance `security_admin`).
    fn is_principal(self) -> bool {
        matches!(
            self,
            Self::CreatePrincipal | Self::UpdatePrincipal | Self::DisablePrincipal
        )
    }

    /// The key that authorizes the write.
    fn key(self) -> &'static str {
        if self.is_principal() {
            KEY_TRUST_A
        } else {
            KEY_SEC
        }
    }

    /// The operator of [`Self::key`].
    fn admin(self) -> &'static str {
        if self.is_principal() {
            "adm_trust_a"
        } else {
            "adm_sec"
        }
    }

    /// The other key that a write's role in another scope or another role
    /// holds: `ten_b`'s `trust_admin` and instance `security_admin` for a
    /// principal write, `ten_a`'s `trust_admin` for an instance write.
    fn other_keys(self) -> &'static [&'static str] {
        if self.is_principal() {
            &[KEY_TRUST_B, KEY_SEC, "spki-sha256:first"]
        } else {
            &[KEY_TRUST_A, KEY_TRUST_B]
        }
    }

    /// The ID kind of a create, `None` for any other write.
    fn created_kind(self) -> Option<IdKind> {
        match self {
            Self::CreateTenant => Some(IdKind::Tenant),
            Self::CreatePrincipal => Some(IdKind::WorkloadPrincipal),
            Self::CreateResourceServer => Some(IdKind::ResourceServer),
            Self::CreateAssignment => Some(IdKind::AudienceAssignment),
            Self::CreateChecker => Some(IdKind::Checker),
            Self::CreateAction => Some(IdKind::ResourceAction),
            _ => None,
        }
    }

    /// The fixed target of any other write.
    fn target(self) -> &'static str {
        match self {
            Self::UpdateTenant => "ten_a",
            Self::DisableTenant => "ten_c",
            Self::UpdatePrincipal => "wld_a",
            Self::DisablePrincipal => "wld_a2",
            Self::UpdateResourceServer => "rs_1",
            Self::DisableResourceServer => "rs_3",
            Self::UpdateAssignment => "asgn_a",
            Self::DisableAssignment => "asgn_b",
            Self::UpdateChecker | Self::AddCheckerTenant | Self::RemoveCheckerTenant => "chk_1",
            Self::DisableChecker => "chk_2",
            Self::UpdateAction => "act_1",
            Self::DisableAction => "act_2",
            create => panic!("{create:?} has no target"),
        }
    }

    /// The action of the write's audit event.
    fn action(self) -> &'static str {
        match self {
            Self::CreateTenant => "tenant.create",
            Self::UpdateTenant => "tenant.update",
            Self::DisableTenant => "tenant.disable",
            Self::CreatePrincipal => "principal.create",
            Self::UpdatePrincipal => "principal.update",
            Self::DisablePrincipal => "principal.disable",
            Self::CreateResourceServer => "resource_server.create",
            Self::UpdateResourceServer => "resource_server.update",
            Self::DisableResourceServer => "resource_server.disable",
            Self::CreateAssignment => "audience_tenant_assignment.create",
            Self::UpdateAssignment => "audience_tenant_assignment.update",
            Self::DisableAssignment => "audience_tenant_assignment.disable",
            Self::CreateChecker => "resource_server_checker.create",
            Self::UpdateChecker | Self::AddCheckerTenant | Self::RemoveCheckerTenant => {
                "resource_server_checker.update"
            }
            Self::DisableChecker => "resource_server_checker.disable",
            Self::CreateAction => "resource_action.create",
            Self::UpdateAction => "resource_action.update",
            Self::DisableAction => "resource_action.disable",
        }
    }

    /// The event's tenant: the principal's for a principal write, none for
    /// an instance write.
    fn event_tenant(self) -> Option<&'static str> {
        self.is_principal().then_some("ten_a")
    }
}

/// The ID and revision of a written row.
trait Row {
    fn id(&self) -> &str;
    fn revision(&self) -> i64;
}

macro_rules! row {
    ($($type:ty),+) => {$(
        impl Row for $type {
            fn id(&self) -> &str {
                &self.id
            }
            fn revision(&self) -> i64 {
                self.revision
            }
        }
    )+};
}

row!(
    Tenant,
    Principal,
    ResourceServer,
    AudienceTenantAssignment,
    ResourceServerChecker,
    ResourceAction
);

/// A disable's answer, its free-form member rendered.
impl<T: Row> Row for Rendered<T> {
    fn id(&self) -> &str {
        self.row.id()
    }
    fn revision(&self) -> i64 {
        self.row.revision()
    }
}

/// What a successful write returned.
#[derive(Debug)]
struct Done {
    id: String,
    revision: i64,
    event: AuditEvent,
}

fn done<T: Row>(audited: Audited<T>) -> Done {
    Done {
        id: audited.row.id().into(),
        revision: audited.row.revision(),
        event: audited.event,
    }
}

/// The expected revision a call passes: the target's current one, or one
/// that is not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Revision {
    Current,
    Stale,
}

/// The current revision of the target of `write`.
async fn current_revision(pool: &PgPool, write: Write) -> i64 {
    let id = write.target();
    match write {
        Write::UpdateTenant | Write::DisableTenant => {
            registry::get_tenant(pool, id).await.unwrap().revision
        }
        Write::UpdatePrincipal | Write::DisablePrincipal => {
            registry::get_principal(pool, "ten_a", id)
                .await
                .unwrap()
                .revision
        }
        Write::UpdateResourceServer | Write::DisableResourceServer => {
            registry::get_resource_server(pool, id)
                .await
                .unwrap()
                .revision
        }
        Write::UpdateAssignment | Write::DisableAssignment => {
            registry::get_audience_tenant_assignment(pool, id)
                .await
                .unwrap()
                .revision
        }
        Write::UpdateChecker
        | Write::DisableChecker
        | Write::AddCheckerTenant
        | Write::RemoveCheckerTenant => {
            registry::get_resource_server_checker(pool, id)
                .await
                .unwrap()
                .revision
        }
        Write::UpdateAction | Write::DisableAction => {
            registry::get_resource_action(pool, id)
                .await
                .unwrap()
                .revision
        }
        create => panic!("{create:?} has no target"),
    }
}

/// Runs `write` by `key` with the generator `ids`, in a transaction it
/// commits either way.
async fn run(
    pool: &PgPool,
    ids: &dyn IdGenerator,
    write: Write,
    key: &str,
    revision: Revision,
) -> Result<Done, AdminWriteError> {
    let expected = if write.created_kind().is_some() {
        0
    } else {
        let current = current_revision(pool, write).await;
        match revision {
            Revision::Current => current,
            Revision::Stale => current - 1,
        }
    };
    let mut transaction = pool.begin().await.unwrap();
    let result = call(&mut transaction, ids, write, key, expected).await;
    transaction.commit().await.unwrap();
    result
}

/// `write` by `key` at `expected` in `transaction`.
async fn call(
    transaction: &mut Transaction<'_, Postgres>,
    ids: &dyn IdGenerator,
    write: Write,
    key: &str,
    expected: i64,
) -> Result<Done, AdminWriteError> {
    let request = AdminRequest {
        public_identity: key,
        ids,
        now: at(5),
    };
    let request = &request;
    let tx = transaction;
    let id = || write.target();
    Ok(match write {
        Write::CreateTenant => done(
            admin::create_tenant(
                tx,
                request,
                GeneratedNamespace,
                &TenantCreate {
                    name: "Tenant created".into(),
                    status: Status::Enabled,
                },
            )
            .await?,
        ),
        Write::UpdateTenant => done(
            admin::update_tenant(
                tx,
                request,
                id(),
                expected,
                &TenantPatch {
                    name: Some("Tenant A renamed".into()),
                    status: None,
                },
            )
            .await?,
        ),
        Write::DisableTenant => done(admin::disable_tenant(tx, request, id(), expected).await?),
        Write::CreatePrincipal => done(
            admin::create_workload_principal(
                tx,
                request,
                "ten_a",
                &PrincipalCreate {
                    name: "wld-created".into(),
                    status: Status::Enabled,
                },
            )
            .await?,
        ),
        Write::UpdatePrincipal => done(
            admin::update_principal(
                tx,
                request,
                "ten_a",
                id(),
                expected,
                &PrincipalPatch {
                    name: Some("wld-renamed".into()),
                    status: None,
                },
            )
            .await?,
        ),
        Write::DisablePrincipal => {
            done(admin::disable_principal(tx, request, "ten_a", id(), expected).await?)
        }
        Write::CreateResourceServer => done(
            admin::create_resource_server(
                tx,
                request,
                &ResourceServerCreate {
                    audience: "https://created.example".into(),
                    name: "Created".into(),
                    allowed_profiles: vec![Profile::Wif],
                    scopes: vec!["projects:read".into()],
                    constraint_versions: vec![json!({"version": 1, "dimensions": {}})],
                    status: Status::Enabled,
                },
            )
            .await?,
        ),
        Write::UpdateResourceServer => done(
            admin::update_resource_server(
                tx,
                request,
                id(),
                expected,
                &ResourceServerChanges {
                    name: "Server renamed".into(),
                    allowed_profiles: vec![Profile::Wif],
                    scopes: vec!["projects:read".into(), "projects:write".into()],
                    constraint_versions: vec![
                        project_schema(),
                        json!({"version": 2, "dimensions": {}}),
                    ],
                    status: Status::Enabled,
                },
            )
            .await?,
        ),
        Write::DisableResourceServer => {
            done(admin::disable_resource_server(tx, request, id(), expected).await?)
        }
        Write::CreateAssignment => done(
            admin::create_audience_tenant_assignment(
                tx,
                request,
                &AssignmentCreate {
                    resource_server_id: "rs_2".into(),
                    tenant_id: "ten_a".into(),
                    allowed_profiles: vec![Profile::Wif],
                    allowed_scopes: vec!["projects:read".into()],
                    constraint_versions: vec![json!(1)],
                    status: Status::Enabled,
                },
            )
            .await?,
        ),
        Write::UpdateAssignment => done(
            admin::update_audience_tenant_assignment(
                tx,
                request,
                id(),
                expected,
                &AudienceTenantAssignmentChanges {
                    allowed_profiles: vec![Profile::Wif],
                    allowed_scopes: vec!["projects:read".into(), "projects:write".into()],
                    constraint_versions: vec![json!(1)],
                    status: Status::Enabled,
                },
            )
            .await?,
        ),
        Write::DisableAssignment => {
            done(admin::disable_audience_tenant_assignment(tx, request, id(), expected).await?)
        }
        Write::CreateChecker => done(
            admin::create_resource_server_checker(
                tx,
                request,
                &CheckerCreate {
                    resource_server_id: "rs_1".into(),
                    public_key_der: P256_SPKI.to_vec(),
                    status: Status::Enabled,
                },
            )
            .await?,
        ),
        Write::UpdateChecker => done(
            admin::update_resource_server_checker(
                tx,
                request,
                id(),
                expected,
                &CheckerChanges {
                    public_key_der: Some(ED25519_SPKI.to_vec()),
                    status: Status::Enabled,
                },
            )
            .await?,
        ),
        Write::DisableChecker => {
            done(admin::disable_resource_server_checker(tx, request, id(), expected).await?)
        }
        Write::AddCheckerTenant => done(
            admin::add_resource_server_checker_tenant(tx, request, id(), expected, "ten_b").await?,
        ),
        Write::RemoveCheckerTenant => done(
            admin::remove_resource_server_checker_tenant(tx, request, id(), expected, "ten_a")
                .await?,
        ),
        Write::CreateAction => done(
            admin::create_resource_action(
                tx,
                request,
                &ActionCreate {
                    resource_server_id: "rs_1".into(),
                    action_name: "projects.create".into(),
                    required_scopes: vec!["projects:write".into()],
                    accepted_profiles: vec![Profile::Wif],
                    required_resource_dimensions: vec!["project".into()],
                    live_check_required: true,
                    stream_capable: true,
                    max_stream_duration_seconds: Some(60),
                    max_session_lease_seconds: 5,
                    status: Status::Enabled,
                },
            )
            .await?,
        ),
        Write::UpdateAction => done(
            admin::update_resource_action(
                tx,
                request,
                id(),
                expected,
                &ResourceActionChanges {
                    required_scopes: vec!["projects:read".into()],
                    accepted_profiles: vec![Profile::Wif],
                    required_resource_dimensions: vec!["project".into()],
                    live_check_required: false,
                    stream_capable: false,
                    max_stream_duration_seconds: None,
                    max_session_lease_seconds: 15,
                    status: Status::Enabled,
                },
            )
            .await?,
        ),
        Write::DisableAction => {
            done(admin::disable_resource_action(tx, request, id(), expected).await?)
        }
    })
}

fn request<'a>(key: &'a str, ids: &'a dyn IdGenerator) -> AdminRequest<'a> {
    AdminRequest {
        public_identity: key,
        ids,
        now: at(5),
    }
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

    /// How many IDs the write asked for, the failed one included.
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
fn refused<T: std::fmt::Debug>(result: Result<T, AdminWriteError>, expected: &str) {
    match result {
        Ok(value) => panic!("expected {expected}, got Ok({value:?})"),
        Err(err) => assert_eq!(format!("{err:?}"), expected),
    }
}

/// Every row a write of this module may change, as text.
async fn snapshot(pool: &PgPool) -> Vec<String> {
    let mut rows = Vec::new();
    for table in [
        "tenant",
        "principal",
        "resource_server",
        "audience_tenant_assignment",
        "resource_server_checker",
        "resource_server_checker_tenant",
        "resource_action",
        "audit_event",
        "audit_chain_head",
        "admin_identity",
        "admin_credential",
        "admin_role_binding",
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

/// A stored event: ID, tenant, actor, action, object, revisions, outcome
/// and time.
type Event = (
    String,
    Option<String>,
    String,
    String,
    String,
    Option<i64>,
    Option<i64>,
    String,
    i64,
);

/// The last event of the chain.
async fn last_event(pool: &PgPool) -> Event {
    sqlx::query_as(
        "SELECT id, tenant_id, actor, action, object_id, previous_revision, new_revision, \
         outcome, (extract(epoch FROM timestamp) * 1000000)::bigint \
         FROM audit_event ORDER BY sequence DESC LIMIT 1",
    )
    .fetch_one(pool)
    .await
    .unwrap()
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

/// Every write refuses every role but its own, in every scope but its own,
/// and every credential that is unknown, revoked, of a disabled operator or
/// with only disabled bindings: one `Unauthorized`, nothing written, and no
/// ID generated.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn every_write_refuses_every_other_operator() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(9);
    let before = snapshot(&pool).await;
    for write in WRITES {
        for key in NEITHER.iter().chain(write.other_keys()) {
            let result = run(&pool, &ids, write, key, Revision::Current).await;
            assert!(
                matches!(result, Err(AdminWriteError::Unauthorized)),
                "{write:?} by {key}: {result:?}"
            );
        }
    }
    assert_eq!(snapshot(&pool).await, before);
    // No refused write took an ID.
    let fresh = SequentialIds::with_seed(9);
    for kind in IdKind::ALL {
        assert_eq!(ids.new_id(kind), fresh.new_id(kind), "{kind:?}");
    }
    db.drop([pool]).await;
}

/// Every write succeeds for its own role: the row with a generated ID (a
/// create) and the next revision, and its event, last, with its action,
/// actor, object, tenant, revisions, outcome, generated ID and the
/// request's time; the chain verifies.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn every_write_applies_for_its_role_with_its_event() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(3);
    let expected_ids = SequentialIds::with_seed(3);
    let mut created = Vec::new();
    for write in WRITES {
        let count = event_count(&pool).await;
        let previous = match write.created_kind() {
            Some(_) => None,
            None => Some(current_revision(&pool, write).await),
        };
        let result = run(&pool, &ids, write, write.key(), Revision::Current)
            .await
            .unwrap_or_else(|err| panic!("{write:?}: {err:?}"));
        match write.created_kind() {
            Some(kind) => {
                let expected = expected_ids.new_id(kind).unwrap();
                assert_eq!(result.id, expected, "{write:?}");
                assert_eq!(result.revision, 1, "{write:?}");
                created.push(result.id.clone());
            }
            None => {
                assert_eq!(result.id, write.target(), "{write:?}");
                assert_eq!(Some(result.revision - 1), previous, "{write:?}");
                assert_eq!(current_revision(&pool, write).await, result.revision);
            }
        }
        let event_id = expected_ids.new_id(IdKind::AuditEvent).unwrap();
        let actor = AuditActor::Operator(write.admin().into());
        assert_eq!(event_count(&pool).await, count + 1, "{write:?}");
        assert_eq!(
            last_event(&pool).await,
            (
                event_id.clone(),
                write.event_tenant().map(Into::into),
                actor.canonical_json(),
                write.action().into(),
                result.id.clone(),
                previous,
                Some(result.revision),
                "success".into(),
                micros(5),
            ),
            "{write:?}"
        );
        let event = &result.event;
        assert_eq!(event.id, event_id);
        assert_eq!(event.actor, actor);
        assert_eq!(event.action, write.action());
        assert_eq!(event.object_id, result.id);
        assert_eq!(event.tenant_id.as_deref(), write.event_tenant());
        assert_eq!(event.sequence, count + 1);
    }
    assert_chain_intact(&pool).await;
    // The rows hold the writes.
    let checker = registry::get_resource_server_checker(&pool, "chk_1")
        .await
        .unwrap();
    assert_eq!(checker.allowed_tenant_ids, ["ten_b"]);
    assert_eq!(checker.public_mtls_identity, ED25519_IDENTITY);
    assert_eq!(checker.key_algorithm, KeyAlgorithm::Ed25519);
    let checker = registry::get_resource_server_checker(&pool, &created[4])
        .await
        .unwrap();
    assert_eq!(
        (
            checker.public_mtls_identity.as_str(),
            checker.key_algorithm,
            checker.status
        ),
        (P256_IDENTITY, KeyAlgorithm::P256, Status::Enabled)
    );
    let tenant = registry::get_tenant(&pool, "ten_c").await.unwrap();
    assert_eq!(tenant.status, Status::Disabled);
    let tenant = registry::get_tenant(&pool, &created[0]).await.unwrap();
    // The namespace is the generator's, as the ID is (IR-034).
    let namespace = SequentialIds::with_seed(3)
        .new_id(IdKind::TenantSecretNamespace)
        .unwrap();
    assert_eq!(tenant.secret_namespace, namespace);
    assert_eq!(namespace, "tns-0000000000001g000000000001");
    assert_eq!(tenant.name, "Tenant created");
    let principal = registry::get_principal(&pool, "ten_a", &created[1])
        .await
        .unwrap();
    assert_eq!(
        (principal.kind, principal.name.as_str()),
        (PrincipalKind::Workload, "wld-created")
    );
    let server = registry::get_resource_server(&pool, "rs_1").await.unwrap();
    assert_eq!(
        (server.name.as_str(), server.status),
        ("Server renamed", Status::Enabled)
    );
    let server = registry::get_resource_server(&pool, "rs_3").await.unwrap();
    assert_eq!(server.status, Status::Disabled);
    assert_eq!(
        (server.name, server.scopes),
        (
            "Server rs_3".into(),
            vec!["projects:read".to_string(), "projects:write".into()]
        )
    );
    db.drop([pool]).await;
}

/// Every write of the list above succeeds as the runtime role of
/// `docs/proposals/runtime-role-split.md` (section 4; PR 2b): a login
/// that inherits the test database's own runtime role, which holds only
/// the grants file's privileges. A grants file entry that lost an `UPDATE` column a
/// write sets, the `SELECT` its `RETURNING` reads, or the `UPDATE` column
/// its row locks need (the tenant `FOR SHARE`, the audit chain head `FOR
/// UPDATE`) fails it with SQLSTATE 42501. The chain then verifies as the
/// runtime role too.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn every_write_applies_as_the_runtime_role() {
    let (mut db, pool) = seeded().await;
    let runtime = db.runtime_pool().await;
    let ids = SequentialIds::with_seed(41);
    for write in WRITES {
        let count = event_count(&pool).await;
        run(&runtime, &ids, write, write.key(), Revision::Current)
            .await
            .unwrap_or_else(|err| panic!("{write:?} as the runtime role: {err:?}"));
        assert_eq!(event_count(&pool).await, count + 1, "{write:?}");
    }
    assert_chain_intact(&runtime).await;
    db.drop([pool, runtime]).await;
}

/// The bootstrapped `security_admin` performs an instance write, and is no
/// `trust_admin`.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn the_bootstrap_operator_performs_instance_writes_only() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::new();
    let done = run(
        &pool,
        &ids,
        Write::CreateTenant,
        "spki-sha256:first",
        Revision::Current,
    )
    .await
    .unwrap();
    assert_eq!(done.id, "ten_00000000000000000000000001");
    assert_eq!(done.event.actor, AuditActor::Operator("adm_first".into()));
    refused(
        run(
            &pool,
            &ids,
            Write::CreatePrincipal,
            "spki-sha256:first",
            Revision::Current,
        )
        .await,
        "Unauthorized",
    );
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// Every write with an expected revision refuses another one with the
/// registry's `StaleRevision` and writes nothing.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn every_update_refuses_a_stale_revision() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::new();
    let before = snapshot(&pool).await;
    for write in WRITES {
        if write.created_kind().is_some() {
            continue;
        }
        refused(
            run(&pool, &ids, write, write.key(), Revision::Stale).await,
            "Registry(StaleRevision)",
        );
    }
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}

/// A principal write is scoped to its tenant: `ten_a`'s `trust_admin`
/// asking for `ten_b` is `Unauthorized`; naming `ten_b`'s principal under
/// `ten_a` is `NotFound`, as for a missing one; `ten_b`'s own
/// `trust_admin` writes it.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn principal_writes_stay_in_their_tenant() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::new();
    let request = |key| request(key, &ids);
    let patch = PrincipalPatch {
        name: Some("renamed".into()),
        status: None,
    };
    let before = snapshot(&pool).await;
    let mut tx = pool.begin().await.unwrap();
    refused(
        admin::update_principal(&mut tx, &request(KEY_TRUST_A), "ten_b", "wld_b", 1, &patch).await,
        "Unauthorized",
    );
    refused(
        admin::update_principal(&mut tx, &request(KEY_TRUST_A), "ten_a", "wld_b", 1, &patch).await,
        "Registry(NotFound)",
    );
    refused(
        admin::disable_principal(&mut tx, &request(KEY_TRUST_A), "ten_a", "wld_b", 1).await,
        "Registry(NotFound)",
    );
    refused(
        admin::update_principal(&mut tx, &request(KEY_TRUST_A), "ten_a", "wld_x", 1, &patch).await,
        "Registry(NotFound)",
    );
    refused(
        admin::create_workload_principal(
            &mut tx,
            &request(KEY_TRUST_A),
            "ten_b",
            &PrincipalCreate {
                name: "x".into(),
                status: Status::Enabled,
            },
        )
        .await,
        "Unauthorized",
    );
    tx.commit().await.unwrap();
    assert_eq!(snapshot(&pool).await, before);
    let mut tx = pool.begin().await.unwrap();
    let done = admin::update_principal(&mut tx, &request(KEY_TRUST_B), "ten_b", "wld_b", 1, &patch)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(done.row.name, "renamed");
    assert_eq!(done.event.tenant_id.as_deref(), Some("ten_b"));
    assert_eq!(done.event.actor, AuditActor::Operator("adm_trust_b".into()));
    db.drop([pool]).await;
}

/// A human principal is neither updated nor disabled here; a service
/// principal is.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn only_workload_and_service_principals_change() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::new();
    let request = request(KEY_TRUST_A, &ids);
    let before = snapshot(&pool).await;
    let mut tx = pool.begin().await.unwrap();
    let patch = PrincipalPatch {
        name: Some("renamed".into()),
        status: None,
    };
    refused(
        admin::update_principal(&mut tx, &request, "ten_a", "usr_a", 1, &patch).await,
        "PrincipalKindNotAllowed",
    );
    refused(
        admin::disable_principal(&mut tx, &request, "ten_a", "usr_a", 1).await,
        "PrincipalKindNotAllowed",
    );
    tx.commit().await.unwrap();
    assert_eq!(snapshot(&pool).await, before);
    let mut tx = pool.begin().await.unwrap();
    let updated = admin::update_principal(&mut tx, &request, "ten_a", "svc_a", 1, &patch)
        .await
        .unwrap();
    let disabled = admin::disable_principal(&mut tx, &request, "ten_a", "svc_a", 2)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(updated.event.action, "principal.update");
    assert_eq!(
        (
            disabled.row.status,
            disabled.row.revision,
            disabled.row.kind
        ),
        (Status::Disabled, 3, PrincipalKind::Service)
    );
    assert_eq!(disabled.event.action, "principal.disable");
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// An update that changes only the status is `.enable` or `.disable`; one
/// that changes anything else, or nothing, is `.update`; a `disable_*` of a
/// disabled row is still `.disable`.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn an_update_names_its_action_from_what_it_changes() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::new();
    let sec = request(KEY_SEC, &ids);
    let trust = request(KEY_TRUST_A, &ids);
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut transaction;
    let status = |status| TenantPatch {
        name: None,
        status: Some(status),
    };
    let mut actions = Vec::new();
    // Tenants: a status patch, a status patch with the same name, a no-op
    // name patch, and a repeated disable.
    let t = admin::update_tenant(tx, &sec, "ten_a", 1, &status(Status::Disabled))
        .await
        .unwrap();
    actions.push(t.event.action);
    let same_name = TenantPatch {
        name: Some("Tenant ten_a".into()),
        status: Some(Status::Enabled),
    };
    let t = admin::update_tenant(tx, &sec, "ten_a", 2, &same_name)
        .await
        .unwrap();
    actions.push(t.event.action);
    let no_op = TenantPatch {
        name: Some("Tenant ten_a".into()),
        status: None,
    };
    let t = admin::update_tenant(tx, &sec, "ten_a", 3, &no_op)
        .await
        .unwrap();
    actions.push(t.event.action);
    let t = admin::update_tenant(tx, &sec, "ten_a", 4, &status(Status::Enabled))
        .await
        .unwrap();
    actions.push(t.event.action);
    let rename_and_disable = TenantPatch {
        name: Some("other".into()),
        status: Some(Status::Disabled),
    };
    let t = admin::update_tenant(tx, &sec, "ten_b", 1, &rename_and_disable)
        .await
        .unwrap();
    actions.push(t.event.action);
    let t = admin::disable_tenant(tx, &sec, "ten_b", 2).await.unwrap();
    actions.push(t.event.action);
    let t = admin::disable_tenant(tx, &sec, "ten_b", 3).await.unwrap();
    actions.push(t.event.action);
    // Principals.
    let p = admin::update_principal(
        tx,
        &trust,
        "ten_a",
        "wld_a",
        1,
        &PrincipalPatch {
            name: None,
            status: Some(Status::Disabled),
        },
    )
    .await
    .unwrap();
    actions.push(p.event.action);
    let p = admin::update_principal(
        tx,
        &trust,
        "ten_a",
        "wld_a",
        2,
        &PrincipalPatch {
            name: Some("wld-renamed".into()),
            status: Some(Status::Enabled),
        },
    )
    .await
    .unwrap();
    actions.push(p.event.action);
    // A resource server: status only both ways, then a scope added.
    let rs = registry::get_resource_server(&mut **tx, "rs_2")
        .await
        .unwrap();
    let with = |status, scopes: Vec<String>| ResourceServerChanges {
        name: rs.name.clone(),
        allowed_profiles: rs.allowed_profiles.clone(),
        scopes,
        constraint_versions: rs.constraint_versions.clone(),
        status,
    };
    for (revision, changes) in [
        (1, with(Status::Disabled, rs.scopes.clone())),
        (2, with(Status::Enabled, rs.scopes.clone())),
        (3, with(Status::Enabled, rs.scopes.clone())),
        (4, with(Status::Enabled, vec!["projects:admin".into()])),
        (5, with(Status::Disabled, vec!["projects:read".into()])),
    ] {
        let done = admin::update_resource_server(tx, &sec, "rs_2", revision, &changes)
            .await
            .unwrap();
        actions.push(done.event.action);
    }
    // An assignment: status only, then another column, then another
    // column with an enable (`.update`, not `.enable`).
    let a = registry::get_audience_tenant_assignment(&mut **tx, "asgn_a3")
        .await
        .unwrap();
    for (revision, changes) in [
        (
            1,
            AudienceTenantAssignmentChanges {
                allowed_profiles: a.allowed_profiles.clone(),
                allowed_scopes: a.allowed_scopes.clone(),
                constraint_versions: a.constraint_versions.clone(),
                status: Status::Disabled,
            },
        ),
        (
            2,
            AudienceTenantAssignmentChanges {
                allowed_profiles: a.allowed_profiles.clone(),
                allowed_scopes: a.allowed_scopes.clone(),
                constraint_versions: vec![json!(1), json!(2)],
                status: Status::Disabled,
            },
        ),
        (
            3,
            AudienceTenantAssignmentChanges {
                allowed_profiles: a.allowed_profiles.clone(),
                allowed_scopes: a.allowed_scopes.clone(),
                constraint_versions: vec![json!(1), json!(3)],
                status: Status::Enabled,
            },
        ),
    ] {
        let done =
            admin::update_audience_tenant_assignment(tx, &sec, "asgn_a3", revision, &changes)
                .await
                .unwrap();
        actions.push(done.event.action);
    }
    // A checker: status only without a key, which keeps the stored
    // identity and algorithm (`p256`, as seeded); a rotation; status only
    // with the key of the stored identity; a rotation with a disable, which
    // rewrites the algorithm too.
    let (ed25519, p256) = (KeyAlgorithm::Ed25519, KeyAlgorithm::P256);
    for (revision, key, status, identity, key_algorithm) in [
        (1, None, Status::Disabled, "spki-sha256:chk2", p256),
        (2, None, Status::Enabled, "spki-sha256:chk2", p256),
        (
            3,
            Some(&P256_SPKI[..]),
            Status::Enabled,
            P256_IDENTITY,
            p256,
        ),
        (
            4,
            Some(&P256_SPKI[..]),
            Status::Disabled,
            P256_IDENTITY,
            p256,
        ),
        (
            5,
            Some(&P256_SPKI[..]),
            Status::Enabled,
            P256_IDENTITY,
            p256,
        ),
        (
            6,
            Some(&ED25519_SPKI[..]),
            Status::Disabled,
            ED25519_IDENTITY,
            ed25519,
        ),
        (7, None, Status::Enabled, ED25519_IDENTITY, ed25519),
    ] {
        let changes = CheckerChanges {
            public_key_der: key.map(<[u8]>::to_vec),
            status,
        };
        let done = admin::update_resource_server_checker(tx, &sec, "chk_2", revision, &changes)
            .await
            .unwrap();
        assert_eq!(done.row.public_mtls_identity, identity, "{revision}");
        assert_eq!(done.row.key_algorithm, key_algorithm, "{revision}");
        assert_eq!(done.row.status, status, "{revision}");
        actions.push(done.event.action);
    }
    // An action: status only, then another column with an enable; then,
    // after each disable, one stream setting alone with an enable (an
    // update, not an enable).
    let act = registry::get_resource_action(&mut **tx, "act_2")
        .await
        .unwrap();
    for (revision, live_check_required, stream, status) in [
        (1, true, (false, None, 15), Status::Disabled),
        (2, false, (false, None, 15), Status::Enabled),
        (3, false, (false, None, 15), Status::Disabled),
        (4, false, (true, None, 15), Status::Enabled),
        (5, false, (true, None, 15), Status::Disabled),
        (6, false, (true, Some(3600), 15), Status::Enabled),
        (7, false, (true, Some(3600), 15), Status::Disabled),
        (8, false, (true, Some(3600), 1), Status::Enabled),
    ] {
        let (stream_capable, max_stream_duration_seconds, max_session_lease_seconds) = stream;
        let changes = ResourceActionChanges {
            required_scopes: act.required_scopes.clone(),
            accepted_profiles: act.accepted_profiles.clone(),
            required_resource_dimensions: act.required_resource_dimensions.clone(),
            live_check_required,
            stream_capable,
            max_stream_duration_seconds,
            max_session_lease_seconds,
            status,
        };
        let done = admin::update_resource_action(tx, &sec, "act_2", revision, &changes)
            .await
            .unwrap();
        let row = &done.row;
        assert_eq!(
            (
                row.stream_capable,
                row.max_stream_duration_seconds,
                row.max_session_lease_seconds
            ),
            stream,
            "{revision}"
        );
        actions.push(done.event.action);
    }
    transaction.commit().await.unwrap();
    assert_chain_intact(&pool).await;
    assert_eq!(
        actions,
        [
            "tenant.disable",
            "tenant.enable",
            "tenant.update",
            "tenant.update",
            "tenant.update",
            "tenant.disable",
            "tenant.disable",
            "principal.disable",
            "principal.update",
            "resource_server.disable",
            "resource_server.enable",
            "resource_server.update",
            "resource_server.update",
            "resource_server.update",
            "audience_tenant_assignment.disable",
            "audience_tenant_assignment.update",
            "audience_tenant_assignment.update",
            "resource_server_checker.disable",
            "resource_server_checker.enable",
            "resource_server_checker.update",
            "resource_server_checker.disable",
            "resource_server_checker.enable",
            "resource_server_checker.update",
            "resource_server_checker.enable",
            "resource_action.disable",
            "resource_action.update",
            "resource_action.disable",
            "resource_action.update",
            "resource_action.disable",
            "resource_action.update",
            "resource_action.disable",
            "resource_action.update",
        ]
    );
    db.drop([pool]).await;
}

/// Every `disable_*` write is `<resource>.disable`, the first time and
/// again on a row already disabled, for each of the six tables, and writes
/// only `status` and `revision`.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn every_disable_is_disable_also_when_repeated() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::new();
    let sec = request(KEY_SEC, &ids);
    let trust = request(KEY_TRUST_A, &ids);
    let rs = registry::get_resource_server(&pool, "rs_3").await.unwrap();
    let asgn = registry::get_audience_tenant_assignment(&pool, "asgn_b")
        .await
        .unwrap();
    let chk = registry::get_resource_server_checker(&pool, "chk_2")
        .await
        .unwrap();
    let act = registry::get_resource_action(&pool, "act_2").await.unwrap();
    for revision in [1, 2] {
        let mut actions = Vec::new();
        let done = committed(&pool, async |tx| {
            admin::disable_tenant(tx, &sec, "ten_c", revision).await
        })
        .await
        .unwrap();
        assert_eq!(
            (done.row.status, done.row.revision),
            (Status::Disabled, revision + 1)
        );
        actions.push(done.event.action);
        let done = committed(&pool, async |tx| {
            admin::disable_principal(tx, &trust, "ten_a", "wld_a2", revision).await
        })
        .await
        .unwrap();
        assert_eq!(
            (done.row.status, done.row.revision),
            (Status::Disabled, revision + 1)
        );
        actions.push(done.event.action);
        let done = committed(&pool, async |tx| {
            admin::disable_resource_server(tx, &sec, "rs_3", revision).await
        })
        .await
        .unwrap();
        let expected = ResourceServer {
            status: Status::Disabled,
            revision: revision + 1,
            ..rs.clone()
        };
        assert_eq!(
            done.row,
            Rendered {
                row: expected,
                rendered: true
            }
        );
        actions.push(done.event.action);
        let done = committed(&pool, async |tx| {
            admin::disable_audience_tenant_assignment(tx, &sec, "asgn_b", revision).await
        })
        .await
        .unwrap();
        let expected = AudienceTenantAssignment {
            status: Status::Disabled,
            revision: revision + 1,
            ..asgn.clone()
        };
        assert_eq!(
            done.row,
            Rendered {
                row: expected,
                rendered: true
            }
        );
        actions.push(done.event.action);
        let done = committed(&pool, async |tx| {
            admin::disable_resource_server_checker(tx, &sec, "chk_2", revision).await
        })
        .await
        .unwrap();
        let expected = ResourceServerChecker {
            status: Status::Disabled,
            revision: revision + 1,
            ..chk.clone()
        };
        assert_eq!(done.row, expected);
        actions.push(done.event.action);
        let done = committed(&pool, async |tx| {
            admin::disable_resource_action(tx, &sec, "act_2", revision).await
        })
        .await
        .unwrap();
        let expected = ResourceAction {
            status: Status::Disabled,
            revision: revision + 1,
            ..act.clone()
        };
        assert_eq!(done.row, expected);
        actions.push(done.event.action);
        assert_eq!(
            actions,
            [
                "tenant.disable",
                "principal.disable",
                "resource_server.disable",
                "audience_tenant_assignment.disable",
                "resource_server_checker.disable",
                "resource_action.disable",
            ],
            "disable at revision {revision}"
        );
        assert!(actions.iter().all(|action| action.ends_with(".disable")));
    }
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// A status-only enable of an assignment and of an action is `.enable`,
/// and so is an assignment's whose constraint versions are stored as `1.0`
/// and submitted as `1`: the columns are compared as `jsonb`.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn a_status_only_enable_is_enable() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::new();
    let sec = request(KEY_SEC, &ids);
    set_jsonb(&pool, "audience_tenant_assignment", "asgn_a", "[1.0]").await;
    let mut actions = Vec::new();
    for (id, versions) in [("asgn_a3", json!(1)), ("asgn_a", json!(1))] {
        let disabled = committed(&pool, async |tx| {
            let revision = registry::get_audience_tenant_assignment(&mut **tx, id)
                .await
                .unwrap()
                .revision;
            admin::disable_audience_tenant_assignment(tx, &sec, id, revision).await
        })
        .await
        .unwrap();
        let changes = AudienceTenantAssignmentChanges {
            allowed_profiles: disabled.row.row.allowed_profiles.clone(),
            allowed_scopes: disabled.row.row.allowed_scopes.clone(),
            constraint_versions: vec![versions],
            status: Status::Enabled,
        };
        let done = committed(&pool, async |tx| {
            let revision = disabled.row.row.revision;
            admin::update_audience_tenant_assignment(tx, &sec, id, revision, &changes).await
        })
        .await
        .unwrap();
        assert_eq!(done.row.status, Status::Enabled);
        actions.push(done.event.action);
    }
    let disabled = committed(&pool, async |tx| {
        admin::disable_resource_action(tx, &sec, "act_2", 1).await
    })
    .await
    .unwrap();
    let row = disabled.row;
    let changes = ResourceActionChanges {
        required_scopes: row.required_scopes.clone(),
        accepted_profiles: row.accepted_profiles.clone(),
        required_resource_dimensions: row.required_resource_dimensions.clone(),
        live_check_required: row.live_check_required,
        stream_capable: row.stream_capable,
        max_stream_duration_seconds: row.max_stream_duration_seconds,
        max_session_lease_seconds: row.max_session_lease_seconds,
        status: Status::Enabled,
    };
    let done = committed(&pool, async |tx| {
        admin::update_resource_action(tx, &sec, "act_2", 2, &changes).await
    })
    .await
    .unwrap();
    assert_eq!(done.row.status, Status::Enabled);
    actions.push(done.event.action);
    assert_eq!(
        actions,
        [
            "audience_tenant_assignment.enable",
            "audience_tenant_assignment.enable",
            "resource_action.enable",
        ]
    );
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// Sets the `constraint_versions` of the row `id` of `table` to the `jsonb`
/// text `versions`, advancing its revision: a fixture step for values that
/// a `serde_json::Value` cannot carry, not a write under test.
async fn set_jsonb(pool: &PgPool, table: &str, id: &str, versions: &str) {
    sqlx::query(AssertSqlSafe(format!(
        "UPDATE {table} SET constraint_versions = $2::jsonb, revision = revision + 1 \
         WHERE id = $1"
    )))
    .bind(id)
    .bind(versions)
    .execute(pool)
    .await
    .unwrap();
}

/// The stored `constraint_versions` of the row `id` of `table`, as text.
async fn stored_jsonb(pool: &PgPool, table: &str, id: &str) -> String {
    sqlx::query_scalar(AssertSqlSafe(format!(
        "SELECT constraint_versions::text FROM {table} WHERE id = $1"
    )))
    .bind(id)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// In a disabled tenant, an assignment update whose constraint versions
/// are `jsonb`-equal to the stored ones (`1` for a stored `1.0`) is
/// disable-only and applies as `.disable`; one that changes them is still
/// `TenantDisabled`. A resource server or assignment disable keeps a
/// number that an `f64` cannot hold, and a trailing zero, as stored.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn disables_compare_and_keep_jsonb_as_stored() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::new();
    let sec = request(KEY_SEC, &ids);
    set_jsonb(&pool, "audience_tenant_assignment", "asgn_a", "[1.0]").await;
    disable_tenant_row(&pool, "ten_a").await;
    let stored = registry::get_audience_tenant_assignment(&pool, "asgn_a")
        .await
        .unwrap();
    assert_eq!(stored.revision, 2);
    assert_ne!(stored.constraint_versions, [json!(1)]);
    let mut changes = assignment_changes(&stored, Status::Disabled, false);
    changes.constraint_versions = vec![json!(1), json!(2)];
    let before = snapshot(&pool).await;
    let result = committed(&pool, async |tx| {
        admin::update_audience_tenant_assignment(tx, &sec, "asgn_a", 2, &changes).await
    })
    .await;
    refused(result, "TenantDisabled");
    assert_eq!(snapshot(&pool).await, before);
    changes.constraint_versions = vec![json!(1)];
    let done = committed(&pool, async |tx| {
        admin::update_audience_tenant_assignment(tx, &sec, "asgn_a", 2, &changes).await
    })
    .await
    .unwrap();
    assert_eq!(done.event.action, "audience_tenant_assignment.disable");
    assert_eq!((done.row.status, done.row.revision), (Status::Disabled, 3));
    let precise = "[123456789012345678901234567890.123456789, 1.10, {\"v\": 0.30}]";
    for (table, id) in [
        ("audience_tenant_assignment", "asgn_a3"),
        ("resource_server", "rs_3"),
    ] {
        set_jsonb(&pool, table, id, precise).await;
        let text = stored_jsonb(&pool, table, id).await;
        assert_eq!(text, precise);
        let done = committed(&pool, async |tx| match table {
            "resource_server" => admin::disable_resource_server(tx, &sec, id, 2)
                .await
                .map(|ok| (ok.row.row.status, ok.row.row.revision, ok.event.action)),
            _ => admin::disable_audience_tenant_assignment(tx, &sec, id, 2)
                .await
                .map(|ok| (ok.row.row.status, ok.row.row.revision, ok.event.action)),
        })
        .await
        .unwrap();
        assert_eq!(done.0, Status::Disabled, "{table}");
        assert_eq!(done.1, 3, "{table}");
        assert!(done.2.ends_with(".disable"), "{table}");
        assert_eq!(stored_jsonb(&pool, table, id).await, text, "{table}");
    }
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// A resource server update classifies its write as an assignment update
/// does, comparing the columns as `jsonb` in PostgreSQL: a server's
/// constraint versions stored as
/// `[{"dimensions": {"project": {"required": true}}, "version": 1.0},
/// {"version": 2.0, "dimensions": {}}]` and submitted as
/// `[{"version": 1, "dimensions": {"project": {"required": true}}},
/// {"version": 2, "dimensions": {}}]`, and an assignment's stored as
/// `[1.0, 2.0]` and submitted as `[1, 2]` (a trailing zero, another key
/// order), which differ as `serde_json::Value`s, are unchanged for both, so
/// a status change is `.disable` and then `.enable` for both alike, and
/// other versions with a status change are `.update` for both. A resource
/// server's other name or another profile with a status change is
/// `.update` too. Before each write the versions are stored again with
/// `1.0`, so each compares against them.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn a_resource_server_update_compares_jsonb_as_an_assignment_does() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::new();
    let sec = request(KEY_SEC, &ids);
    let stored = "[{\"dimensions\": {\"project\": {\"required\": true}}, \"version\": 1.0}, \
                  {\"version\": 2.0, \"dimensions\": {}}]";
    let same = vec![
        json!({"version": 1, "dimensions": {"project": {"required": true}}}),
        json!({"version": 2, "dimensions": {}}),
    ];
    let stored_versions = "[1.0, 2.0]";
    let same_versions = vec![json!(1), json!(2)];
    let rs = registry::get_resource_server(&pool, "rs_3").await.unwrap();
    let asgn = registry::get_audience_tenant_assignment(&pool, "asgn_a3")
        .await
        .unwrap();
    let mut actions = Vec::new();
    for (versions, assignment_versions, status) in [
        (same.clone(), same_versions.clone(), Status::Disabled),
        (same.clone(), same_versions.clone(), Status::Enabled),
        (
            vec![json!({"version": 1, "dimensions": {}})],
            vec![json!(1)],
            Status::Disabled,
        ),
    ] {
        set_jsonb(&pool, "resource_server", "rs_3", stored).await;
        set_jsonb(
            &pool,
            "audience_tenant_assignment",
            "asgn_a3",
            stored_versions,
        )
        .await;
        let before = registry::get_resource_server(&pool, "rs_3").await.unwrap();
        assert_ne!(before.constraint_versions, same);
        let changes = ResourceServerChanges {
            name: rs.name.clone(),
            allowed_profiles: rs.allowed_profiles.clone(),
            scopes: rs.scopes.clone(),
            constraint_versions: versions,
            status,
        };
        let server = committed(&pool, async |tx| {
            admin::update_resource_server(tx, &sec, "rs_3", before.revision, &changes).await
        })
        .await
        .unwrap();
        let before = registry::get_audience_tenant_assignment(&pool, "asgn_a3")
            .await
            .unwrap();
        assert_ne!(before.constraint_versions, same_versions);
        let changes = AudienceTenantAssignmentChanges {
            allowed_profiles: asgn.allowed_profiles.clone(),
            allowed_scopes: asgn.allowed_scopes.clone(),
            constraint_versions: assignment_versions,
            status,
        };
        let assignment = committed(&pool, async |tx| {
            let revision = before.revision;
            admin::update_audience_tenant_assignment(tx, &sec, "asgn_a3", revision, &changes).await
        })
        .await
        .unwrap();
        actions.push((server.event.action, assignment.event.action));
    }
    let verb = |action: &str| action.rsplit('.').next().unwrap().to_owned();
    let verbs: Vec<(String, String)> = actions
        .iter()
        .map(|(server, assignment)| (verb(server), verb(assignment)))
        .collect();
    assert_eq!(
        verbs,
        [
            ("disable".to_owned(), "disable".to_owned()),
            ("enable".to_owned(), "enable".to_owned()),
            ("update".to_owned(), "update".to_owned()),
        ],
        "{actions:?}"
    );
    for (rename, profiles) in [
        (true, rs.allowed_profiles.clone()),
        (false, vec![Profile::Wif, Profile::HumanCli]),
    ] {
        set_jsonb(&pool, "resource_server", "rs_3", stored).await;
        let before = registry::get_resource_server(&pool, "rs_3").await.unwrap();
        let name = if rename {
            format!("{} renamed", before.name)
        } else {
            before.name.clone()
        };
        let changes = ResourceServerChanges {
            name,
            allowed_profiles: profiles,
            scopes: rs.scopes.clone(),
            constraint_versions: same.clone(),
            status: match before.status {
                Status::Enabled => Status::Disabled,
                Status::Disabled => Status::Enabled,
            },
        };
        let done = committed(&pool, async |tx| {
            admin::update_resource_server(tx, &sec, "rs_3", before.revision, &changes).await
        })
        .await
        .unwrap();
        assert_eq!(done.event.action, "resource_server.update", "{rename}");
    }
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// A resource server or assignment disable whose row another transaction
/// moves to a new revision after the disable read it, and commits while
/// the disable's statement waits on the row, is `StaleRevision` and writes
/// nothing: the statement compares the revision again on the committed
/// row, not only the read before it.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn a_disable_overtaken_by_a_committed_write_is_stale() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::new();
    let sec = request(KEY_SEC, &ids);
    for (table, id) in [
        ("resource_server", "rs_3"),
        ("audience_tenant_assignment", "asgn_a3"),
    ] {
        let events = event_count(&pool).await;
        let mut other = pool.begin().await.unwrap();
        sqlx::query(AssertSqlSafe(format!(
            "UPDATE {table} SET revision = revision + 1 WHERE id = $1"
        )))
        .bind(id)
        .execute(&mut *other)
        .await
        .unwrap();
        let mut tx = pool.begin().await.unwrap();
        let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        let disable = async {
            let result = match table {
                "resource_server" => admin::disable_resource_server(&mut tx, &sec, id, 1)
                    .await
                    .map(|done| done.event.action),
                _ => admin::disable_audience_tenant_assignment(&mut tx, &sec, id, 1)
                    .await
                    .map(|done| done.event.action),
            };
            tx.commit().await.unwrap();
            result
        };
        // Commits the other write once the disable waits on it, or fails
        // the test after ten seconds.
        let commit = async {
            for _ in 0..1000 {
                let waits: bool =
                    sqlx::query_scalar("SELECT cardinality(pg_blocking_pids($1)) > 0")
                        .bind(pid)
                        .fetch_one(&pool)
                        .await
                        .unwrap();
                if waits {
                    other.commit().await.unwrap();
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            panic!("{table}: the disable never waited on the row");
        };
        let (result, ()) = tokio::join!(disable, commit);
        refused(result, "Registry(StaleRevision)");
        assert_eq!(event_count(&pool).await, events, "{table}");
        let (status, revision) = match table {
            "resource_server" => {
                let row = registry::get_resource_server(&pool, id).await.unwrap();
                (row.status, row.revision)
            }
            _ => {
                let row = registry::get_audience_tenant_assignment(&pool, id)
                    .await
                    .unwrap();
                (row.status, row.revision)
            }
        };
        assert_eq!((status, revision), (Status::Enabled, 2), "{table}");
    }
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// A checker's identity is derived from the key's DER: the known answers
/// of the two fixture keys, computed outside this code.
#[test]
fn the_checker_keys_have_their_known_identities() {
    assert_eq!(
        canonical_public_identity(&P256_SPKI).unwrap(),
        P256_IDENTITY
    );
    assert_eq!(
        canonical_public_identity(&ED25519_SPKI).unwrap(),
        ED25519_IDENTITY
    );
    let debug = format!(
        "{:?} {:?}",
        CheckerCreate {
            resource_server_id: "rs_1".into(),
            public_key_der: P256_SPKI.to_vec(),
            status: Status::Enabled,
        },
        CheckerChanges {
            public_key_der: Some(ED25519_SPKI.to_vec()),
            status: Status::Enabled,
        }
    );
    for marker in ["208, 200", "81, 244", "d0c88e", "51f458"] {
        assert!(!debug.contains(marker), "{debug}");
    }
}

/// A checker create records the algorithm of its key beside the identity:
/// `ed25519` for the Ed25519 fixture key and `p256` for the P-256 one, in
/// the row returned and in the row read back.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn a_checker_create_records_the_key_algorithm() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::new();
    let sec = request(KEY_SEC, &ids);
    for (der, identity, key_algorithm) in [
        (&ED25519_SPKI[..], ED25519_IDENTITY, KeyAlgorithm::Ed25519),
        (&P256_SPKI[..], P256_IDENTITY, KeyAlgorithm::P256),
    ] {
        let new = CheckerCreate {
            resource_server_id: "rs_2".into(),
            public_key_der: der.to_vec(),
            status: Status::Enabled,
        };
        let done = committed(&pool, async |tx| {
            admin::create_resource_server_checker(tx, &sec, &new).await
        })
        .await
        .unwrap();
        assert_eq!(done.row.public_mtls_identity, identity);
        assert_eq!(done.row.key_algorithm, key_algorithm, "{identity}");
        let stored = registry::get_resource_server_checker(&pool, &done.row.id)
            .await
            .unwrap();
        assert_eq!(stored, done.row);
    }
    db.drop([pool]).await;
}

/// A checker create or rotation whose key is not one well-formed DER
/// `SubjectPublicKeyInfo`, is the fixture key in a form that is not the one
/// accepted P-256 form, or is not a valid key (a small-order Ed25519
/// point), is `PublicKey`, after the authorization: no row,
/// no event, no ID taken, the stored identity kept. A status-only update
/// keeps the stored identity, and a valid key then applies with the next
/// checker ID.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn a_malformed_checker_key_writes_nothing() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(31);
    let sec = request(KEY_SEC, &ids);
    let pem = b"-----BEGIN PUBLIC KEY-----\n\
        MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE0MiOvSGD6ffnGhciKbOKaTPw49aB\n\
        RlDZtg60VkOvhIdf1Yf3T5ng5nNMEml/czhJj6N0+o/BDc74uqaizbqp5Q==\n\
        -----END PUBLIC KEY-----\n";
    let mut trailing = P256_SPKI.to_vec();
    trailing.push(0);
    // The same P-256 key with its point compressed (`03`: its y is odd),
    // as `openssl pkey -ec_conv_form compressed` exports it.
    assert_eq!(P256_SPKI[90] & 1, 1);
    let mut compressed = vec![0x30, 0x39];
    compressed.extend_from_slice(&P256_SPKI[2..23]);
    compressed.extend([0x03, 0x22, 0x00, 0x03]);
    compressed.extend_from_slice(&P256_SPKI[27..59]);
    // The Ed25519 identity point (y = 1), of small order: the one form, but
    // not a valid key.
    let mut small_order = ED25519_SPKI[..12].to_vec();
    small_order.push(0x01);
    small_order.extend([0; 31]);
    let cases: [(Vec<u8>, IdentityError); 7] = [
        (Vec::new(), IdentityError::Empty),
        (pem.to_vec(), IdentityError::NotDer),
        (
            P256_SPKI[..P256_SPKI.len() - 1].to_vec(),
            IdentityError::Truncated,
        ),
        (trailing, IdentityError::TrailingBytes),
        // The AlgorithmIdentifier alone: DER, but not an SPKI.
        (P256_SPKI[2..23].to_vec(), IdentityError::NotSpki),
        (compressed, IdentityError::UnsupportedKey),
        (small_order, IdentityError::UnsupportedKey),
    ];
    let before = snapshot(&pool).await;
    for (der, error) in &cases {
        // The authorization comes first: a refused operator learns nothing
        // of the key.
        let other = request(KEY_TRUST_A, &ids);
        let new = CheckerCreate {
            resource_server_id: "rs_1".into(),
            public_key_der: der.clone(),
            status: Status::Enabled,
        };
        let result = committed(&pool, async |tx| {
            admin::create_resource_server_checker(tx, &other, &new).await
        })
        .await;
        refused(result, "Unauthorized");
        let result = committed(&pool, async |tx| {
            admin::create_resource_server_checker(tx, &sec, &new).await
        })
        .await;
        refused(result, &format!("PublicKey({error:?})"));
        let changes = CheckerChanges {
            public_key_der: Some(der.clone()),
            status: Status::Enabled,
        };
        let result = committed(&pool, async |tx| {
            admin::update_resource_server_checker(tx, &sec, "chk_1", 2, &changes).await
        })
        .await;
        refused(result, &format!("PublicKey({error:?})"));
    }
    assert_eq!(snapshot(&pool).await, before);
    let fresh = SequentialIds::with_seed(31);
    for kind in IdKind::ALL {
        assert_eq!(ids.new_id(kind), fresh.new_id(kind), "{kind:?}");
    }
    let changes = CheckerChanges {
        public_key_der: None,
        status: Status::Disabled,
    };
    let done = committed(&pool, async |tx| {
        admin::update_resource_server_checker(tx, &sec, "chk_1", 2, &changes).await
    })
    .await
    .unwrap();
    assert_eq!(done.row.public_mtls_identity, "spki-sha256:chk1");
    assert_eq!(done.event.action, "resource_server_checker.disable");
    let next = fresh.new_id(IdKind::Checker).unwrap();
    let new = CheckerCreate {
        resource_server_id: "rs_1".into(),
        public_key_der: P256_SPKI.to_vec(),
        status: Status::Enabled,
    };
    let done = committed(&pool, async |tx| {
        admin::create_resource_server_checker(tx, &sec, &new).await
    })
    .await
    .unwrap();
    assert_eq!(done.row.id, next);
    assert_eq!(done.row.public_mtls_identity, P256_IDENTITY);
    assert_eq!(done.row.key_algorithm, KeyAlgorithm::P256);
    assert_eq!(done.event.action, "resource_server_checker.create");
    // A second checker of the same key is the identity's unique key.
    let result = committed(&pool, async |tx| {
        admin::create_resource_server_checker(tx, &sec, &new).await
    })
    .await;
    assert!(
        matches!(
            result,
            Err(AdminWriteError::Registry(
                RegistryError::AlreadyExists { .. }
            ))
        ),
        "{result:?}"
    );
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// A write the registry refuses (a duplicate, a missing row or foreign
/// key, a tenant not in a checker's set, an empty patch) leaves nothing
/// behind, and the caller's transaction stays usable.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn a_refused_registry_write_leaves_nothing() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::new();
    let sec = request(KEY_SEC, &ids);
    let before = snapshot(&pool).await;
    let mut tx = pool.begin().await.unwrap();
    let tenant = TenantCreate {
        name: "dup".into(),
        status: Status::Enabled,
    };
    refused(
        admin::create_tenant(&mut tx, &sec, "ns_a", &tenant).await,
        "Registry(AlreadyExists { constraint: \"tenant_secret_namespace_key\" })",
    );
    let server = ResourceServerCreate {
        audience: "https://api1.example".into(),
        name: "dup".into(),
        allowed_profiles: vec![Profile::Wif],
        scopes: vec!["projects:read".into()],
        constraint_versions: vec![json!({"version": 1, "dimensions": {}})],
        status: Status::Enabled,
    };
    refused(
        admin::create_resource_server(&mut tx, &sec, &server).await,
        "Registry(AlreadyExists { constraint: \"resource_server_audience_key\" })",
    );
    let missing_server = AssignmentCreate {
        resource_server_id: "rs_missing".into(),
        tenant_id: "ten_a".into(),
        allowed_profiles: vec![Profile::Wif],
        allowed_scopes: vec!["projects:read".into()],
        constraint_versions: vec![json!(1)],
        status: Status::Enabled,
    };
    let result = admin::create_audience_tenant_assignment(&mut tx, &sec, &missing_server).await;
    assert!(
        matches!(
            result,
            Err(AdminWriteError::Registry(RegistryError::Invariant { .. }))
        ),
        "{result:?}"
    );
    // No tenant `ten_missing`: the tenant check finds none, before the
    // registry write; `chk_1` holds no `ten_b` and holds `ten_a`.
    refused(
        admin::add_resource_server_checker_tenant(&mut tx, &sec, "chk_2", 1, "ten_missing").await,
        "Registry(NotFound)",
    );
    refused(
        admin::remove_resource_server_checker_tenant(&mut tx, &sec, "chk_1", 2, "ten_missing")
            .await,
        "Registry(NotFound)",
    );
    refused(
        admin::remove_resource_server_checker_tenant(&mut tx, &sec, "chk_1", 2, "ten_b").await,
        "Registry(NotFound)",
    );
    refused(
        admin::add_resource_server_checker_tenant(&mut tx, &sec, "chk_1", 2, "ten_a").await,
        "Registry(AlreadyExists { constraint: \"resource_server_checker_tenant_pkey\" })",
    );
    refused(
        admin::disable_resource_server(&mut tx, &sec, "rs_missing", 1).await,
        "Registry(NotFound)",
    );
    refused(
        admin::update_tenant(&mut tx, &sec, "ten_missing", 1, &TenantPatch::default()).await,
        "Registry(NotFound)",
    );
    let result = admin::update_tenant(&mut tx, &sec, "ten_a", 1, &TenantPatch::default()).await;
    assert!(
        matches!(
            result,
            Err(AdminWriteError::Registry(RegistryError::Other(_)))
        ),
        "{result:?}"
    );
    let duplicate_name = PrincipalCreate {
        name: "principal-wld_a".into(),
        status: Status::Enabled,
    };
    let trust = request(KEY_TRUST_A, &ids);
    refused(
        admin::create_workload_principal(&mut tx, &trust, "ten_a", &duplicate_name).await,
        "Registry(AlreadyExists { constraint: \"principal_tenant_id_kind_name_key\" })",
    );
    // The transaction is usable: a write after the refusals applies.
    let done = admin::disable_tenant(&mut tx, &sec, "ten_b", 1)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let mut after = snapshot(&pool).await;
    // Only the disable and its event changed anything.
    assert_eq!(done.row.revision, 2);
    assert_ne!(after, before);
    after.retain(|row| !row.starts_with("tenant ") && !row.starts_with("audit_"));
    let mut expected = before.clone();
    expected.retain(|row| !row.starts_with("tenant ") && !row.starts_with("audit_"));
    assert_eq!(after, expected);
    assert_eq!(event_count(&pool).await, 2);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// A write runs only under `READ COMMITTED`: under `REPEATABLE READ` or
/// `SERIALIZABLE` it is `UnsupportedIsolation` and writes nothing.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn writes_run_only_at_read_committed() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::new();
    let before = snapshot(&pool).await;
    for level in ["REPEATABLE READ", "SERIALIZABLE"] {
        for write in [
            Write::CreateTenant,
            Write::UpdatePrincipal,
            Write::AddCheckerTenant,
        ] {
            let expected = if write.created_kind().is_some() {
                0
            } else {
                current_revision(&pool, write).await
            };
            let mut tx = pool.begin().await.unwrap();
            sqlx::query(AssertSqlSafe(format!(
                "SET TRANSACTION ISOLATION LEVEL {level}"
            )))
            .execute(&mut *tx)
            .await
            .unwrap();
            refused(
                call(&mut tx, &ids, write, write.key(), expected).await,
                "UnsupportedIsolation",
            );
            tx.commit().await.unwrap();
        }
    }
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}

/// The authorization holds until the write's transaction ends: a
/// revocation of the requester's credential waits for it.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn the_authorization_is_locked_until_the_transaction_ends() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::new();
    for (write, credential) in [
        (Write::CreateTenant, "crd_adm_sec"),
        (Write::CreatePrincipal, "crd_adm_trust_a"),
    ] {
        let mut tx = pool.begin().await.unwrap();
        call(&mut tx, &ids, write, write.key(), 0).await.unwrap();
        let mut other = pool.acquire().await.unwrap();
        let mut revoke = Connection::begin(&mut *other).await.unwrap();
        sqlx::query("SET LOCAL lock_timeout = '200ms'")
            .execute(&mut *revoke)
            .await
            .unwrap();
        let err = registry::test_support::revoke_admin_credential(&mut *revoke, credential, at(9))
            .await
            .unwrap_err();
        assert!(format!("{err:?}").contains("55P03"), "{err:?}");
        revoke.rollback().await.unwrap();
        tx.rollback().await.unwrap();
    }
    db.drop([pool]).await;
}

/// Runs `steps` in a transaction of its own and commits it, also after an
/// error, so a refusal shows that the write's savepoint left nothing.
async fn committed<T>(
    pool: &PgPool,
    steps: impl AsyncFnOnce(&mut Transaction<'_, Postgres>) -> Result<T, AdminWriteError>,
) -> Result<T, AdminWriteError> {
    let mut transaction = pool.begin().await.unwrap();
    let result = steps(&mut transaction).await;
    transaction.commit().await.unwrap();
    result
}

/// Disables `tenant_id` with the bare registry writer: a fixture step, not
/// a write under test.
async fn disable_tenant_row(pool: &PgPool, tenant_id: &str) {
    let revision = registry::get_tenant(pool, tenant_id)
        .await
        .unwrap()
        .revision;
    let patch = TenantPatch {
        name: None,
        status: Some(Status::Disabled),
    };
    registry::test_support::update_tenant(pool, tenant_id, revision, &patch)
        .await
        .unwrap();
}

fn tenant_patch(name: Option<&str>, status: Option<Status>) -> TenantPatch {
    TenantPatch {
        name: name.map(Into::into),
        status,
    }
}

fn principal_patch(name: Option<&str>, status: Option<Status>) -> PrincipalPatch {
    PrincipalPatch {
        name: name.map(Into::into),
        status,
    }
}

/// The tenant itself, once disabled, takes only a status-only write: a
/// rename, with or without an enable, is `TenantDisabled` and writes
/// nothing; a repeated disable, a status-only disable that names the
/// stored name and an enable apply; once enabled, a rename applies again.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn a_disabled_tenant_takes_only_status_only_writes_of_its_own() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(21);
    let sec = request(KEY_SEC, &ids);
    let done = committed(&pool, async |tx| {
        admin::disable_tenant(tx, &sec, "ten_a", 1).await
    })
    .await
    .unwrap();
    assert_eq!(done.event.action, "tenant.disable");
    let before = snapshot(&pool).await;
    for patch in [
        tenant_patch(Some("renamed"), None),
        tenant_patch(Some("renamed"), Some(Status::Enabled)),
        tenant_patch(Some("renamed"), Some(Status::Disabled)),
    ] {
        let result = committed(&pool, async |tx| {
            admin::update_tenant(tx, &sec, "ten_a", 2, &patch).await
        })
        .await;
        refused(result, "TenantDisabled");
    }
    assert_eq!(snapshot(&pool).await, before);
    let done = committed(&pool, async |tx| {
        admin::disable_tenant(tx, &sec, "ten_a", 2).await
    })
    .await
    .unwrap();
    assert_eq!(done.event.action, "tenant.disable");
    let patch = tenant_patch(Some("Tenant ten_a"), Some(Status::Disabled));
    committed(&pool, async |tx| {
        admin::update_tenant(tx, &sec, "ten_a", 3, &patch).await
    })
    .await
    .unwrap();
    let patch = tenant_patch(None, Some(Status::Enabled));
    let done = committed(&pool, async |tx| {
        admin::update_tenant(tx, &sec, "ten_a", 4, &patch).await
    })
    .await
    .unwrap();
    assert_eq!(done.event.action, "tenant.enable");
    assert_eq!(done.row.status, Status::Enabled);
    let patch = tenant_patch(Some("renamed"), None);
    let done = committed(&pool, async |tx| {
        admin::update_tenant(tx, &sec, "ten_a", 5, &patch).await
    })
    .await
    .unwrap();
    assert_eq!(done.row.name, "renamed");
    let patch = tenant_patch(Some("renamed b"), None);
    committed(&pool, async |tx| {
        admin::update_tenant(tx, &sec, "ten_b", 1, &patch).await
    })
    .await
    .unwrap();
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// In a disabled tenant a principal create (even of a disabled principal),
/// a rename, a re-enable and a rename with a disable are `TenantDisabled`,
/// write nothing and take no ID; a disable-only update, a disable and a
/// repeated disable apply. Another tenant's principals are unaffected, and
/// once the tenant is enabled again the refused re-enable applies. Every
/// operator that may not write in the tenant is `Unauthorized`, before the
/// tenant's status is read.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn a_disabled_tenant_takes_only_disable_only_principal_writes() {
    let (db, pool) = seeded().await;
    disable_tenant_row(&pool, "ten_a").await;
    let ids = SequentialIds::with_seed(22);
    let trust = request(KEY_TRUST_A, &ids);
    let before = snapshot(&pool).await;
    // The authorization comes first: an operator that may not write in the
    // tenant learns nothing of its status.
    for key in NEITHER.into_iter().chain([KEY_SEC, KEY_TRUST_B]) {
        let other = request(key, &ids);
        let new = PrincipalCreate {
            name: "principal-new".into(),
            status: Status::Enabled,
        };
        let result = committed(&pool, async |tx| {
            admin::create_workload_principal(tx, &other, "ten_a", &new).await
        })
        .await;
        refused(result, "Unauthorized");
        let patch = principal_patch(Some("renamed"), None);
        let result = committed(&pool, async |tx| {
            admin::update_principal(tx, &other, "ten_a", "wld_a", 1, &patch).await
        })
        .await;
        refused(result, "Unauthorized");
    }
    for status in [Status::Enabled, Status::Disabled] {
        let new = PrincipalCreate {
            name: "principal-new".into(),
            status,
        };
        let result = committed(&pool, async |tx| {
            admin::create_workload_principal(tx, &trust, "ten_a", &new).await
        })
        .await;
        refused(result, "TenantDisabled");
    }
    for patch in [
        principal_patch(Some("renamed"), None),
        principal_patch(Some("renamed"), Some(Status::Disabled)),
        principal_patch(None, Some(Status::Enabled)),
    ] {
        let result = committed(&pool, async |tx| {
            admin::update_principal(tx, &trust, "ten_a", "wld_a", 1, &patch).await
        })
        .await;
        refused(result, "TenantDisabled");
    }
    assert_eq!(snapshot(&pool).await, before);
    let fresh = SequentialIds::with_seed(22);
    for kind in IdKind::ALL {
        assert_eq!(ids.new_id(kind), fresh.new_id(kind), "{kind:?}");
    }
    let patch = principal_patch(Some("principal-wld_a"), Some(Status::Disabled));
    let done = committed(&pool, async |tx| {
        admin::update_principal(tx, &trust, "ten_a", "wld_a", 1, &patch).await
    })
    .await
    .unwrap();
    assert_eq!(done.event.action, "principal.disable");
    let done = committed(&pool, async |tx| {
        admin::disable_principal(tx, &trust, "ten_a", "svc_a", 1).await
    })
    .await
    .unwrap();
    assert_eq!(done.event.action, "principal.disable");
    let done = committed(&pool, async |tx| {
        admin::disable_principal(tx, &trust, "ten_a", "wld_a", 2).await
    })
    .await
    .unwrap();
    assert_eq!(done.row.revision, 3);
    let patch = principal_patch(None, Some(Status::Enabled));
    let result = committed(&pool, async |tx| {
        admin::update_principal(tx, &trust, "ten_a", "wld_a", 3, &patch).await
    })
    .await;
    refused(result, "TenantDisabled");
    let trust_b = request(KEY_TRUST_B, &ids);
    let new = PrincipalCreate {
        name: "principal-new".into(),
        status: Status::Enabled,
    };
    committed(&pool, async |tx| {
        admin::create_workload_principal(tx, &trust_b, "ten_b", &new).await
    })
    .await
    .unwrap();
    let sec = request(KEY_SEC, &ids);
    let enable = tenant_patch(None, Some(Status::Enabled));
    committed(&pool, async |tx| {
        admin::update_tenant(tx, &sec, "ten_a", 2, &enable).await
    })
    .await
    .unwrap();
    let done = committed(&pool, async |tx| {
        admin::update_principal(tx, &trust, "ten_a", "wld_a", 3, &patch).await
    })
    .await
    .unwrap();
    assert_eq!(done.event.action, "principal.enable");
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The assignment changes for `before` with `status` and, when `widen`,
/// one more scope.
fn assignment_changes(
    before: &AudienceTenantAssignment,
    status: Status,
    widen: bool,
) -> AudienceTenantAssignmentChanges {
    let mut allowed_scopes = before.allowed_scopes.clone();
    if widen {
        allowed_scopes.push("projects:write".into());
    }
    AudienceTenantAssignmentChanges {
        allowed_profiles: before.allowed_profiles.clone(),
        allowed_scopes,
        constraint_versions: before.constraint_versions.clone(),
        status,
    }
}

/// An assignment's writes follow its tenant: in a disabled tenant a create
/// (even of a disabled assignment), a widening, a widening with a disable
/// and a re-enable are `TenantDisabled`, write nothing and take no ID, as
/// is a create in a tenant that does not exist (`NotFound`); a
/// disable-only update and a disable apply; another tenant's assignments
/// are unaffected. Every other operator is `Unauthorized` first.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn a_disabled_tenant_takes_only_disable_only_assignment_writes() {
    let (db, pool) = seeded().await;
    disable_tenant_row(&pool, "ten_a").await;
    let ids = SequentialIds::with_seed(23);
    let sec = request(KEY_SEC, &ids);
    let before = snapshot(&pool).await;
    let create = |tenant_id: &str, status| AssignmentCreate {
        resource_server_id: "rs_2".into(),
        tenant_id: tenant_id.into(),
        allowed_profiles: vec![Profile::Wif],
        allowed_scopes: vec!["projects:read".into()],
        constraint_versions: vec![json!(1)],
        status,
    };
    for key in NEITHER.into_iter().chain([KEY_TRUST_A]) {
        let other = request(key, &ids);
        let new = create("ten_a", Status::Enabled);
        let result = committed(&pool, async |tx| {
            admin::create_audience_tenant_assignment(tx, &other, &new).await
        })
        .await;
        refused(result, "Unauthorized");
    }
    for status in [Status::Enabled, Status::Disabled] {
        let new = create("ten_a", status);
        let result = committed(&pool, async |tx| {
            admin::create_audience_tenant_assignment(tx, &sec, &new).await
        })
        .await;
        refused(result, "TenantDisabled");
    }
    // A tenant that does not exist is no eligible tenant either: the
    // locking read finds no row.
    let new = create("ten_missing", Status::Enabled);
    let result = committed(&pool, async |tx| {
        admin::create_audience_tenant_assignment(tx, &sec, &new).await
    })
    .await;
    refused(result, "Registry(NotFound)");
    let asgn_a = registry::get_audience_tenant_assignment(&pool, "asgn_a")
        .await
        .unwrap();
    for (status, widen) in [(Status::Enabled, true), (Status::Disabled, true)] {
        let changes = assignment_changes(&asgn_a, status, widen);
        let result = committed(&pool, async |tx| {
            admin::update_audience_tenant_assignment(tx, &sec, "asgn_a", 1, &changes).await
        })
        .await;
        refused(result, "TenantDisabled");
    }
    assert_eq!(snapshot(&pool).await, before);
    // No refused create took an ID: the tenant is checked before the
    // assignment's ID is generated.
    let fresh = SequentialIds::with_seed(23);
    for kind in IdKind::ALL {
        assert_eq!(ids.new_id(kind), fresh.new_id(kind), "{kind:?}");
    }
    let changes = assignment_changes(&asgn_a, Status::Disabled, false);
    let done = committed(&pool, async |tx| {
        admin::update_audience_tenant_assignment(tx, &sec, "asgn_a", 1, &changes).await
    })
    .await
    .unwrap();
    assert_eq!(done.event.action, "audience_tenant_assignment.disable");
    let done = committed(&pool, async |tx| {
        admin::disable_audience_tenant_assignment(tx, &sec, "asgn_a3", 1).await
    })
    .await
    .unwrap();
    assert_eq!(done.event.action, "audience_tenant_assignment.disable");
    let asgn_a3 = registry::get_audience_tenant_assignment(&pool, "asgn_a3")
        .await
        .unwrap();
    let changes = assignment_changes(&asgn_a3, Status::Enabled, false);
    let result = committed(&pool, async |tx| {
        admin::update_audience_tenant_assignment(tx, &sec, "asgn_a3", 2, &changes).await
    })
    .await;
    refused(result, "TenantDisabled");
    let new = create("ten_b", Status::Enabled);
    committed(&pool, async |tx| {
        admin::create_audience_tenant_assignment(tx, &sec, &new).await
    })
    .await
    .unwrap();
    let asgn_b = registry::get_audience_tenant_assignment(&pool, "asgn_b")
        .await
        .unwrap();
    let changes = assignment_changes(&asgn_b, Status::Enabled, true);
    committed(&pool, async |tx| {
        admin::update_audience_tenant_assignment(tx, &sec, "asgn_b", 1, &changes).await
    })
    .await
    .unwrap();
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// Adding a disabled tenant to a checker's tenant set is `TenantDisabled`
/// and writes nothing; removing one applies; an enabled tenant is added.
/// The writes in no tenant (resource servers, checkers, actions) apply
/// while a tenant is disabled.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn a_disabled_tenant_is_never_added_to_a_checker_and_instance_writes_go_on() {
    let (db, pool) = seeded().await;
    disable_tenant_row(&pool, "ten_a").await;
    let ids = SequentialIds::with_seed(24);
    let sec = request(KEY_SEC, &ids);
    let before = snapshot(&pool).await;
    let result = committed(&pool, async |tx| {
        admin::add_resource_server_checker_tenant(tx, &sec, "chk_2", 1, "ten_a").await
    })
    .await;
    refused(result, "TenantDisabled");
    assert_eq!(snapshot(&pool).await, before);
    committed(&pool, async |tx| {
        admin::remove_resource_server_checker_tenant(tx, &sec, "chk_1", 2, "ten_a").await
    })
    .await
    .unwrap();
    committed(&pool, async |tx| {
        admin::add_resource_server_checker_tenant(tx, &sec, "chk_2", 1, "ten_b").await
    })
    .await
    .unwrap();
    for write in WRITES.into_iter().filter(|write| {
        !matches!(
            write,
            Write::CreateTenant
                | Write::UpdateTenant
                | Write::DisableTenant
                | Write::CreatePrincipal
                | Write::UpdatePrincipal
                | Write::DisablePrincipal
                | Write::CreateAssignment
                | Write::UpdateAssignment
                | Write::DisableAssignment
                | Write::AddCheckerTenant
                | Write::RemoveCheckerTenant
        )
    }) {
        run(&pool, &ids, write, write.key(), Revision::Current)
            .await
            .unwrap_or_else(|err| panic!("{write:?}: {err:?}"));
    }
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// A write in a tenant holds the tenant row `FOR SHARE` until its
/// transaction ends: a tenant disable waits for it (here, until its lock
/// timeout). This holds for every write of the "Disabled tenants" table
/// but the tenant's own, a checker tenant removal included, which takes
/// the lock although it is allowed in either status.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn the_tenant_check_is_locked_until_the_transaction_ends() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::new();
    for (write, tenant_id) in [
        (Write::CreatePrincipal, "ten_a"),
        (Write::UpdatePrincipal, "ten_a"),
        (Write::DisablePrincipal, "ten_a"),
        (Write::CreateAssignment, "ten_a"),
        (Write::UpdateAssignment, "ten_a"),
        (Write::DisableAssignment, "ten_b"),
        (Write::AddCheckerTenant, "ten_b"),
        (Write::RemoveCheckerTenant, "ten_a"),
    ] {
        let expected = match write.created_kind() {
            Some(_) => 0,
            None => current_revision(&pool, write).await,
        };
        let mut tx = pool.begin().await.unwrap();
        call(&mut tx, &ids, write, write.key(), expected)
            .await
            .unwrap_or_else(|err| panic!("{write:?}: {err:?}"));
        let mut other = pool.acquire().await.unwrap();
        let mut disable = Connection::begin(&mut *other).await.unwrap();
        sqlx::query("SET LOCAL lock_timeout = '200ms'")
            .execute(&mut *disable)
            .await
            .unwrap();
        let patch = tenant_patch(None, Some(Status::Disabled));
        let err = registry::test_support::update_tenant(&mut *disable, tenant_id, 1, &patch)
            .await
            .unwrap_err();
        assert!(format!("{err:?}").contains("55P03"), "{write:?}: {err:?}");
        disable.rollback().await.unwrap();
        tx.rollback().await.unwrap();
    }
    db.drop([pool]).await;
}

/// A generator that gives no ID, at any of the calls a write makes (a
/// create's object ID and a tenant create's secret namespace, before the
/// registry write, and every write's event ID, after it), fails the write
/// with `Id` and leaves nothing written, although the outer transaction
/// then commits: the savepoint takes back the row written before the
/// event's ID failed. The write asks for no ID
/// after the failed one, and, with a generator that does not fail, for
/// exactly those IDs.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn a_failing_generator_leaves_nothing() {
    let (db, pool) = seeded().await;
    let shared = SequentialIds::with_seed(7);
    for write in WRITES {
        let calls = match write.created_kind() {
            Some(IdKind::Tenant) => 3,
            Some(_) => 2,
            None => 1,
        };
        let before = snapshot(&pool).await;
        for fail_at in 1..=calls {
            for error in [IdError::SourceFailed, IdError::Exhausted] {
                let ids = FailingIds::new(&shared, fail_at, error);
                let result = run(&pool, &ids, write, write.key(), Revision::Current).await;
                refused(result, &format!("Id({error:?})"));
                assert_eq!(ids.calls(), fail_at, "{write:?}");
                assert_eq!(snapshot(&pool).await, before, "{write:?} at {fail_at}");
            }
        }
        let ids = FailingIds::new(&shared, usize::MAX, IdError::SourceFailed);
        run(&pool, &ids, write, write.key(), Revision::Current)
            .await
            .unwrap_or_else(|err| panic!("{write:?}: {err:?}"));
        assert_eq!(ids.calls(), calls, "{write:?}");
    }
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// `SequentialIds` at the end of a counter is `Exhausted`, and a write
/// that needs an ID of that kind, for its object or its event, writes
/// nothing.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn an_exhausted_generator_writes_nothing() {
    let (db, pool) = seeded().await;
    let before = snapshot(&pool).await;
    for (write, kind) in [
        (Write::CreateTenant, IdKind::Tenant),
        (Write::CreateTenant, IdKind::TenantSecretNamespace),
        (Write::CreateTenant, IdKind::AuditEvent),
        (Write::CreatePrincipal, IdKind::WorkloadPrincipal),
        (Write::CreatePrincipal, IdKind::AuditEvent),
        (Write::CreateChecker, IdKind::Checker),
        (Write::UpdateTenant, IdKind::AuditEvent),
        (Write::DisablePrincipal, IdKind::AuditEvent),
        (Write::AddCheckerTenant, IdKind::AuditEvent),
    ] {
        let ids = SequentialIds::with_last_count(kind, u64::MAX);
        let result = run(&pool, &ids, write, write.key(), Revision::Current).await;
        refused(result, "Id(Exhausted)");
        assert_eq!(snapshot(&pool).await, before, "{write:?} {kind:?}");
    }
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// No refusal's `Display` or `Debug` holds a value of the request: a key,
/// a key's bytes, an ID, a name, a namespace or an audience.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn errors_omit_the_requests_values() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(0x5ec7);
    let markers = [
        KEY_SEC,
        KEY_TRUST_A,
        "key_revoked",
        KEY_UNKNOWN,
        "ten_a",
        "ten_b",
        "wld_a",
        "usr_a",
        "chk_1",
        "rs_1",
        "ns_a",
        "https://api1.example",
        "principal-wld_a",
        "adm_",
        "crd_",
        // The key's bytes, as hexadecimal and as a `Debug` of a `Vec<u8>`.
        "d0c88e",
        "208, 200",
    ];
    let generated = SequentialIds::with_seed(0x5ec7);
    let mut errors = Vec::new();
    for (write, key, revision) in [
        (Write::CreateTenant, KEY_UNKNOWN, Revision::Current),
        (Write::UpdatePrincipal, "key_revoked", Revision::Current),
        (Write::UpdatePrincipal, KEY_TRUST_A, Revision::Stale),
        (Write::RemoveCheckerTenant, KEY_SEC, Revision::Stale),
    ] {
        errors.push(run(&pool, &ids, write, key, revision).await.unwrap_err());
    }
    let failing = FailingIds::new(&ids, 2, IdError::SourceFailed);
    let write = Write::CreateTenant;
    let result = run(&pool, &failing, write, KEY_SEC, Revision::Current).await;
    errors.push(result.unwrap_err());
    let sec = request(KEY_SEC, &ids);
    let trust = request(KEY_TRUST_A, &ids);
    let mut tx = pool.begin().await.unwrap();
    errors.push(
        admin::create_tenant(
            &mut tx,
            &sec,
            "ns_a",
            &TenantCreate {
                name: "ten_a".into(),
                status: Status::Enabled,
            },
        )
        .await
        .unwrap_err(),
    );
    errors.push(
        admin::create_workload_principal(
            &mut tx,
            &trust,
            "ten_a",
            &PrincipalCreate {
                name: "principal-wld_a".into(),
                status: Status::Enabled,
            },
        )
        .await
        .unwrap_err(),
    );
    errors.push(
        admin::update_principal(
            &mut tx,
            &trust,
            "ten_a",
            "usr_a",
            1,
            &PrincipalPatch::default(),
        )
        .await
        .unwrap_err(),
    );
    errors.push(
        admin::update_principal(
            &mut tx,
            &trust,
            "ten_a",
            "wld_b",
            1,
            &PrincipalPatch::default(),
        )
        .await
        .unwrap_err(),
    );
    errors.push(
        admin::add_resource_server_checker_tenant(&mut tx, &sec, "chk_1", 2, "ten_a")
            .await
            .unwrap_err(),
    );
    let truncated = CheckerCreate {
        resource_server_id: "rs_1".into(),
        public_key_der: P256_SPKI[..P256_SPKI.len() - 1].to_vec(),
        status: Status::Enabled,
    };
    assert!(!format!("{truncated:?}").contains("208, 200"));
    errors.push(
        admin::create_resource_server_checker(&mut tx, &sec, &truncated)
            .await
            .unwrap_err(),
    );
    tx.commit().await.unwrap();
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("SET TRANSACTION ISOLATION LEVEL SERIALIZABLE")
        .execute(&mut *tx)
        .await
        .unwrap();
    errors.push(
        admin::disable_tenant(&mut tx, &sec, "ten_a", 1)
            .await
            .unwrap_err(),
    );
    tx.rollback().await.unwrap();
    let mut seen = Vec::new();
    for err in &errors {
        seen.push(format!("{err:?}"));
        for text in [format!("{err}"), format!("{err:?}")] {
            for marker in markers
                .iter()
                .map(ToString::to_string)
                .chain([generated.new_id(IdKind::Tenant).unwrap()])
            {
                assert!(!text.contains(&marker), "{text:?} holds {marker:?}");
            }
        }
    }
    assert_eq!(
        seen,
        [
            "Unauthorized",
            "Unauthorized",
            "Registry(StaleRevision)",
            "Registry(StaleRevision)",
            "Id(SourceFailed)",
            "Registry(AlreadyExists { constraint: \"tenant_secret_namespace_key\" })",
            "Registry(AlreadyExists { constraint: \"principal_tenant_id_kind_name_key\" })",
            "PrincipalKindNotAllowed",
            "Registry(NotFound)",
            "Registry(AlreadyExists { constraint: \"resource_server_checker_tenant_pkey\" })",
            "PublicKey(Truncated)",
            "UnsupportedIsolation",
        ]
    );
    db.drop([pool]).await;
}

/// Sets the row's signature algorithm policy as the startup mirror would,
/// without a revision bump.
async fn set_algorithms(pool: &PgPool, key: PolicyKey, state: AlgorithmState) {
    sqlx::query("UPDATE instance_security_policy SET signature_algorithm_policy = $1")
        .bind(AlgorithmPolicy::default().with(key, state).canonical())
        .execute(pool)
        .await
        .unwrap();
}

/// The signature algorithm policy on a checker's key
/// (`docs/proposals/signature-algorithm-policy.md`, slice 2, after the 2a
/// amendment): a create, a rotation to another key and a re-enable each
/// put a key to a new use, so a refused algorithm is `AlgorithmRefused`
/// (400 `invalid_request`) after the key's own checks, with nothing written
/// and no ID taken; a disable, or any write that keeps an enabled checker's
/// key, does not check it, so a checker enrolled before the refusal keeps
/// working (U2). A flagged one is accepted with a
/// `resource_server_checker.use_flagged_algorithm` event after the write's
/// own, of no tenant, and a WARN naming the checker and the key.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn the_signature_algorithm_policy_gates_a_checker_key() {
    gates_a_checker_key(AlgorithmState::Refused).await;
}

/// Slice 4: `blocked` refuses a checker key's new use exactly as `refused`
/// does (the same errors, WARN lines and writes), and a checker enrolled
/// before keeps its existing use (its authentication is not built).
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn a_blocked_algorithm_gates_a_checker_key_as_a_refused_one() {
    gates_a_checker_key(AlgorithmState::Blocked).await;
}

/// [`the_signature_algorithm_policy_gates_a_checker_key`], with `p256` in
/// `refusing_state` (`refused` or `blocked`) for its refusals.
async fn gates_a_checker_key(refusing_state: AlgorithmState) {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(171);
    let sec = request(KEY_SEC, &ids);
    // `chk_2`, recorded `p256` and enabled, from before the refusal.
    set_algorithms(&pool, PolicyKey::P256, refusing_state).await;
    let (logs, guard) = Captured::start();
    let secrets = [P256_IDENTITY, "d0c88e"];
    let used = SequentialIds::with_seed(172);
    let refusing = request(KEY_SEC, &used);
    let p256 = CheckerCreate {
        resource_server_id: "rs_2".into(),
        public_key_der: P256_SPKI.to_vec(),
        status: Status::Enabled,
    };
    let before = snapshot(&pool).await;
    let result = committed(&pool, async |tx| {
        admin::create_resource_server_checker(tx, &refusing, &p256).await
    })
    .await;
    assert_eq!(
        result.as_ref().map(|_| ()).map_err(from_admin_write),
        Err(AdminHttpError::INVALID_REQUEST)
    );
    refused(result, "AlgorithmRefused");
    // A disabled create too: the key is in use once enabled.
    let disabled = CheckerCreate {
        status: Status::Disabled,
        ..p256.clone()
    };
    refused(
        committed(&pool, async |tx| {
            admin::create_resource_server_checker(tx, &refusing, &disabled).await
        })
        .await,
        "AlgorithmRefused",
    );
    let rotation = CheckerChanges {
        public_key_der: Some(P256_SPKI.to_vec()),
        status: Status::Enabled,
    };
    refused(
        committed(&pool, async |tx| {
            admin::update_resource_server_checker(tx, &refusing, "chk_1", 2, &rotation).await
        })
        .await,
        "AlgorithmRefused",
    );
    assert_eq!(snapshot(&pool).await, before);
    let fresh = SequentialIds::with_seed(172);
    for kind in IdKind::ALL {
        assert_eq!(used.new_id(kind), fresh.new_id(kind), "{kind:?}");
    }
    // The existing `chk_2`: a write that keeps it enabled with its key, a
    // disable, then a re-enable, refused.
    let keep = CheckerChanges {
        public_key_der: None,
        status: Status::Enabled,
    };
    let revision = registry::get_resource_server_checker(&pool, "chk_2")
        .await
        .unwrap()
        .revision;
    let kept = committed(&pool, async |tx| {
        admin::update_resource_server_checker(tx, &sec, "chk_2", revision, &keep).await
    })
    .await
    .unwrap();
    let disabled = committed(&pool, async |tx| {
        admin::disable_resource_server_checker(tx, &sec, "chk_2", kept.row.revision).await
    })
    .await
    .unwrap();
    let before = snapshot(&pool).await;
    refused(
        committed(&pool, async |tx| {
            admin::update_resource_server_checker(tx, &sec, "chk_2", disabled.row.revision, &keep)
                .await
        })
        .await,
        "AlgorithmRefused",
    );
    assert_eq!(snapshot(&pool).await, before);
    // Ed25519 still enrolls.
    let ed = CheckerCreate {
        public_key_der: ED25519_SPKI.to_vec(),
        ..p256.clone()
    };
    committed(&pool, async |tx| {
        admin::create_resource_server_checker(tx, &sec, &ed).await
    })
    .await
    .unwrap();
    assert_eq!(
        logs.take(&secrets),
        [
            warn("refused", "resource_server_checker", None, "p256"),
            warn("refused", "resource_server_checker", None, "p256"),
            warn("refused", "resource_server_checker", None, "p256"),
            warn("refused", "resource_server_checker", None, "p256"),
        ]
    );

    // Flagged: the re-enable and a create, each with its event.
    set_algorithms(&pool, PolicyKey::P256, AlgorithmState::Flagged).await;
    let enabled = committed(&pool, async |tx| {
        admin::update_resource_server_checker(tx, &sec, "chk_2", disabled.row.revision, &keep).await
    })
    .await
    .unwrap();
    assert_eq!(enabled.event.action, "resource_server_checker.enable");
    let flag = |id: &str| {
        (
            None::<String>,
            AuditActor::Operator("adm_sec".into()).canonical_json(),
            "resource_server_checker.use_flagged_algorithm".to_owned(),
            id.to_owned(),
            None::<i64>,
            None::<i64>,
            "success".to_owned(),
        )
    };
    let last = last_event(&pool).await;
    assert_eq!(
        (last.1, last.2, last.3, last.4, last.5, last.6, last.7),
        flag("chk_2")
    );
    let created = committed(&pool, async |tx| {
        admin::create_resource_server_checker(tx, &sec, &p256).await
    })
    .await
    .unwrap();
    let last = last_event(&pool).await;
    assert_eq!(
        (last.1, last.2, last.3, last.4, last.5, last.6, last.7),
        flag(&created.row.id)
    );
    assert_eq!(
        logs.take(&secrets),
        [
            warn("flagged", "resource_server_checker", Some("chk_2"), "p256"),
            warn(
                "flagged",
                "resource_server_checker",
                Some(&created.row.id),
                "p256"
            ),
        ]
    );
    drop(guard);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

// Constraint schemas: the form of `constraint_versions` and the dimensions
// of the actions (see the module docs of `admin`, "Constraint schemas").

/// A resource server schema whose version 1 defines no dimension.
fn empty_schema() -> serde_json::Value {
    json!({"version": 1, "dimensions": {}})
}

/// The changes that keep every column of `before` but its constraint
/// versions and status.
fn server_changes(
    before: &ResourceServer,
    constraint_versions: Vec<serde_json::Value>,
    status: Status,
) -> ResourceServerChanges {
    ResourceServerChanges {
        name: before.name.clone(),
        allowed_profiles: before.allowed_profiles.clone(),
        scopes: before.scopes.clone(),
        constraint_versions,
        status,
    }
}

/// The changes that keep every column of `before` but its required
/// dimensions and status.
fn action_changes(
    before: &ResourceAction,
    dimensions: &[&str],
    status: Status,
) -> ResourceActionChanges {
    ResourceActionChanges {
        required_scopes: before.required_scopes.clone(),
        accepted_profiles: before.accepted_profiles.clone(),
        required_resource_dimensions: dimensions.iter().map(|&name| name.into()).collect(),
        live_check_required: before.live_check_required,
        stream_capable: before.stream_capable,
        max_stream_duration_seconds: before.max_stream_duration_seconds,
        max_session_lease_seconds: before.max_session_lease_seconds,
        status,
    }
}

/// An action rule `name` of `server` that requires `dimensions`.
fn action_create(server: &str, name: &str, dimensions: &[&str], status: Status) -> ActionCreate {
    ActionCreate {
        resource_server_id: server.into(),
        action_name: name.into(),
        required_scopes: vec!["projects:read".into()],
        accepted_profiles: vec![Profile::Wif],
        required_resource_dimensions: dimensions.iter().map(|&name| name.into()).collect(),
        live_check_required: true,
        stream_capable: false,
        max_stream_duration_seconds: None,
        max_session_lease_seconds: 5,
        status,
    }
}

/// `ids`, seeded with `seed`, has given no ID yet.
#[track_caller]
fn assert_no_id_taken(ids: &SequentialIds, seed: u64) {
    let fresh = SequentialIds::with_seed(seed);
    for kind in IdKind::ALL {
        assert_eq!(ids.new_id(kind), fresh.new_id(kind), "{kind:?}");
    }
}

/// The current row of the resource server `id`.
async fn server_row(pool: &PgPool, id: &str) -> ResourceServer {
    registry::get_resource_server(pool, id).await.unwrap()
}

/// The current row of the action rule `id`.
async fn action_row(pool: &PgPool, id: &str) -> ResourceAction {
    registry::get_resource_action(pool, id).await.unwrap()
}

/// A resource server create or update whose `constraint_versions` is not in
/// the schema form, and an assignment create or update whose versions are
/// not strictly increasing positive integers from 1, is
/// `InvalidConstraintSchema`, also when the update disables (it is not
/// status-only): nothing written, no event, no ID taken. The authorization
/// and the revision are checked first. A schema of several versions, a
/// version without dimensions and several assignment versions apply.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn constraint_versions_not_in_their_form_write_nothing() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(61);
    let sec = request(KEY_SEC, &ids);
    let other = request(KEY_TRUST_A, &ids);
    let before = snapshot(&pool).await;
    let rule = json!({"required": true});
    let long = "d".repeat(256);
    let servers = [
        vec![],
        vec![json!(1)],
        vec![json!({"version": 2, "dimensions": {}})],
        vec![json!({"version": 0, "dimensions": {}})],
        vec![json!({"version": 1.0, "dimensions": {}})],
        vec![json!({"version": "1", "dimensions": {}})],
        vec![empty_schema(), empty_schema()],
        vec![json!({"version": 2, "dimensions": {}}), empty_schema()],
        vec![json!({"version": 1})],
        vec![json!({"version": 1, "dimensions": []})],
        vec![json!({"version": 1, "dimensions": {}, "authorization": {}})],
        vec![json!({"version": 1, "dimensions": {"": rule}})],
        vec![json!({"version": 1, "dimensions": {"version": rule}})],
        vec![json!({"version": 1, "dimensions": {"authorization": rule}})],
        vec![json!({"version": 1, "dimensions": {long.clone(): rule}})],
        vec![json!({"version": 1, "dimensions": {"project": {}}})],
        vec![json!({"version": 1, "dimensions": {"project": {"required": "yes"}}})],
        vec![json!({"version": 1, "dimensions": {"project": {"required": true, "x": 1}}})],
    ];
    let rs_2 = server_row(&pool, "rs_2").await;
    for versions in servers {
        let new = ResourceServerCreate {
            audience: "https://created.example".into(),
            name: "Created".into(),
            allowed_profiles: vec![Profile::Wif],
            scopes: vec!["projects:read".into()],
            constraint_versions: versions.clone(),
            status: Status::Enabled,
        };
        let result = committed(&pool, async |tx| {
            admin::create_resource_server(tx, &other, &new).await
        })
        .await;
        refused(result, "Unauthorized");
        let result = committed(&pool, async |tx| {
            admin::create_resource_server(tx, &sec, &new).await
        })
        .await;
        refused(result, "InvalidConstraintSchema");
        for status in [Status::Enabled, Status::Disabled] {
            let changes = server_changes(&rs_2, versions.clone(), status);
            let result = committed(&pool, async |tx| {
                admin::update_resource_server(tx, &sec, "rs_2", rs_2.revision + 1, &changes).await
            })
            .await;
            refused(result, "Registry(StaleRevision)");
            let result = committed(&pool, async |tx| {
                admin::update_resource_server(tx, &sec, "rs_2", rs_2.revision, &changes).await
            })
            .await;
            refused(result, "InvalidConstraintSchema");
        }
    }
    let assignments = [
        vec![],
        vec![json!(2)],
        vec![json!(0), json!(1)],
        vec![json!(1), json!(1)],
        vec![json!(1), json!(3), json!(2)],
        vec![json!(1.0)],
        vec![json!(-1)],
        vec![json!("1")],
        vec![json!({"version": 1})],
    ];
    let asgn_a = registry::get_audience_tenant_assignment(&pool, "asgn_a")
        .await
        .unwrap();
    for versions in assignments {
        // `[1.0]` is `jsonb`-equal to the stored `[1]`: with `disabled` it
        // makes a disable-only update, which checks nothing (see
        // `disables_check_no_constraint_versions`).
        let statuses: &[Status] = if versions == [json!(1.0)] {
            &[Status::Enabled]
        } else {
            &[Status::Enabled, Status::Disabled]
        };
        let new = AssignmentCreate {
            resource_server_id: "rs_2".into(),
            tenant_id: "ten_a".into(),
            allowed_profiles: vec![Profile::Wif],
            allowed_scopes: vec!["projects:read".into()],
            constraint_versions: versions.clone(),
            status: Status::Enabled,
        };
        let result = committed(&pool, async |tx| {
            admin::create_audience_tenant_assignment(tx, &sec, &new).await
        })
        .await;
        refused(result, "InvalidConstraintSchema");
        for &status in statuses {
            let mut changes = assignment_changes(&asgn_a, status, false);
            changes.constraint_versions = versions.clone();
            let result = committed(&pool, async |tx| {
                admin::update_audience_tenant_assignment(tx, &sec, "asgn_a", 1, &changes).await
            })
            .await;
            refused(result, "InvalidConstraintSchema");
        }
    }
    assert_eq!(snapshot(&pool).await, before);
    assert_no_id_taken(&ids, 61);
    let ids = SequentialIds::with_seed(62);
    let sec = request(KEY_SEC, &ids);
    let several = vec![
        empty_schema(),
        json!({"version": 2, "dimensions": {"region": {"required": false}}}),
        json!({"version": 5, "dimensions": {"d".repeat(255): {"required": true}}}),
    ];
    let new = ResourceServerCreate {
        audience: "https://created.example".into(),
        name: "Created".into(),
        allowed_profiles: vec![Profile::Wif],
        scopes: vec!["projects:read".into()],
        constraint_versions: several.clone(),
        status: Status::Enabled,
    };
    let created = committed(&pool, async |tx| {
        admin::create_resource_server(tx, &sec, &new).await
    })
    .await
    .unwrap();
    assert_eq!(created.row.constraint_versions, several);
    let changes = server_changes(&rs_2, several.clone(), Status::Enabled);
    committed(&pool, async |tx| {
        admin::update_resource_server(tx, &sec, "rs_2", rs_2.revision, &changes).await
    })
    .await
    .unwrap();
    let mut changes = assignment_changes(&asgn_a, Status::Enabled, false);
    changes.constraint_versions = vec![json!(1), json!(2), json!(7)];
    let done = committed(&pool, async |tx| {
        admin::update_audience_tenant_assignment(tx, &sec, "asgn_a", 1, &changes).await
    })
    .await
    .unwrap();
    assert_eq!(done.row.constraint_versions, changes.constraint_versions);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// An action create or update (other than a disable) whose required
/// dimensions are not all defined by version 1 of its resource server's
/// schema is `UnknownResourceDimension`, whatever the action's status: a
/// later version's dimension does not count, and a stored schema not in its
/// form defines none. Nothing is written and no ID taken. An empty list
/// needs no definition, and a missing resource server is the foreign key's
/// refusal, after the ID, as before.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn an_action_requires_only_what_version_one_of_its_server_defines() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(63);
    let sec = request(KEY_SEC, &ids);
    // `rs_1`: version 1 defines `project`, version 2 `region`.
    let rs_1 = server_row(&pool, "rs_1").await;
    let schema = vec![
        project_schema(),
        json!({"version": 2, "dimensions": {"region": {"required": false}}}),
    ];
    let changes = server_changes(&rs_1, schema, Status::Enabled);
    committed(&pool, async |tx| {
        admin::update_resource_server(tx, &sec, "rs_1", rs_1.revision, &changes).await
    })
    .await
    .unwrap();
    // `rs_3`: stored outside the service, not in the schema form.
    set_jsonb(
        &pool,
        "resource_server",
        "rs_3",
        r#"[{"version": 1, "dimensions": {"project": {"required": 1}}}]"#,
    )
    .await;
    let refusing = SequentialIds::with_seed(64);
    let sec = request(KEY_SEC, &refusing);
    let before = snapshot(&pool).await;
    for (server, dimensions) in [
        ("rs_1", &["project", "region"][..]),
        ("rs_1", &["region"]),
        ("rs_1", &["Project"]),
        ("rs_2", &["region"]),
        ("rs_3", &["project"]),
    ] {
        for status in [Status::Enabled, Status::Disabled] {
            let new = action_create(server, "projects.create", dimensions, status);
            let result = committed(&pool, async |tx| {
                admin::create_resource_action(tx, &sec, &new).await
            })
            .await;
            refused(result, "UnknownResourceDimension");
        }
    }
    let act_1 = action_row(&pool, "act_1").await;
    for status in [Status::Enabled, Status::Disabled] {
        let changes = action_changes(&act_1, &["project", "region"], status);
        let result = committed(&pool, async |tx| {
            admin::update_resource_action(tx, &sec, "act_1", act_1.revision, &changes).await
        })
        .await;
        refused(result, "UnknownResourceDimension");
    }
    assert_eq!(snapshot(&pool).await, before);
    assert_no_id_taken(&refusing, 64);
    // The foreign key refuses after the ID is generated.
    for dimensions in [&["project"][..], &[]] {
        let new = action_create("rs_missing", "projects.create", dimensions, Status::Enabled);
        let result = committed(&pool, async |tx| {
            admin::create_resource_action(tx, &sec, &new).await
        })
        .await;
        assert!(
            matches!(
                result,
                Err(AdminWriteError::Registry(RegistryError::Invariant { .. }))
            ),
            "{result:?}"
        );
    }
    assert_eq!(snapshot(&pool).await, before);
    let sec = request(KEY_SEC, &ids);
    for (server, dimensions) in [
        ("rs_1", &["project"][..]),
        ("rs_1", &[]),
        ("rs_2", &[]),
        ("rs_3", &[]),
    ] {
        let name = format!("projects.create{}", dimensions.len());
        let new = action_create(server, &name, dimensions, Status::Enabled);
        committed(&pool, async |tx| {
            admin::create_resource_action(tx, &sec, &new).await
        })
        .await
        .unwrap_or_else(|err| panic!("{server} {dimensions:?}: {err:?}"));
    }
    let changes = action_changes(&act_1, &[], Status::Enabled);
    let done = committed(&pool, async |tx| {
        admin::update_resource_action(tx, &sec, "act_1", act_1.revision, &changes).await
    })
    .await
    .unwrap();
    assert_eq!(done.event.action, "resource_action.update");
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// A resource server update whose schema's version 1 leaves out a
/// dimension that an enabled action of the server requires is
/// `RequiredDimensionInUse`, also when the dimension moves to a later
/// version and when the update disables the server: nothing written, no ID
/// taken. A disabled action does not count; once every action requiring
/// the dimension is disabled the update applies, and re-enabling such an
/// action, or changing it while disabled, is then
/// `UnknownResourceDimension`.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn a_server_schema_keeps_what_its_enabled_actions_require() {
    let (db, pool) = seeded().await;
    let refusing = SequentialIds::with_seed(65);
    let sec = request(KEY_SEC, &refusing);
    let rs_1 = server_row(&pool, "rs_1").await;
    let dropped = [
        vec![empty_schema()],
        vec![
            empty_schema(),
            json!({"version": 2, "dimensions": {"project": {"required": true}}}),
        ],
        vec![json!({"version": 1, "dimensions": {"region": {"required": true}}})],
    ];
    let before = snapshot(&pool).await;
    for versions in &dropped {
        for status in [Status::Enabled, Status::Disabled] {
            let changes = server_changes(&rs_1, versions.clone(), status);
            let result = committed(&pool, async |tx| {
                admin::update_resource_server(tx, &sec, "rs_1", rs_1.revision, &changes).await
            })
            .await;
            refused(result, "RequiredDimensionInUse");
        }
    }
    assert_eq!(snapshot(&pool).await, before);
    assert_no_id_taken(&refusing, 65);
    let ids = SequentialIds::with_seed(66);
    let sec = request(KEY_SEC, &ids);
    committed(&pool, async |tx| {
        admin::disable_resource_action(tx, &sec, "act_1", 1).await
    })
    .await
    .unwrap();
    // `act_2` is still enabled.
    let changes = server_changes(&rs_1, dropped[0].clone(), Status::Enabled);
    let result = committed(&pool, async |tx| {
        admin::update_resource_server(tx, &sec, "rs_1", rs_1.revision, &changes).await
    })
    .await;
    refused(result, "RequiredDimensionInUse");
    let act_2 = action_row(&pool, "act_2").await;
    let disable = action_changes(&act_2, &["project"], Status::Disabled);
    let done = committed(&pool, async |tx| {
        admin::update_resource_action(tx, &sec, "act_2", act_2.revision, &disable).await
    })
    .await
    .unwrap();
    assert_eq!(done.event.action, "resource_action.disable");
    let done = committed(&pool, async |tx| {
        admin::update_resource_server(tx, &sec, "rs_1", rs_1.revision, &changes).await
    })
    .await
    .unwrap();
    assert_eq!(done.row.constraint_versions, [empty_schema()]);
    let before = snapshot(&pool).await;
    let act_1 = action_row(&pool, "act_1").await;
    for changes in [
        action_changes(&act_1, &["project"], Status::Enabled),
        ResourceActionChanges {
            max_session_lease_seconds: 7,
            ..action_changes(&act_1, &["project"], Status::Disabled)
        },
    ] {
        let result = committed(&pool, async |tx| {
            admin::update_resource_action(tx, &sec, "act_1", act_1.revision, &changes).await
        })
        .await;
        refused(result, "UnknownResourceDimension");
    }
    assert_eq!(snapshot(&pool).await, before);
    let enable = action_changes(&act_1, &[], Status::Enabled);
    let done = committed(&pool, async |tx| {
        admin::update_resource_action(tx, &sec, "act_1", act_1.revision, &enable).await
    })
    .await
    .unwrap();
    assert_eq!(done.event.action, "resource_action.update");
    assert_eq!(done.row.status, Status::Enabled);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// A disable checks no constraint versions: a short disable and a
/// status-only update to `disabled` apply to a resource server and an
/// assignment whose stored versions are not in their form, and to an action
/// whose server's stored schema defines none of its dimensions. A
/// status-only enable of each is checked, and refused.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn disables_check_no_constraint_versions() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(67);
    let sec = request(KEY_SEC, &ids);
    set_jsonb(&pool, "resource_server", "rs_3", "[1]").await;
    set_jsonb(&pool, "audience_tenant_assignment", "asgn_a3", "[2]").await;
    set_jsonb(&pool, "resource_server", "rs_1", "[1]").await;
    let rs_3 = server_row(&pool, "rs_3").await;
    let disable = server_changes(&rs_3, vec![json!(1)], Status::Disabled);
    let done = committed(&pool, async |tx| {
        admin::update_resource_server(tx, &sec, "rs_3", rs_3.revision, &disable).await
    })
    .await
    .unwrap();
    assert_eq!(done.event.action, "resource_server.disable");
    let done = committed(&pool, async |tx| {
        admin::disable_resource_server(tx, &sec, "rs_3", rs_3.revision + 1).await
    })
    .await
    .unwrap();
    assert_eq!(done.event.action, "resource_server.disable");
    let enable = server_changes(&rs_3, vec![json!(1)], Status::Enabled);
    let result = committed(&pool, async |tx| {
        admin::update_resource_server(tx, &sec, "rs_3", rs_3.revision + 2, &enable).await
    })
    .await;
    refused(result, "InvalidConstraintSchema");
    let asgn_a3 = registry::get_audience_tenant_assignment(&pool, "asgn_a3")
        .await
        .unwrap();
    assert_eq!(asgn_a3.constraint_versions, [json!(2)]);
    let disable = assignment_changes(&asgn_a3, Status::Disabled, false);
    let done = committed(&pool, async |tx| {
        admin::update_audience_tenant_assignment(tx, &sec, "asgn_a3", asgn_a3.revision, &disable)
            .await
    })
    .await
    .unwrap();
    assert_eq!(done.event.action, "audience_tenant_assignment.disable");
    let done = committed(&pool, async |tx| {
        admin::disable_audience_tenant_assignment(tx, &sec, "asgn_a3", asgn_a3.revision + 1).await
    })
    .await
    .unwrap();
    assert_eq!(done.event.action, "audience_tenant_assignment.disable");
    let enable = assignment_changes(&asgn_a3, Status::Enabled, false);
    let result = committed(&pool, async |tx| {
        admin::update_audience_tenant_assignment(tx, &sec, "asgn_a3", asgn_a3.revision + 2, &enable)
            .await
    })
    .await;
    refused(result, "InvalidConstraintSchema");
    let act_1 = action_row(&pool, "act_1").await;
    let disable = action_changes(&act_1, &["project"], Status::Disabled);
    let done = committed(&pool, async |tx| {
        admin::update_resource_action(tx, &sec, "act_1", act_1.revision, &disable).await
    })
    .await
    .unwrap();
    assert_eq!(done.event.action, "resource_action.disable");
    let done = committed(&pool, async |tx| {
        admin::disable_resource_action(tx, &sec, "act_2", 1).await
    })
    .await
    .unwrap();
    assert_eq!(done.event.action, "resource_action.disable");
    let enable = action_changes(&act_1, &["project"], Status::Enabled);
    let result = committed(&pool, async |tx| {
        admin::update_resource_action(tx, &sec, "act_1", act_1.revision + 1, &enable).await
    })
    .await;
    refused(result, "UnknownResourceDimension");
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The backend process ID of `connection`.
async fn backend_pid(connection: &mut sqlx::PgConnection) -> i32 {
    sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(connection)
        .await
        .unwrap()
}

/// Waits until the backend `blocked` waits for a lock held by `holder`
/// (as `admin_grant_list_set.rs` does: no sleep decides the order, only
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

/// Disables `act_1` and `act_2`, the actions of `rs_1`, with the bare
/// registry writer: a fixture step, not a write under test.
async fn disable_actions(pool: &PgPool) {
    for id in ["act_1", "act_2"] {
        let before = action_row(pool, id).await;
        let changes = action_changes(&before, &["project"], Status::Disabled);
        registry::test_support::update_resource_action(pool, id, before.revision, &changes)
            .await
            .unwrap();
    }
}

/// An action enable that holds the resource server row makes a server
/// update that drops the action's dimension wait for it, observed with
/// `pg_blocking_pids`; once the enable commits, the update reads the
/// enabled action and is `RequiredDimensionInUse`, writing nothing.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn a_server_update_waits_for_an_action_enable() {
    let (db, pool) = seeded().await;
    disable_actions(&pool).await;
    let ids = SequentialIds::with_seed(68);
    let sec = request(KEY_SEC, &ids);
    let act_1 = action_row(&pool, "act_1").await;
    let rs_1 = server_row(&pool, "rs_1").await;
    let mut first_conn = pool.acquire().await.unwrap();
    let first_pid = backend_pid(&mut first_conn).await;
    let mut first = Connection::begin(&mut *first_conn).await.unwrap();
    let enable = action_changes(&act_1, &["project"], Status::Enabled);
    let done = admin::update_resource_action(&mut first, &sec, "act_1", act_1.revision, &enable)
        .await
        .unwrap();
    assert_eq!(done.event.action, "resource_action.enable");
    let mut second_conn = pool.acquire().await.unwrap();
    let second_pid = backend_pid(&mut second_conn).await;
    let mut second = Connection::begin(&mut *second_conn).await.unwrap();
    let replace = server_changes(&rs_1, vec![empty_schema()], Status::Enabled);
    let (result, ()) = tokio::join!(
        admin::update_resource_server(&mut second, &sec, "rs_1", rs_1.revision, &replace),
        async {
            wait_until_blocked(&pool, second_pid, first_pid).await;
            first.commit().await.unwrap();
        }
    );
    refused(result, "RequiredDimensionInUse");
    second.commit().await.unwrap();
    drop((first_conn, second_conn));
    assert_eq!(server_row(&pool, "rs_1").await, rs_1);
    assert_eq!(action_row(&pool, "act_1").await.status, Status::Enabled);
    assert_eq!(last_event(&pool).await.3, "resource_action.enable");
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// A server update that drops a dimension and holds the resource server
/// row makes an action enable that requires the dimension wait for it,
/// observed with `pg_blocking_pids`; once the update commits, the enable
/// reads the new schema and is `UnknownResourceDimension`, writing nothing.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn an_action_enable_waits_for_a_server_update() {
    let (db, pool) = seeded().await;
    disable_actions(&pool).await;
    let ids = SequentialIds::with_seed(69);
    let sec = request(KEY_SEC, &ids);
    let act_1 = action_row(&pool, "act_1").await;
    let rs_1 = server_row(&pool, "rs_1").await;
    let mut first_conn = pool.acquire().await.unwrap();
    let first_pid = backend_pid(&mut first_conn).await;
    let mut first = Connection::begin(&mut *first_conn).await.unwrap();
    let replace = server_changes(&rs_1, vec![empty_schema()], Status::Enabled);
    let done = admin::update_resource_server(&mut first, &sec, "rs_1", rs_1.revision, &replace)
        .await
        .unwrap();
    assert_eq!(done.event.action, "resource_server.update");
    let mut second_conn = pool.acquire().await.unwrap();
    let second_pid = backend_pid(&mut second_conn).await;
    let mut second = Connection::begin(&mut *second_conn).await.unwrap();
    let enable = action_changes(&act_1, &["project"], Status::Enabled);
    let (result, ()) = tokio::join!(
        admin::update_resource_action(&mut second, &sec, "act_1", act_1.revision, &enable),
        async {
            wait_until_blocked(&pool, second_pid, first_pid).await;
            first.commit().await.unwrap();
        }
    );
    refused(result, "UnknownResourceDimension");
    second.commit().await.unwrap();
    drop((first_conn, second_conn));
    assert_eq!(
        server_row(&pool, "rs_1").await.constraint_versions,
        [empty_schema()]
    );
    assert_eq!(action_row(&pool, "act_1").await, act_1);
    assert_eq!(last_event(&pool).await.3, "resource_server.update");
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// A server update that waits on the resource server row for another is
/// `StaleRevision` once that one commits, even where its schema also leaves
/// out a dimension in use.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn a_server_update_that_waited_for_another_is_stale() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(87);
    let sec = request(KEY_SEC, &ids);
    let act_1 = action_row(&pool, "act_1").await;
    let require = action_changes(&act_1, &["project"], Status::Enabled);
    committed(&pool, async |tx| {
        admin::update_resource_action(tx, &sec, "act_1", act_1.revision, &require).await
    })
    .await
    .unwrap();
    let rs_1 = server_row(&pool, "rs_1").await;
    let mut first_conn = pool.acquire().await.unwrap();
    let first_pid = backend_pid(&mut first_conn).await;
    let mut first = Connection::begin(&mut *first_conn).await.unwrap();
    let mut renamed = server_changes(&rs_1, rs_1.constraint_versions.clone(), Status::Enabled);
    renamed.name = "First".into();
    admin::update_resource_server(&mut first, &sec, "rs_1", rs_1.revision, &renamed)
        .await
        .unwrap();
    let mut second_conn = pool.acquire().await.unwrap();
    let second_pid = backend_pid(&mut second_conn).await;
    let mut second = Connection::begin(&mut *second_conn).await.unwrap();
    let replace = server_changes(&rs_1, vec![empty_schema()], Status::Enabled);
    let (result, ()) = tokio::join!(
        admin::update_resource_server(&mut second, &sec, "rs_1", rs_1.revision, &replace),
        async {
            wait_until_blocked(&pool, second_pid, first_pid).await;
            first.commit().await.unwrap();
        }
    );
    refused(result, "Registry(StaleRevision)");
    second.commit().await.unwrap();
    drop((first_conn, second_conn));
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// An action update that waits on the resource server row is
/// `StaleRevision` when the transaction it waited for wrote the action,
/// even where that one also dropped a dimension the update requires.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn an_action_update_that_waited_for_another_is_stale() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(88);
    let sec = request(KEY_SEC, &ids);
    // Both actions of `rs_1` require `project`: the other is disabled, so
    // that only `act_1` holds the dimension.
    let act_2 = action_row(&pool, "act_2").await;
    committed(&pool, async |tx| {
        admin::disable_resource_action(tx, &sec, "act_2", act_2.revision).await
    })
    .await
    .unwrap();
    let act_1 = action_row(&pool, "act_1").await;
    assert_eq!(act_1.required_resource_dimensions, ["project"]);
    let rs_1 = server_row(&pool, "rs_1").await;
    let mut first_conn = pool.acquire().await.unwrap();
    let first_pid = backend_pid(&mut first_conn).await;
    let mut first = Connection::begin(&mut *first_conn).await.unwrap();
    let dropped = action_changes(&act_1, &[], Status::Enabled);
    admin::update_resource_action(&mut first, &sec, "act_1", act_1.revision, &dropped)
        .await
        .unwrap();
    let replace = server_changes(&rs_1, vec![empty_schema()], Status::Enabled);
    admin::update_resource_server(&mut first, &sec, "rs_1", rs_1.revision, &replace)
        .await
        .unwrap();
    let mut second_conn = pool.acquire().await.unwrap();
    let second_pid = backend_pid(&mut second_conn).await;
    let mut second = Connection::begin(&mut *second_conn).await.unwrap();
    let kept = action_changes(&act_1, &["project"], Status::Enabled);
    let (result, ()) = tokio::join!(
        admin::update_resource_action(&mut second, &sec, "act_1", act_1.revision, &kept),
        async {
            wait_until_blocked(&pool, second_pid, first_pid).await;
            first.commit().await.unwrap();
        }
    );
    refused(result, "Registry(StaleRevision)");
    second.commit().await.unwrap();
    drop((first_conn, second_conn));
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// As the runtime role, the checks refuse as they do for the owner, and a
/// write that takes the resource server row's lock applies: the lock needs
/// only the `UPDATE` privilege the grants file already gives on
/// `resource_server`.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn the_constraint_checks_run_as_the_runtime_role() {
    let (mut db, pool) = seeded().await;
    let runtime = db.runtime_pool().await;
    let ids = SequentialIds::with_seed(70);
    let sec = request(KEY_SEC, &ids);
    let before = snapshot(&pool).await;
    let new = ResourceServerCreate {
        audience: "https://created.example".into(),
        name: "Created".into(),
        allowed_profiles: vec![Profile::Wif],
        scopes: vec!["projects:read".into()],
        constraint_versions: vec![json!(1)],
        status: Status::Enabled,
    };
    let result = committed(&runtime, async |tx| {
        admin::create_resource_server(tx, &sec, &new).await
    })
    .await;
    refused(result, "InvalidConstraintSchema");
    let rs_1 = server_row(&pool, "rs_1").await;
    let changes = server_changes(&rs_1, vec![empty_schema()], Status::Enabled);
    let result = committed(&runtime, async |tx| {
        admin::update_resource_server(tx, &sec, "rs_1", rs_1.revision, &changes).await
    })
    .await;
    refused(result, "RequiredDimensionInUse");
    let new_action = action_create("rs_1", "projects.create", &["region"], Status::Enabled);
    let result = committed(&runtime, async |tx| {
        admin::create_resource_action(tx, &sec, &new_action).await
    })
    .await;
    refused(result, "UnknownResourceDimension");
    assert_eq!(snapshot(&pool).await, before);
    assert_no_id_taken(&ids, 70);
    let ids = SequentialIds::with_seed(71);
    let sec = request(KEY_SEC, &ids);
    let new_action = action_create("rs_2", "projects.create", &[], Status::Enabled);
    committed(&runtime, async |tx| {
        admin::create_resource_action(tx, &sec, &new_action).await
    })
    .await
    .unwrap();
    let rs_2 = server_row(&pool, "rs_2").await;
    let changes = server_changes(&rs_2, vec![empty_schema()], Status::Enabled);
    committed(&runtime, async |tx| {
        admin::update_resource_server(tx, &sec, "rs_2", rs_2.revision, &changes).await
    })
    .await
    .unwrap();
    assert_chain_intact(&runtime).await;
    db.drop([pool, runtime]).await;
}

/// A status-only disable writes only the status: versions submitted as
/// `1.0`, `jsonb`-equal to the stored `1`, are not written over it, so the
/// server's schema keeps its form (and its dimensions) and both objects
/// enable again with what they answer.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn a_status_only_disable_keeps_the_stored_versions() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::new();
    let sec = request(KEY_SEC, &ids);
    let schema = "[{\"version\": 1, \"dimensions\": {\"project\": {\"required\": true}}}]";
    set_jsonb(&pool, "resource_server", "rs_1", schema).await;
    set_jsonb(&pool, "audience_tenant_assignment", "asgn_a", "[1]").await;
    let stored_schema = stored_jsonb(&pool, "resource_server", "rs_1").await;

    let before = server_row(&pool, "rs_1").await;
    let decimal = json!({"version": 1.0, "dimensions": {"project": {"required": true}}});
    let changes = server_changes(&before, vec![decimal], Status::Disabled);
    let done = committed(&pool, async |tx| {
        admin::update_resource_server(tx, &sec, "rs_1", before.revision, &changes).await
    })
    .await
    .unwrap();
    assert_eq!(done.event.action, "resource_server.disable");
    assert_eq!(done.row.revision, before.revision + 1);
    assert_eq!(done.row.constraint_versions, before.constraint_versions);
    assert_eq!(
        stored_jsonb(&pool, "resource_server", "rs_1").await,
        stored_schema
    );
    let changes = server_changes(
        &done.row,
        done.row.constraint_versions.clone(),
        Status::Enabled,
    );
    committed(&pool, async |tx| {
        admin::update_resource_server(tx, &sec, "rs_1", done.row.revision, &changes).await
    })
    .await
    .unwrap();
    let act = action_row(&pool, "act_1").await;
    let changes = action_changes(&act, &["project"], Status::Enabled);
    committed(&pool, async |tx| {
        admin::update_resource_action(tx, &sec, "act_1", act.revision, &changes).await
    })
    .await
    .unwrap();

    let before = registry::get_audience_tenant_assignment(&pool, "asgn_a")
        .await
        .unwrap();
    let mut changes = AudienceTenantAssignmentChanges {
        allowed_profiles: before.allowed_profiles.clone(),
        allowed_scopes: before.allowed_scopes.clone(),
        constraint_versions: vec![json!(1.0)],
        status: Status::Disabled,
    };
    let done = committed(&pool, async |tx| {
        admin::update_audience_tenant_assignment(tx, &sec, "asgn_a", before.revision, &changes)
            .await
    })
    .await
    .unwrap();
    assert_eq!(done.event.action, "audience_tenant_assignment.disable");
    assert_eq!(done.row.revision, before.revision + 1);
    assert_eq!(
        stored_jsonb(&pool, "audience_tenant_assignment", "asgn_a").await,
        "[1]"
    );
    changes.constraint_versions = done.row.constraint_versions.clone();
    changes.status = Status::Enabled;
    committed(&pool, async |tx| {
        admin::update_audience_tenant_assignment(tx, &sec, "asgn_a", done.row.revision, &changes)
            .await
    })
    .await
    .unwrap();
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// An action write that requires no dimension still takes the resource
/// server row's lock: a create, and an update that is not disable-only,
/// each wait for a transaction holding the row `FOR NO KEY UPDATE`, which
/// the action's foreign key alone would not.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn an_action_write_without_dimensions_locks_its_server() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(82);
    let sec = request(KEY_SEC, &ids);
    let create = action_create("rs_1", "projects.purge", &[], Status::Enabled);
    let act_1 = action_row(&pool, "act_1").await;
    let update = action_changes(&act_1, &[], Status::Enabled);
    for is_create in [true, false] {
        let mut holder_conn = pool.acquire().await.unwrap();
        let holder_pid = backend_pid(&mut holder_conn).await;
        let mut holder = Connection::begin(&mut *holder_conn).await.unwrap();
        sqlx::query("SELECT FROM resource_server WHERE id = 'rs_1' FOR NO KEY UPDATE")
            .execute(&mut *holder)
            .await
            .unwrap();
        let mut writer_conn = pool.acquire().await.unwrap();
        let writer_pid = backend_pid(&mut writer_conn).await;
        let mut writer = Connection::begin(&mut *writer_conn).await.unwrap();
        let (result, ()) = tokio::join!(
            async {
                if is_create {
                    admin::create_resource_action(&mut writer, &sec, &create)
                        .await
                        .map(|_| ())
                } else {
                    admin::update_resource_action(
                        &mut writer,
                        &sec,
                        "act_1",
                        act_1.revision,
                        &update,
                    )
                    .await
                    .map(|_| ())
                }
            },
            async {
                wait_until_blocked(&pool, writer_pid, holder_pid).await;
                holder.commit().await.unwrap();
            }
        );
        result.unwrap();
        writer.commit().await.unwrap();
    }
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The role is checked before an assignment's form and an action's
/// dimensions, and a disabled tenant before an assignment create's form.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn the_constraint_checks_come_after_the_role_and_the_tenant() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(83);
    let sec = request(KEY_SEC, &ids);
    let other = request(KEY_TRUST_A, &ids);
    let new = AssignmentCreate {
        resource_server_id: "rs_2".into(),
        tenant_id: "ten_a".into(),
        allowed_profiles: vec![Profile::Wif],
        allowed_scopes: vec!["projects:read".into()],
        constraint_versions: vec![json!(2)],
        status: Status::Enabled,
    };
    let result = committed(&pool, async |tx| {
        admin::create_audience_tenant_assignment(tx, &other, &new).await
    })
    .await;
    refused(result, "Unauthorized");
    let action = action_create("rs_1", "projects.create", &["team"], Status::Enabled);
    let result = committed(&pool, async |tx| {
        admin::create_resource_action(tx, &other, &action).await
    })
    .await;
    refused(result, "Unauthorized");
    disable_tenant_row(&pool, "ten_a").await;
    let result = committed(&pool, async |tx| {
        admin::create_audience_tenant_assignment(tx, &sec, &new).await
    })
    .await;
    refused(result, "TenantDisabled");
    assert_no_id_taken(&ids, 83);
    db.drop([pool]).await;
}

/// The IDs of `inner`, each given only after `resume` yields, having sent on
/// `reached` first: it holds a write at its ID draw.
struct PausedIds {
    inner: SequentialIds,
    reached: std::sync::mpsc::Sender<()>,
    resume: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
}

impl IdGenerator for PausedIds {
    fn new_id(&self, kind: IdKind) -> Result<String, IdError> {
        self.reached.send(()).unwrap();
        // `block_in_place`, so the runtime's other tasks and I/O go on
        // while this worker waits.
        tokio::task::block_in_place(|| {
            self.resume
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(30))
                .unwrap();
        });
        self.inner.new_id(kind)
    }
}

/// An action create whose dimension check found no server takes the lock
/// of the one committed meanwhile before its insert: behind a create of
/// the same action it waits and finds the name taken, with no deadlock.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn an_action_create_that_missed_its_server_locks_it_before_the_insert() {
    let (db, pool) = seeded().await;
    let server_ids = SequentialIds::with_seed(84);
    let sec = request(KEY_SEC, &server_ids);
    let new = ResourceServerCreate {
        audience: "https://later.example".into(),
        name: "Later".into(),
        allowed_profiles: vec![Profile::Wif],
        scopes: vec!["projects:read".into()],
        constraint_versions: vec![project_schema()],
        status: Status::Enabled,
    };
    let mut creating = pool.begin().await.unwrap();
    let server = admin::create_resource_server(&mut creating, &sec, &new)
        .await
        .unwrap()
        .row;

    let (reached, at_draw) = std::sync::mpsc::channel();
    let (release, resume) = std::sync::mpsc::channel();
    let paused = PausedIds {
        inner: SequentialIds::with_seed(85),
        reached,
        resume: std::sync::Mutex::new(resume),
    };
    let action = action_create(&server.id, "projects.create", &["project"], Status::Enabled);
    let mut late_conn = pool.acquire().await.unwrap();
    let late_pid = backend_pid(&mut late_conn).await;
    let late_action = action.clone();
    let late = tokio::spawn(async move {
        let sec = request(KEY_SEC, &paused);
        let mut tx = Connection::begin(&mut *late_conn).await.unwrap();
        admin::create_resource_action(&mut tx, &sec, &late_action)
            .await
            .map(|done| done.row.id)
    });
    tokio::task::spawn_blocking(move || at_draw.recv_timeout(Duration::from_secs(30)))
        .await
        .unwrap()
        .unwrap();
    creating.commit().await.unwrap();

    let ids = SequentialIds::with_seed(86);
    let sec = request(KEY_SEC, &ids);
    let mut first_conn = pool.acquire().await.unwrap();
    let first_pid = backend_pid(&mut first_conn).await;
    let mut first = Connection::begin(&mut *first_conn).await.unwrap();
    sqlx::query("SELECT FROM resource_server WHERE id = $1 FOR NO KEY UPDATE")
        .bind(&server.id)
        .execute(&mut *first)
        .await
        .unwrap();
    release.send(()).unwrap();
    wait_until_blocked(&pool, late_pid, first_pid).await;
    admin::create_resource_action(&mut first, &sec, &action)
        .await
        .unwrap();
    first.commit().await.unwrap();
    // Back to the pool, which the drop below waits for.
    drop(first_conn);

    refused(
        late.await.unwrap(),
        "Registry(AlreadyExists { constraint: \"resource_action_resource_server_id_action_name_key\" })",
    );
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// An action create whose dimension check found no server, because the
/// transaction creating it had not committed, checks again once the server
/// is committed, and records nothing on a refusal.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn an_action_create_that_missed_its_server_checks_it_after_the_draw() {
    let (db, pool) = seeded().await;
    let server_ids = SequentialIds::with_seed(80);
    let sec = request(KEY_SEC, &server_ids);
    let new = ResourceServerCreate {
        audience: "https://late.example".into(),
        name: "Late".into(),
        allowed_profiles: vec![Profile::Wif],
        scopes: vec!["projects:read".into()],
        constraint_versions: vec![project_schema()],
        status: Status::Enabled,
    };
    let mut creating = pool.begin().await.unwrap();
    let server = admin::create_resource_server(&mut creating, &sec, &new)
        .await
        .unwrap()
        .row;

    let (reached, at_draw) = std::sync::mpsc::channel();
    let (release, resume) = std::sync::mpsc::channel();
    let paused = PausedIds {
        inner: SequentialIds::with_seed(81),
        reached,
        resume: std::sync::Mutex::new(resume),
    };
    let action = action_create(&server.id, "projects.create", &["region"], Status::Enabled);
    let writer = pool.clone();
    let write = tokio::spawn(async move {
        let sec = request(KEY_SEC, &paused);
        committed(&writer, async |tx| {
            admin::create_resource_action(tx, &sec, &action)
                .await
                .map(|done| done.row.id)
        })
        .await
    });
    tokio::task::spawn_blocking(move || at_draw.recv_timeout(Duration::from_secs(30)))
        .await
        .unwrap()
        .unwrap();
    creating.commit().await.unwrap();
    let events = event_count(&pool).await;
    release.send(()).unwrap();

    refused(write.await.unwrap(), "UnknownResourceDimension");
    assert_eq!(event_count(&pool).await, events);
    let actions: i64 =
        sqlx::query_scalar("SELECT count(*) FROM resource_action WHERE resource_server_id = $1")
            .bind(&server.id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(actions, 0);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}
