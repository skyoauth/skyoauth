//! The audited, authorized operator writes of
//! `skyoauth_service::admin::operator` (S5b) on a real database: an
//! enrollment (identity and first credential), a credential rotation, an
//! identity disable, a credential revocation and a role binding create,
//! enable and disable. Covered: the one role and scope that may perform
//! them (instance `security_admin`) and every other that may not (an
//! instance `auditor`, a tenant `trust_admin` and `auditor`, a revoked or a
//! disabled credential, a disabled operator, a disabled binding, an unknown
//! key); the generated IDs, the events and the chain, with no key or trust
//! anchor in an event; the gate of the widening writes (the
//! acknowledgement, the policy row, a pending operation with the toggle on
//! (S5c; its approval is `operator_approval.rs`'s), `success_single_actor`)
//! and the narrowing writes it never gates; the refusal of a narrowing write that would leave no active
//! instance `security_admin`, and the locks and the repeated check that
//! keep two or three such writes from each removing the other; the
//! disabled-tenant rule of a binding create
//! and enable; a registered key, a scope that does not fit its role and a
//! second binding; the expected revision of a binding and the status
//! compare-and-sets of an identity and a credential (a repeat is
//! `StaleRevision`); the key and trust anchor checks; a reserved ID and a
//! failing generator; the isolation level; the runtime role; and the
//! lookup, which a library-written operator passes until a narrowing
//! write removes it.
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
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use common::TestDb;
use ed25519_dalek::SigningKey;
use log_capture::{Captured, warn};
use skyoauth_service::ids::{IdError, IdGenerator, IdKind, test_support::SequentialIds};
use skyoauth_service::{
    admin::{self, AdminRequest, AdminWriteError, OperatorKey, RoleBindingCreate},
    admin_http::{AdminHttpError, from_admin_write},
    algorithm_policy::{AlgorithmPolicy, AlgorithmState, PolicyKey},
    identity::canonical_public_identity,
    operation::{Gated, OperationKind, PendingOperation},
    persistence::{
        self, PgPool,
        registry::{
            self, AdminRole, AuditActor, AuditEvent, BootstrapRequest, ChainVerdict,
            NewAdminCredential, NewAdminIdentity, NewAdminRoleBinding, NewTenant, Status,
            TenantPatch, bootstrap_instance, verify_audit_chain,
        },
    },
};
use sqlx::{AssertSqlSafe, Postgres, Transaction};
use tokio::sync::oneshot;

const INSTANCE_ID: &str = "019a9f3c-5b2e-7c41-9d8e-0123456789ab";
const T0: u64 = 1_790_000_000_123_456;
const SEC: AdminRole = AdminRole::SecurityAdmin;
const AUD: AdminRole = AdminRole::Auditor;

/// `micros` after `T0`, with sub-microsecond digits, so a write truncates
/// it.
fn at(micros: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_micros(T0 + micros) + Duration::from_nanos(789)
}

/// [`at`] as stored: truncated to the microsecond.
fn stored(micros: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_micros(T0 + micros)
}

/// The bootstrap operator, the sole instance `security_admin` of
/// [`bootstrapped`].
const KEY_FIRST: &str = "spki-sha256:first";
/// The instance `security_admin` that performs the writes of [`seeded`].
const KEY_SEC: &str = "key_sec";
/// No credential has it.
const KEY_UNKNOWN: &str = "key_unknown";

/// Every key that authorizes no operator write: an instance `auditor`; the
/// `trust_admin` and the `auditor` of `ten_a` (a tenant-scoped
/// `security_admin` cannot exist: `admin_role_binding_scope_check`); and,
/// each of an operator with an instance `security_admin` binding, a revoked
/// credential, a disabled (unrevoked) credential, a disabled operator and a
/// disabled binding; and the unknown key.
const NEITHER: [&str; 8] = [
    "key_aud_i",
    "key_trust_a",
    "key_aud_a",
    "key_revoked",
    "key_cred_off",
    "key_disabled",
    "key_bind_off",
    KEY_UNKNOWN,
];

/// The trust anchor of the credentials the writes register: no event may
/// contain it.
const ANCHOR: &str = "deployment/enrolled-anchor-marker";

/// `acknowledge_widening` of a gated write.
const ACK: bool = true;

/// The DER prefix of an Ed25519 `SubjectPublicKeyInfo` (RFC 8410).
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// The DER `SubjectPublicKeyInfo` of the Ed25519 key of the seed `n`.
fn spki(n: u8) -> Vec<u8> {
    let mut der = ED25519_SPKI_PREFIX.to_vec();
    der.extend_from_slice(&SigningKey::from_bytes(&[n; 32]).verifying_key().to_bytes());
    der
}

/// The registered identity of [`spki`]`(n)`, the key a request presents.
fn identity_of(n: u8) -> String {
    canonical_public_identity(&spki(n)).unwrap()
}

fn key(n: u8) -> OperatorKey {
    OperatorKey {
        public_key_der: spki(n),
        trust_anchor_ref: ANCHOR.into(),
    }
}

async fn migrated() -> (TestDb, PgPool) {
    let db = TestDb::create().await;
    let pool = db.pool().await;
    persistence::migrate(&pool).await.unwrap();
    (db, pool)
}

/// [`migrated`] with the policy row as bootstrap writes it (every key
/// `allowed`, the gate on): a narrowing write reads its signature algorithm
/// policy.
async fn migrated_with_policy() -> (TestDb, PgPool) {
    let (db, pool) = migrated().await;
    sqlx::query(
        "INSERT INTO instance_security_policy \
           (instance_id, widening_second_approver, single_actor_mode) VALUES ($1, true, false)",
    )
    .bind(INSTANCE_ID)
    .execute(&pool)
    .await
    .unwrap();
    (db, pool)
}

/// The operator `admin`, enabled, with the credential `crd_<admin>` of
/// `key` and the binding `rb_<admin>_<index>` per entry of `bindings`, each
/// `enabled` or not.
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
        binding(
            pool,
            &format!("rb_{admin}_{index}"),
            admin,
            (role, tenant_id),
            bindings_enabled,
        )
        .await;
    }
}

async fn binding(
    pool: &PgPool,
    id: &str,
    admin: &str,
    (role, tenant_id): (AdminRole, Option<&str>),
    enabled: bool,
) {
    registry::test_support::create_admin_role_binding(
        pool,
        &NewAdminRoleBinding {
            id: id.into(),
            admin_id: admin.into(),
            role,
            tenant_id: tenant_id.map(Into::into),
            status: if enabled {
                Status::Enabled
            } else {
                Status::Disabled
            },
        },
    )
    .await
    .unwrap();
}

async fn tenant(pool: &PgPool, id: &str) {
    registry::test_support::create_tenant(
        pool,
        &NewTenant {
            id: id.into(),
            name: format!("Tenant {id}"),
            secret_namespace: format!("ns_{id}"),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
}

async fn disable_tenant(pool: &PgPool, id: &str) {
    let revision = registry::get_tenant(pool, id).await.unwrap().revision;
    let patch = TenantPatch {
        name: None,
        status: Some(Status::Disabled),
    };
    registry::test_support::update_tenant(pool, id, revision, &patch)
        .await
        .unwrap();
}

/// A bootstrapped instance: `adm_first` (key [`KEY_FIRST`], credential
/// `crd_first`, the instance `security_admin` binding `rb_first`), and the
/// tenant `ten_a`.
async fn bootstrapped() -> (TestDb, PgPool) {
    let (db, pool) = migrated().await;
    let mut transaction = pool.begin().await.unwrap();
    bootstrap_instance(
        &mut transaction,
        &BootstrapRequest {
            instance_id: INSTANCE_ID,
            admin_id: "adm_first",
            credential_id: "crd_first",
            public_identity: KEY_FIRST,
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
    tenant(&pool, "ten_a").await;
    (db, pool)
}

/// The operators of [`NEITHER`] but the unknown key, each named
/// `adm_<rest of its key>`: the instance `auditor` `adm_aud_i`; `ten_a`'s
/// `trust_admin` and `auditor`; and four operators with an instance
/// `security_admin` binding that the lookup refuses: a revoked credential,
/// a disabled credential, a disabled operator, a disabled binding.
async fn inactive_operators(pool: &PgPool) {
    let ten_a = Some("ten_a");
    operator(pool, "adm_aud_i", "key_aud_i", &[(AUD, None)], true).await;
    let trust = (AdminRole::TrustAdmin, ten_a);
    operator(pool, "adm_trust_a", "key_trust_a", &[trust], true).await;
    operator(pool, "adm_aud_a", "key_aud_a", &[(AUD, ten_a)], true).await;
    let sec = [(SEC, None)];
    operator(pool, "adm_revoked", "key_revoked", &sec, true).await;
    registry::test_support::revoke_admin_credential(pool, "crd_adm_revoked", at(1))
        .await
        .unwrap();
    operator(pool, "adm_cred_off", "key_cred_off", &sec, true).await;
    sqlx::query("UPDATE admin_credential SET status = 'disabled' WHERE id = 'crd_adm_cred_off'")
        .execute(pool)
        .await
        .unwrap();
    operator(pool, "adm_disabled", "key_disabled", &sec, true).await;
    registry::test_support::disable_admin_identity(pool, "adm_disabled")
        .await
        .unwrap();
    operator(pool, "adm_bind_off", "key_bind_off", &sec, false).await;
}

/// [`bootstrapped`], the operators of [`inactive_operators`], the instance
/// `security_admin` `adm_sec` ([`KEY_SEC`]), and the target `adm_target`
/// (key `key_target`): its credential `crd_adm_target`, its enabled
/// `auditor` binding of `ten_a` `rb_adm_target_0`, and its disabled
/// instance `auditor` binding `rb_target_off`.
async fn seeded() -> (TestDb, PgPool) {
    let (db, pool) = bootstrapped().await;
    inactive_operators(&pool).await;
    operator(&pool, "adm_sec", KEY_SEC, &[(SEC, None)], true).await;
    let target = [(AUD, Some("ten_a"))];
    operator(&pool, "adm_target", "key_target", &target, true).await;
    binding(&pool, "rb_target_off", "adm_target", (AUD, None), false).await;
    (db, pool)
}

/// Each operator write, with a fixed target and input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Write {
    /// [`key`]`(1)`.
    Enroll,
    /// `adm_target`, [`key`]`(2)`.
    AddCredential,
    /// `adm_target`'s `client_admin` of `ten_a`.
    CreateBinding,
    /// `rb_target_off`, disabled: a re-enable.
    EnableBinding,
    /// `rb_adm_target_0`, enabled.
    DisableBinding,
    /// `crd_adm_target`.
    RevokeCredential,
    /// `adm_target`.
    DisableIdentity,
}

const WRITES: [Write; 7] = [
    Write::Enroll,
    Write::AddCredential,
    Write::CreateBinding,
    Write::EnableBinding,
    Write::DisableBinding,
    Write::RevokeCredential,
    Write::DisableIdentity,
];

/// The writes the gate covers (the user, 2026-12-04).
const GATED: [Write; 4] = [
    Write::Enroll,
    Write::AddCredential,
    Write::CreateBinding,
    Write::EnableBinding,
];

/// The writes it never covers.
const NARROWING: [Write; 3] = [
    Write::DisableBinding,
    Write::RevokeCredential,
    Write::DisableIdentity,
];

impl Write {
    fn is_gated(self) -> bool {
        GATED.contains(&self)
    }

    /// The actions of its events, in order.
    fn actions(self) -> &'static [&'static str] {
        match self {
            Self::Enroll => &["admin_identity.create", "admin_credential.create"],
            Self::AddCredential => &["admin_credential.create"],
            Self::CreateBinding => &["admin_role_binding.create"],
            Self::EnableBinding => &["admin_role_binding.enable"],
            Self::DisableBinding => &["admin_role_binding.disable"],
            Self::RevokeCredential => &["admin_credential.disable"],
            Self::DisableIdentity => &["admin_identity.disable"],
        }
    }

    /// The kinds of the IDs it takes, in order.
    fn id_kinds(self) -> &'static [IdKind] {
        match self {
            Self::Enroll => &[
                IdKind::AdminIdentity,
                IdKind::AdminCredential,
                IdKind::AuditEvent,
                IdKind::AuditEvent,
            ],
            Self::AddCredential => &[IdKind::AdminCredential, IdKind::AuditEvent],
            Self::CreateBinding => &[IdKind::AdminRoleBinding, IdKind::AuditEvent],
            Self::EnableBinding
            | Self::DisableBinding
            | Self::RevokeCredential
            | Self::DisableIdentity => &[IdKind::AuditEvent],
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

/// What a write returned: the IDs of the rows it wrote and its events, or
/// the pending operation of a gated write (no row, no domain event).
#[derive(Debug)]
struct Done {
    objects: Vec<String>,
    events: Vec<AuditEvent>,
    pending: Option<PendingOperation>,
}

/// A gated write that applied at once; a pending one panics.
#[track_caller]
fn applied<T: std::fmt::Debug>(gated: Gated<T>) -> T {
    match gated {
        Gated::Applied(value) => value,
        Gated::Pending(pending) => panic!("expected applied, got {pending:?}"),
    }
}

async fn binding_revision(pool: &PgPool, id: &str) -> i64 {
    registry::get_admin_role_binding(pool, id)
        .await
        .unwrap()
        .revision
}

/// `write` by `request` in `transaction`, with `acknowledge` for a gated
/// write and `expected` as a binding's expected revision.
async fn call(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    write: Write,
    expected: i64,
    acknowledge: bool,
) -> Result<Done, AdminWriteError> {
    let done = |audited: Vec<(String, AuditEvent)>| {
        let (objects, events) = audited.into_iter().unzip();
        Done {
            objects,
            events,
            pending: None,
        }
    };
    let pending = |pending| Done {
        objects: Vec::new(),
        events: Vec::new(),
        pending: Some(pending),
    };
    Ok(match write {
        Write::Enroll => {
            match admin::enroll_operator(transaction, request, &key(1), acknowledge).await? {
                Gated::Applied(enrolled) => done(vec![
                    (enrolled.identity.row.id, enrolled.identity.event),
                    (enrolled.credential.row.id, enrolled.credential.event),
                ]),
                Gated::Pending(operation) => pending(operation),
            }
        }
        Write::AddCredential => {
            let gated = admin::add_operator_credential(
                transaction,
                request,
                "adm_target",
                &key(2),
                acknowledge,
            )
            .await?;
            match gated {
                Gated::Applied(audited) => done(vec![(audited.row.id, audited.event)]),
                Gated::Pending(operation) => pending(operation),
            }
        }
        Write::CreateBinding => {
            let new = RoleBindingCreate {
                admin_id: "adm_target".into(),
                role: AdminRole::ClientAdmin,
                tenant_id: Some("ten_a".into()),
            };
            match admin::create_role_binding(transaction, request, &new, acknowledge).await? {
                Gated::Applied(audited) => done(vec![(audited.row.id, audited.event)]),
                Gated::Pending(operation) => pending(operation),
            }
        }
        Write::EnableBinding => {
            let gated = admin::enable_role_binding(
                transaction,
                request,
                "rb_target_off",
                expected,
                acknowledge,
            )
            .await?;
            match gated {
                Gated::Applied(audited) => done(vec![(audited.row.id, audited.event)]),
                Gated::Pending(operation) => pending(operation),
            }
        }
        Write::DisableBinding => {
            let audited =
                admin::disable_role_binding(transaction, request, "rb_adm_target_0", expected)
                    .await?;
            done(vec![(audited.row.id, audited.event)])
        }
        Write::RevokeCredential => {
            let audited =
                admin::revoke_operator_credential(transaction, request, "crd_adm_target").await?;
            done(vec![(audited.row.id, audited.event)])
        }
        Write::DisableIdentity => {
            let audited = admin::disable_operator(transaction, request, "adm_target").await?;
            done(vec![(audited.row.id, audited.event)])
        }
    })
}

/// The current revision of `write`'s binding, or 0.
async fn expected_of(pool: &PgPool, write: Write) -> i64 {
    match write {
        Write::EnableBinding => binding_revision(pool, "rb_target_off").await,
        Write::DisableBinding => binding_revision(pool, "rb_adm_target_0").await,
        Write::Enroll
        | Write::AddCredential
        | Write::CreateBinding
        | Write::RevokeCredential
        | Write::DisableIdentity => 0,
    }
}

/// `write` by `key`, acknowledged as `acknowledge`, at the binding's
/// current revision, in a transaction committed either way.
async fn run_with(
    pool: &PgPool,
    ids: &dyn IdGenerator,
    write: Write,
    key: &str,
    acknowledge: bool,
) -> Result<Done, AdminWriteError> {
    let expected = expected_of(pool, write).await;
    let request = request(key, ids);
    let mut transaction = pool.begin().await.unwrap();
    let result = call(&mut transaction, &request, write, expected, acknowledge).await;
    transaction.commit().await.unwrap();
    result
}

async fn run(
    pool: &PgPool,
    ids: &dyn IdGenerator,
    write: Write,
    key: &str,
) -> Result<Done, AdminWriteError> {
    run_with(pool, ids, write, key, ACK).await
}

/// Runs `steps` in a transaction of its own and commits it, also after an
/// error.
async fn committed<T>(
    pool: &PgPool,
    steps: impl AsyncFnOnce(&mut Transaction<'_, Postgres>) -> Result<T, AdminWriteError>,
) -> Result<T, AdminWriteError> {
    let mut transaction = pool.begin().await.unwrap();
    let result = steps(&mut transaction).await;
    transaction.commit().await.unwrap();
    result
}

#[track_caller]
fn refused<T: std::fmt::Debug, E: std::fmt::Debug>(result: Result<T, E>, expected: &str) {
    match result {
        Ok(value) => panic!("expected {expected}, got Ok({value:?})"),
        Err(err) => assert_eq!(format!("{err:?}"), expected),
    }
}

/// Every row an operator write may change, and the tables it reads, as
/// text.
async fn snapshot(pool: &PgPool) -> Vec<String> {
    let mut rows = Vec::new();
    for table in [
        "admin_identity",
        "admin_credential",
        "admin_role_binding",
        "audit_event",
        "audit_chain_head",
        "administrative_operation",
        "tenant",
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

/// The IDs of the last `n` events, oldest first.
async fn last_event_ids(pool: &PgPool, n: usize) -> Vec<String> {
    let mut ids: Vec<String> =
        sqlx::query_scalar("SELECT id FROM audit_event ORDER BY sequence DESC LIMIT $1")
            .bind(i64::try_from(n).unwrap())
            .fetch_all(pool)
            .await
            .unwrap();
    ids.reverse();
    ids
}

async fn assert_chain_intact(pool: &PgPool) {
    let mut connection = pool.acquire().await.unwrap();
    let verdict = verify_audit_chain(&mut connection).await.unwrap();
    assert!(
        matches!(verdict, ChainVerdict::Intact { .. }),
        "{verdict:?}"
    );
}

/// No stored event has `text` anywhere in it.
async fn no_event_contains(pool: &PgPool, text: &str) {
    let rows: Vec<String> = sqlx::query_scalar("SELECT to_jsonb(e)::text FROM audit_event AS e")
        .fetch_all(pool)
        .await
        .unwrap();
    for row in rows {
        assert!(!row.contains(text), "{row}");
    }
}

/// That `ids` gave no ID: its next IDs are a fresh generator's of `seed`.
#[track_caller]
fn no_id_taken(ids: &SequentialIds, seed: u64) {
    let fresh = SequentialIds::with_seed(seed);
    for kind in [
        IdKind::AdminIdentity,
        IdKind::AdminCredential,
        IdKind::AdminRoleBinding,
        IdKind::AuditEvent,
        IdKind::AdministrativeOperation,
    ] {
        assert_eq!(ids.new_id(kind), fresh.new_id(kind), "{kind:?}");
    }
}

/// Sets the policy row's flags in SQL, as `admin_egress.rs` does.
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

/// How many operators the lookup accepts as an instance `security_admin`.
async fn active_security_admins(pool: &PgPool) -> i64 {
    sqlx::query_scalar(
        "SELECT count(DISTINCT i.id) FROM admin_credential c \
         JOIN admin_identity i ON i.id = c.admin_id \
         JOIN admin_role_binding b ON b.admin_id = i.id \
         WHERE c.status = 'enabled' AND c.revoked_at IS NULL AND i.status = 'enabled' \
         AND b.status = 'enabled' AND b.role = 'security_admin' AND b.tenant_id IS NULL",
    )
    .fetch_one(pool)
    .await
    .unwrap()
}

/// Every write by an instance `security_admin` applies: the rows as the
/// write left them, with generated IDs; one event per row (two for an
/// enrollment), each an instance event with the requester as actor, the
/// row as object, the binding's revisions, the gate's outcome for a gated
/// write (`success_widening`, the toggle off) and `success` for a
/// narrowing one; no event holds the trust anchor or a key's identity;
/// the chain verifies.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn every_operator_write_applies_with_its_events() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(3);
    let expected_ids = SequentialIds::with_seed(3);
    for write in WRITES {
        let count = event_count(&pool).await;
        let previous = match write {
            Write::EnableBinding | Write::DisableBinding => Some(expected_of(&pool, write).await),
            Write::Enroll
            | Write::AddCredential
            | Write::CreateBinding
            | Write::RevokeCredential
            | Write::DisableIdentity => None,
        };
        let done = run(&pool, &ids, write, KEY_SEC)
            .await
            .unwrap_or_else(|err| panic!("{write:?}: {err:?}"));
        let expected: Vec<String> = write
            .id_kinds()
            .iter()
            .map(|kind| expected_ids.new_id(*kind).unwrap())
            .collect();
        let (object_ids, event_ids) = expected.split_at(expected.len() - done.events.len());
        let objects: Vec<String> = match write {
            Write::Enroll | Write::AddCredential | Write::CreateBinding => object_ids.to_vec(),
            Write::EnableBinding => vec!["rb_target_off".into()],
            Write::DisableBinding => vec!["rb_adm_target_0".into()],
            Write::RevokeCredential => vec!["crd_adm_target".into()],
            Write::DisableIdentity => vec!["adm_target".into()],
        };
        assert_eq!(done.objects, objects, "{write:?}");
        let new_count = count + i64::try_from(done.events.len()).unwrap();
        assert_eq!(event_count(&pool).await, new_count, "{write:?}");
        assert_eq!(last_event_ids(&pool, done.events.len()).await, event_ids);
        let outcome = if write.is_gated() {
            "success_widening"
        } else {
            "success"
        };
        for (index, event) in done.events.iter().enumerate() {
            assert_eq!(event.id, event_ids[index], "{write:?}");
            assert_eq!(event.action, write.actions()[index], "{write:?}");
            assert_eq!(event.object_id, done.objects[index], "{write:?}");
            assert_eq!(event.tenant_id, None, "{write:?}");
            assert_eq!(event.actor, AuditActor::Operator("adm_sec".into()));
            assert_eq!(event.outcome, outcome, "{write:?}");
            assert_eq!(event.timestamp, stored(5), "{write:?}");
            assert_eq!(event.sequence, count + 1 + i64::try_from(index).unwrap());
        }
        let revisions: Vec<(Option<i64>, Option<i64>)> = done
            .events
            .iter()
            .map(|event| (event.previous_revision, event.new_revision))
            .collect();
        match write {
            Write::Enroll => {
                assert_eq!(revisions, [(None, None), (None, None)]);
                let identity = registry::get_admin_identity(&pool, &done.objects[0])
                    .await
                    .unwrap();
                assert!(identity.id.starts_with("adm_"), "{}", identity.id);
                assert_eq!(
                    (identity.status, identity.created_at),
                    (Status::Enabled, stored(5))
                );
                let credential = registry::get_admin_credential(&pool, &done.objects[1])
                    .await
                    .unwrap();
                assert!(credential.id.starts_with("cred_"), "{}", credential.id);
                assert_eq!(credential.admin_id, identity.id);
                assert_eq!(credential.public_identity, identity_of(1));
                assert_eq!(credential.trust_anchor_ref, ANCHOR);
                assert_eq!(
                    (credential.status, credential.revoked_at),
                    (Status::Enabled, None)
                );
            }
            Write::AddCredential => {
                assert_eq!(revisions, [(None, None)]);
                let credential = registry::get_admin_credential(&pool, &done.objects[0])
                    .await
                    .unwrap();
                assert_eq!(credential.admin_id, "adm_target");
                assert_eq!(credential.public_identity, identity_of(2));
                assert_eq!(
                    (credential.status, credential.revoked_at),
                    (Status::Enabled, None)
                );
            }
            Write::CreateBinding => {
                assert_eq!(revisions, [(None, Some(1))]);
                let row = registry::get_admin_role_binding(&pool, &done.objects[0])
                    .await
                    .unwrap();
                assert!(row.id.starts_with("role_"), "{}", row.id);
                assert_eq!(
                    (
                        row.admin_id.as_str(),
                        row.role,
                        row.tenant_id.as_deref(),
                        row.status,
                        row.revision
                    ),
                    (
                        "adm_target",
                        AdminRole::ClientAdmin,
                        Some("ten_a"),
                        Status::Enabled,
                        1
                    )
                );
            }
            Write::EnableBinding | Write::DisableBinding => {
                let previous = previous.unwrap();
                assert_eq!(revisions, [(Some(previous), Some(previous + 1))]);
                let row = registry::get_admin_role_binding(&pool, &done.objects[0])
                    .await
                    .unwrap();
                let status = if write == Write::EnableBinding {
                    Status::Enabled
                } else {
                    Status::Disabled
                };
                assert_eq!((row.status, row.revision), (status, previous + 1));
            }
            Write::RevokeCredential => {
                assert_eq!(revisions, [(None, None)]);
                let row = registry::get_admin_credential(&pool, "crd_adm_target")
                    .await
                    .unwrap();
                assert_eq!(
                    (row.status, row.revoked_at),
                    (Status::Disabled, Some(stored(5)))
                );
            }
            Write::DisableIdentity => {
                assert_eq!(revisions, [(None, None)]);
                let row = registry::get_admin_identity(&pool, "adm_target")
                    .await
                    .unwrap();
                assert_eq!(row.status, Status::Disabled);
            }
        }
    }
    let (first_key, second_key) = (identity_of(1), identity_of(2));
    for text in [ANCHOR, "anchor-marker", &first_key, &second_key] {
        no_event_contains(&pool, text).await;
    }
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// Every write refuses every operator but an instance `security_admin`:
/// one `Unauthorized`, before the gate and before any check of the input,
/// with nothing written and no ID taken, the toggle off or on.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn every_operator_write_refuses_every_other_operator() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(9);
    let before = snapshot(&pool).await;
    for write in WRITES {
        for key in NEITHER {
            for acknowledge in [true, false] {
                let result = run_with(&pool, &ids, write, key, acknowledge).await;
                assert!(
                    matches!(result, Err(AdminWriteError::Unauthorized)),
                    "{write:?} by {key}: {result:?}"
                );
            }
        }
    }
    // A refused enrollment of a key the derivation refuses is
    // `Unauthorized` too: the authorization comes first.
    let bad = OperatorKey {
        public_key_der: vec![0x01],
        trust_anchor_ref: "a b".into(),
    };
    refused(
        committed(&pool, async |tx| {
            admin::enroll_operator(tx, &request("key_trust_a", &ids), &bad, ACK).await
        })
        .await,
        "Unauthorized",
    );
    assert_eq!(snapshot(&pool).await, before);
    set_policy(&pool, true, false).await;
    let before = snapshot(&pool).await;
    for write in WRITES {
        refused(run(&pool, &ids, write, "key_aud_i").await, "Unauthorized");
    }
    assert_eq!(snapshot(&pool).await, before);
    no_id_taken(&ids, 9);
    db.drop([pool]).await;
}

/// The operator rows a gated write would change, as text: a pending write
/// leaves them as they were.
async fn operator_rows(pool: &PgPool) -> Vec<String> {
    snapshot(pool)
        .await
        .into_iter()
        .filter(|row| row.starts_with("admin_"))
        .collect()
}

/// The kind of `write`'s pending operation.
fn kind_of(write: Write) -> OperationKind {
    match write {
        Write::Enroll => OperationKind::OperatorEnroll,
        Write::AddCredential => OperationKind::OperatorCredentialAdd,
        Write::CreateBinding => OperationKind::OperatorRoleBindingCreate,
        Write::EnableBinding => OperationKind::OperatorRoleBindingEnable,
        Write::DisableBinding | Write::RevokeCredential | Write::DisableIdentity => {
            unreachable!("{write:?} is never gated")
        }
    }
}

/// Without `acknowledge_widening` a gated write is
/// `WideningNotAcknowledged`, writing nothing and taking no ID, before its
/// input is checked. With the toggle on and `single_actor_mode` off, an
/// acknowledged one is a pending instance operation of its kind (S5c): the
/// plan's IDs, then the operation's and its event's, taken from the
/// generator; one `administrative_operation.create` event; no operator row
/// written; a key the check refuses is still refused, after the gate. The
/// narrowing writes still apply, with `success`. With `single_actor_mode`
/// on too, every gated write applies at once with `success_single_actor`.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn the_gate_covers_the_widening_writes_only() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(21);
    let before = snapshot(&pool).await;
    for write in GATED {
        refused(
            run_with(&pool, &ids, write, KEY_SEC, false).await,
            "WideningNotAcknowledged",
        );
    }
    // The acknowledgement comes before the key and anchor checks.
    let bad = OperatorKey {
        public_key_der: vec![0x01],
        trust_anchor_ref: "a b".into(),
    };
    let sec = request(KEY_SEC, &ids);
    refused(
        committed(&pool, async |tx| {
            admin::enroll_operator(tx, &sec, &bad, false).await
        })
        .await,
        "WideningNotAcknowledged",
    );
    assert_eq!(snapshot(&pool).await, before);
    no_id_taken(&ids, 21);

    set_policy(&pool, true, false).await;
    let ids = SequentialIds::with_seed(22);
    let expected_ids = SequentialIds::with_seed(22);
    let operators = operator_rows(&pool).await;
    for write in GATED {
        refused(
            run_with(&pool, &ids, write, KEY_SEC, false).await,
            "WideningNotAcknowledged",
        );
        let count = event_count(&pool).await;
        let expected_revision = expected_of(&pool, write).await;
        let done = run(&pool, &ids, write, KEY_SEC)
            .await
            .unwrap_or_else(|err| panic!("{write:?}: {err:?}"));
        let pending = done.pending.expect("pending");
        assert!(done.objects.is_empty() && done.events.is_empty());
        assert_eq!(pending.kind, kind_of(write));
        assert_eq!(pending.expected_revision, expected_revision, "{write:?}");
        // The plan's IDs first (an enrollment's identity, credential and
        // second event), then the operation's and its event's.
        let plan_kinds: &[IdKind] = match write {
            Write::Enroll => &[
                IdKind::AdminIdentity,
                IdKind::AdminCredential,
                IdKind::AuditEvent,
            ],
            Write::AddCredential => &[IdKind::AdminCredential],
            Write::CreateBinding => &[IdKind::AdminRoleBinding],
            _ => &[],
        };
        for kind in plan_kinds {
            expected_ids.new_id(*kind).unwrap();
        }
        let operation_id = expected_ids
            .new_id(IdKind::AdministrativeOperation)
            .unwrap();
        let event_id = expected_ids.new_id(IdKind::AuditEvent).unwrap();
        assert_eq!(pending.id, operation_id, "{write:?}");
        assert_eq!(event_count(&pool).await, count + 1);
        assert_eq!(last_event_ids(&pool, 1).await, [event_id]);
        let row: (Option<String>, String, String, String, String) = sqlx::query_as(
            "SELECT o.tenant_id, o.actor_id, o.kind, o.outcome, e.action \
             FROM administrative_operation o JOIN audit_event e ON e.id = o.audit_id \
             WHERE o.id = $1",
        )
        .bind(&pending.id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            row,
            (
                None,
                "adm_sec".into(),
                kind_of(write).as_str().into(),
                "pending".into(),
                "administrative_operation.create".into()
            )
        );
    }
    assert_eq!(operator_rows(&pool).await, operators);
    // The gate comes before the key and anchor checks, which still refuse.
    let sec = request(KEY_SEC, &ids);
    let before = snapshot(&pool).await;
    refused(
        committed(&pool, async |tx| {
            admin::enroll_operator(tx, &sec, &bad, ACK).await
        })
        .await,
        "PublicKey(Truncated)",
    );
    refused(
        committed(&pool, async |tx| {
            admin::add_operator_credential(tx, &sec, "adm_target", &bad, ACK).await
        })
        .await,
        "PublicKey(Truncated)",
    );
    assert_eq!(snapshot(&pool).await, before);

    let ids = SequentialIds::with_seed(23);
    for write in NARROWING {
        let done = run_with(&pool, &ids, write, KEY_SEC, false)
            .await
            .unwrap_or_else(|err| panic!("{write:?}: {err:?}"));
        assert_eq!(done.events[0].outcome, "success", "{write:?}");
    }

    set_policy(&pool, true, true).await;
    for write in GATED {
        let done = run(&pool, &ids, write, KEY_SEC)
            .await
            .unwrap_or_else(|err| panic!("{write:?}: {err:?}"));
        // Applied at once: no operation, and every one of its events.
        assert!(done.pending.is_none(), "{write:?}: {:?}", done.pending);
        assert_eq!(done.events.len(), write.actions().len(), "{write:?}");
        for event in &done.events {
            assert_eq!(event.outcome, "success_single_actor", "{write:?}");
        }
        refused(
            run_with(&pool, &ids, write, KEY_SEC, false).await,
            "WideningNotAcknowledged",
        );
    }
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// Before bootstrap there is no policy row: a gated write by an instance
/// `security_admin` is `PolicyUnavailable`, writing nothing and taking no
/// ID; so is each narrowing write, whose last-admin check reads the
/// signature algorithm policy's `blocked` keys (slice 4), before its
/// target is read.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn a_gated_operator_write_needs_the_policy_row() {
    let (db, pool) = migrated().await;
    tenant(&pool, "ten_a").await;
    operator(&pool, "adm_sec", KEY_SEC, &[(SEC, None)], true).await;
    let target = [(AUD, Some("ten_a"))];
    operator(&pool, "adm_target", "key_target", &target, true).await;
    binding(&pool, "rb_target_off", "adm_target", (AUD, None), false).await;
    let ids = SequentialIds::with_seed(25);
    let before = snapshot(&pool).await;
    for write in GATED {
        refused(run(&pool, &ids, write, KEY_SEC).await, "PolicyUnavailable");
    }
    let sec = request(KEY_SEC, &ids);
    refused(
        committed(&pool, async |tx| {
            admin::disable_operator(tx, &sec, "adm_target").await
        })
        .await,
        "PolicyUnavailable",
    );
    refused(
        committed(&pool, async |tx| {
            admin::revoke_operator_credential(tx, &sec, "crd_adm_target").await
        })
        .await,
        "PolicyUnavailable",
    );
    refused(
        committed(&pool, async |tx| {
            admin::disable_role_binding(tx, &sec, "rb_adm_target_0", 1).await
        })
        .await,
        "PolicyUnavailable",
    );
    assert_eq!(snapshot(&pool).await, before);
    no_id_taken(&ids, 25);
    db.drop([pool]).await;
}

/// A gated write holds the policy row `FOR SHARE` until its transaction
/// ends, so a toggle waits for it; a narrowing write takes no policy row.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn a_gated_operator_write_holds_the_policy_row() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(26);
    for write in WRITES {
        let expected = expected_of(&pool, write).await;
        let mut tx = pool.begin().await.unwrap();
        call(&mut tx, &request(KEY_SEC, &ids), write, expected, ACK)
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
        match (write.is_gated(), result) {
            (true, Err(err)) => assert!(format!("{err:?}").contains("55P03"), "{err:?}"),
            (false, Ok(done)) => assert_eq!(done.rows_affected(), 1),
            (_, other) => panic!("{write:?}: {other:?}"),
        }
        toggle.rollback().await.unwrap();
        tx.rollback().await.unwrap();
    }
    db.drop([pool]).await;
}

/// A narrowing write that would leave no active instance `security_admin`
/// is `LastSecurityAdmin`, writing nothing and taking no ID: the identity
/// disable, the credential revocation and the binding disable of the last
/// one. Operators whose `security_admin` binding the lookup would refuse (a
/// revoked or disabled credential, a disabled operator, a disabled
/// binding) do not count. A second credential keeps the operator active,
/// so revoking the first applies (and its key then authorizes nothing), and
/// a second active `security_admin` lets the first narrow itself; the one
/// left then cannot.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn a_narrowing_write_never_removes_the_last_security_admin() {
    let (db, pool) = bootstrapped().await;
    inactive_operators(&pool).await;
    assert_eq!(active_security_admins(&pool).await, 1);
    let ids = SequentialIds::with_seed(31);
    let first = request(KEY_FIRST, &ids);
    let before = snapshot(&pool).await;
    refused(
        committed(&pool, async |tx| {
            admin::disable_operator(tx, &first, "adm_first").await
        })
        .await,
        "LastSecurityAdmin",
    );
    refused(
        committed(&pool, async |tx| {
            admin::revoke_operator_credential(tx, &first, "crd_first").await
        })
        .await,
        "LastSecurityAdmin",
    );
    refused(
        committed(&pool, async |tx| {
            admin::disable_role_binding(tx, &first, "rb_first", 1).await
        })
        .await,
        "LastSecurityAdmin",
    );
    assert_eq!(snapshot(&pool).await, before);
    no_id_taken(&ids, 31);

    // Narrowing another operator leaves the last one: it applies.
    let ids = SequentialIds::with_seed(32);
    let first = request(KEY_FIRST, &ids);
    committed(&pool, async |tx| {
        admin::disable_operator(tx, &first, "adm_aud_i").await
    })
    .await
    .unwrap();

    // A second credential of `adm_first`: revoking the first one applies.
    let second = committed(&pool, async |tx| {
        admin::add_operator_credential(tx, &first, "adm_first", &key(3), ACK)
            .await
            .map(applied)
    })
    .await
    .unwrap();
    committed(&pool, async |tx| {
        admin::revoke_operator_credential(tx, &first, "crd_first").await
    })
    .await
    .unwrap();
    assert_eq!(active_security_admins(&pool).await, 1);
    refused(
        committed(&pool, async |tx| {
            admin::revoke_operator_credential(tx, &first, &second.row.id).await
        })
        .await,
        "Unauthorized",
    );
    let key3 = identity_of(3);
    let first = request(&key3, &ids);
    refused(
        committed(&pool, async |tx| {
            admin::revoke_operator_credential(tx, &first, &second.row.id).await
        })
        .await,
        "LastSecurityAdmin",
    );

    // A second active instance `security_admin`, enrolled and bound
    // through the library.
    let enrolled = committed(&pool, async |tx| {
        admin::enroll_operator(tx, &first, &key(4), ACK)
            .await
            .map(applied)
    })
    .await
    .unwrap();
    let new_admin = enrolled.identity.row.id.clone();
    let bound = committed(&pool, async |tx| {
        let new = RoleBindingCreate {
            admin_id: new_admin.clone(),
            role: SEC,
            tenant_id: None,
        };
        admin::create_role_binding(tx, &first, &new, ACK)
            .await
            .map(applied)
    })
    .await
    .unwrap();
    assert_eq!(active_security_admins(&pool).await, 2);
    // The second-to-last narrows itself.
    let done = committed(&pool, async |tx| {
        admin::disable_role_binding(tx, &first, "rb_first", 1).await
    })
    .await
    .unwrap();
    assert_eq!(done.event.action, "admin_role_binding.disable");
    assert_eq!(active_security_admins(&pool).await, 1);
    // The last cannot, by any of the three writes.
    let key4 = identity_of(4);
    let last = request(&key4, &ids);
    let before = snapshot(&pool).await;
    refused(
        committed(&pool, async |tx| {
            admin::disable_operator(tx, &last, &new_admin).await
        })
        .await,
        "LastSecurityAdmin",
    );
    refused(
        committed(&pool, async |tx| {
            admin::revoke_operator_credential(tx, &last, &enrolled.credential.row.id).await
        })
        .await,
        "LastSecurityAdmin",
    );
    refused(
        committed(&pool, async |tx| {
            admin::disable_role_binding(tx, &last, &bound.row.id, 1).await
        })
        .await,
        "LastSecurityAdmin",
    );
    assert_eq!(snapshot(&pool).await, before);
    // And `adm_first`, now without its binding, is no requester.
    refused(
        committed(&pool, async |tx| {
            admin::disable_operator(tx, &first, &new_admin).await
        })
        .await,
        "Unauthorized",
    );
    assert_eq!(active_security_admins(&pool).await, 1);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The last-admin check locks the `security_admin` it counts on until the
/// transaction ends: while `adm_first`'s disable of its own binding is
/// open, `adm_sec`'s disable of its own waits (here: its lock timeout), and
/// once the first commits, its retry is `LastSecurityAdmin`. So two such
/// writes never both commit.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn two_narrowing_writes_cannot_each_remove_the_other() {
    let (db, pool) = bootstrapped().await;
    operator(&pool, "adm_sec", KEY_SEC, &[(SEC, None)], true).await;
    let ids = SequentialIds::with_seed(33);
    let mut tx1 = pool.begin().await.unwrap();
    admin::disable_role_binding(&mut tx1, &request(KEY_FIRST, &ids), "rb_first", 1)
        .await
        .unwrap();
    let mut tx2 = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL lock_timeout = '200ms'")
        .execute(&mut *tx2)
        .await
        .unwrap();
    let sec = request(KEY_SEC, &ids);
    let waited = admin::disable_role_binding(&mut tx2, &sec, "rb_adm_sec_0", 1).await;
    let text = format!("{waited:?}");
    assert!(text.contains("55P03"), "{text}");
    tx2.rollback().await.unwrap();
    tx1.commit().await.unwrap();
    refused(
        committed(&pool, async |tx| {
            admin::disable_role_binding(tx, &sec, "rb_adm_sec_0", 1).await
        })
        .await,
        "LastSecurityAdmin",
    );
    assert_eq!(active_security_admins(&pool).await, 1);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The narrowing writes an operator may make on its own rows, by kind:
/// `0` disables its identity, `1` revokes its credential `crd_<admin>`,
/// `2` disables its binding `rb_<admin>_0` at revision 1.
const SELF_NARROWING: [&str; 3] = ["identity disable", "credential revoke", "binding disable"];

/// The self-narrowing write `kind` (see [`SELF_NARROWING`]) by the
/// operator `admin` of `key`, at `now`, in a transaction of its own with a
/// `lock_timeout`, so a wait that never ends fails the test instead of
/// hanging it. With `held`, it sends its result on the first sender once
/// the write returned and ends its transaction only when the receiver
/// fires. It commits after `Ok` and rolls back after `Err`.
async fn narrow_own(
    pool: PgPool,
    kind: usize,
    (admin, key): (&'static str, &'static str),
    (seed, now): (u64, SystemTime),
    held: Option<(oneshot::Sender<bool>, oneshot::Receiver<()>)>,
) -> Result<(), AdminWriteError> {
    let ids = SequentialIds::with_seed(seed);
    let request = AdminRequest {
        public_identity: key,
        ids: &ids,
        now,
    };
    let mut transaction = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL lock_timeout = '10s'")
        .execute(&mut *transaction)
        .await
        .unwrap();
    let result = match kind {
        0 => admin::disable_operator(&mut transaction, &request, admin)
            .await
            .map(drop),
        1 => {
            let credential = format!("crd_{admin}");
            admin::revoke_operator_credential(&mut transaction, &request, &credential)
                .await
                .map(drop)
        }
        2 => {
            let binding = format!("rb_{admin}_0");
            admin::disable_role_binding(&mut transaction, &request, &binding, 1)
                .await
                .map(drop)
        }
        _ => unreachable!("kind {kind}"),
    };
    if let Some((ready, go)) = held {
        ready.send(result.is_ok()).unwrap();
        go.await.unwrap();
    }
    if result.is_ok() {
        transaction.commit().await.unwrap();
    } else {
        transaction.rollback().await.unwrap();
    }
    result
}

/// Waits until `count` sessions of the test database wait for a lock (as
/// `local_transport.rs` does), polling on `probe`, a pool of its own.
async fn until_lock_waits(probe: &PgPool, count: i64) {
    let waiting = "SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' \
                   AND datname = current_database()";
    let deadline = Instant::now() + Duration::from_secs(30);
    while sqlx::query_scalar::<_, i64>(waiting)
        .fetch_one(probe)
        .await
        .unwrap()
        < count
    {
        assert!(Instant::now() < deadline, "fewer than {count} lock waits");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Two instance `security_admin`s each narrow their own rows at once, and
/// both run their last-admin check before either appends its event: a
/// third session holds the audit chain head, so `adm_a`'s write waits
/// there after its check, holding `adm_b`'s rows `FOR SHARE`, and
/// `adm_b`'s write starts only then. `adm_b`'s update of its own row waits
/// for those locks, so its check runs after `adm_a` commits and finds no
/// other `security_admin`: `LastSecurityAdmin`, one left. Without the
/// three locks, or with only the binding's, `adm_b`'s check would count
/// `adm_a`, whose write is not committed, and both would commit. Every
/// kind of [`SELF_NARROWING`], each on a fresh database. The sessions are
/// ordered by waiting for their lock waits, not by sleeps, so no wait
/// cycle (`40P01`) can form and none is accepted.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn a_self_narrowing_write_waits_for_the_one_whose_check_counts_it() {
    let mut wrong = Vec::new();
    for (kind, name) in SELF_NARROWING.into_iter().enumerate() {
        let (db, pool) = migrated_with_policy().await;
        let probe = db.pool().await;
        operator(&pool, "adm_a", "key_a", &[(SEC, None)], true).await;
        operator(&pool, "adm_b", "key_b", &[(SEC, None)], true).await;
        let mut hold = pool.begin().await.unwrap();
        sqlx::query("SELECT FROM audit_chain_head FOR UPDATE")
            .execute(&mut *hold)
            .await
            .unwrap();
        let a = tokio::spawn(narrow_own(
            pool.clone(),
            kind,
            ("adm_a", "key_a"),
            (31, at(5)),
            None,
        ));
        until_lock_waits(&probe, 1).await;
        let b = tokio::spawn(narrow_own(
            pool.clone(),
            kind,
            ("adm_b", "key_b"),
            (32, at(5)),
            None,
        ));
        until_lock_waits(&probe, 2).await;
        hold.rollback().await.unwrap();
        let a = a.await.unwrap();
        let b = b.await.unwrap();
        let active = active_security_admins(&pool).await;
        if a.is_err() || !format!("{b:?}").contains("LastSecurityAdmin") || active != 1 {
            wrong.push(format!("{name}: adm_a {a:?}, adm_b {b:?}, {active} left"));
        }
        assert_chain_intact(&pool).await;
        db.drop([pool, probe]).await;
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// The last-admin check looks again when the operator it locked changed
/// before it got the lock. `adm_1x` narrows its own rows and stays open,
/// holding `adm_2c`, the first other `security_admin` by ID, `FOR SHARE`.
/// `adm_3b` then narrows its own: its check finds `adm_1x`, whose change
/// is not committed, and waits for `adm_1x`'s locked row. Once `adm_1x`
/// commits, the repeat sees `adm_1x` inactive, and the check finds and
/// locks `adm_2c` instead. `adm_3b` holds its transaction open while
/// `adm_2c` narrows its own: `adm_2c`'s update waits for that lock, and
/// after `adm_3b` commits its check finds no one: `LastSecurityAdmin`, one
/// left. Had the check returned on the changed `adm_1x` without the
/// repeat, it would hold no lock on `adm_2c`, whose own check, also
/// without the repeat, would count `adm_3b` and commit too. Every kind of
/// [`SELF_NARROWING`], all three operators narrowing the same kind, each
/// on a fresh database; ordered by lock waits and channels, so no wait
/// cycle (`40P01`) can form and none is accepted.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn a_last_admin_check_looks_again_when_its_find_changed() {
    let mut wrong = Vec::new();
    for (kind, name) in SELF_NARROWING.into_iter().enumerate() {
        let (db, pool) = migrated_with_policy().await;
        let probe = db.pool().await;
        for (admin, key) in [
            ("adm_1x", "key_1x"),
            ("adm_2c", "key_2c"),
            ("adm_3b", "key_3b"),
        ] {
            operator(&pool, admin, key, &[(SEC, None)], true).await;
        }
        let (ready_tx, ready) = oneshot::channel();
        let (go, go_rx) = oneshot::channel();
        let mut x = pool.begin().await.unwrap();
        let ids = SequentialIds::with_seed(41);
        let request = AdminRequest {
            public_identity: "key_1x",
            ids: &ids,
            now: at(5),
        };
        let first = match kind {
            0 => admin::disable_operator(&mut x, &request, "adm_1x")
                .await
                .map(drop),
            1 => admin::revoke_operator_credential(&mut x, &request, "crd_adm_1x")
                .await
                .map(drop),
            _ => admin::disable_role_binding(&mut x, &request, "rb_adm_1x_0", 1)
                .await
                .map(drop),
        };
        assert!(first.is_ok(), "{name}: {first:?}");
        let b = tokio::spawn(narrow_own(
            pool.clone(),
            kind,
            ("adm_3b", "key_3b"),
            (42, at(6)),
            Some((ready_tx, go_rx)),
        ));
        until_lock_waits(&probe, 1).await;
        assert!(!b.is_finished(), "{name}");
        x.commit().await.unwrap();
        let b_ok = tokio::time::timeout(Duration::from_secs(30), ready)
            .await
            .unwrap()
            .unwrap();
        assert!(b_ok, "{name}");
        let c = tokio::spawn(narrow_own(
            pool.clone(),
            kind,
            ("adm_2c", "key_2c"),
            (43, at(7)),
            None,
        ));
        until_lock_waits(&probe, 1).await;
        go.send(()).unwrap();
        let b = b.await.unwrap();
        let c = c.await.unwrap();
        let active = active_security_admins(&pool).await;
        if b.is_err() || !format!("{c:?}").contains("LastSecurityAdmin") || active != 1 {
            wrong.push(format!("{name}: adm_3b {b:?}, adm_2c {c:?}, {active} left"));
        }
        assert_chain_intact(&pool).await;
        db.drop([pool, probe]).await;
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A tenant-scoped binding is not created or enabled in a disabled tenant
/// (`TenantDisabled`), nor created in a missing one (`NotFound`), each
/// writing nothing and taking no ID; a disable applies in a disabled
/// tenant, and an instance or another tenant's binding is unaffected.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn a_disabled_tenant_refuses_a_binding_create_and_enable() {
    let (db, pool) = seeded().await;
    tenant(&pool, "ten_b").await;
    binding(&pool, "rb_b_on", "adm_target", (AUD, Some("ten_b")), true).await;
    let trust_b = (AdminRole::TrustAdmin, Some("ten_b"));
    binding(&pool, "rb_b_off", "adm_target", trust_b, false).await;
    disable_tenant(&pool, "ten_b").await;
    let ids = SequentialIds::with_seed(41);
    let sec = request(KEY_SEC, &ids);
    let create = |role, tenant_id: Option<&str>| RoleBindingCreate {
        admin_id: "adm_target".into(),
        role,
        tenant_id: tenant_id.map(Into::into),
    };
    let before = snapshot(&pool).await;
    let in_b = create(AdminRole::ClientAdmin, Some("ten_b"));
    refused(
        committed(&pool, async |tx| {
            admin::create_role_binding(tx, &sec, &in_b, ACK).await
        })
        .await,
        "TenantDisabled",
    );
    refused(
        committed(&pool, async |tx| {
            admin::enable_role_binding(tx, &sec, "rb_b_off", 1, ACK).await
        })
        .await,
        "TenantDisabled",
    );
    let missing = create(AdminRole::ClientAdmin, Some("ten_missing"));
    refused(
        committed(&pool, async |tx| {
            admin::create_role_binding(tx, &sec, &missing, ACK).await
        })
        .await,
        "Registry(NotFound)",
    );
    assert_eq!(snapshot(&pool).await, before);
    no_id_taken(&ids, 41);
    let ids = SequentialIds::with_seed(42);
    let sec = request(KEY_SEC, &ids);
    let done = committed(&pool, async |tx| {
        admin::disable_role_binding(tx, &sec, "rb_b_on", 1).await
    })
    .await
    .unwrap();
    assert_eq!((done.row.status, done.row.revision), (Status::Disabled, 2));
    for new in [
        create(AdminRole::ClientAdmin, Some("ten_a")),
        create(SEC, None),
    ] {
        committed(&pool, async |tx| {
            admin::create_role_binding(tx, &sec, &new, ACK).await
        })
        .await
        .unwrap_or_else(|err| panic!("{new:?}: {err:?}"));
    }
    db.drop([pool]).await;
}

/// A key registered to any credential, revoked or not, is
/// `AlreadyExists` at an enrollment and a rotation; a scope that does not
/// fit the role is the `0005` scope check; a second binding of one
/// operator, role and scope, disabled or not, is `AlreadyExists`; each
/// writes nothing.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn a_taken_key_a_misfit_scope_and_a_second_binding_are_refused() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(51);
    let sec = request(KEY_SEC, &ids);
    let enrolled = committed(&pool, async |tx| {
        admin::enroll_operator(tx, &sec, &key(1), ACK)
            .await
            .map(applied)
    })
    .await
    .unwrap();
    committed(&pool, async |tx| {
        admin::revoke_operator_credential(tx, &sec, &enrolled.credential.row.id).await
    })
    .await
    .unwrap();
    let before = snapshot(&pool).await;
    let taken = "Registry(AlreadyExists { constraint: \"admin_credential_public_identity_key\" })";
    refused(
        committed(&pool, async |tx| {
            admin::enroll_operator(tx, &sec, &key(1), ACK).await
        })
        .await,
        taken,
    );
    refused(
        committed(&pool, async |tx| {
            admin::add_operator_credential(tx, &sec, "adm_target", &key(1), ACK).await
        })
        .await,
        taken,
    );
    let misfit =
        "Registry(Invariant { kind: Check, constraint: Some(\"admin_role_binding_scope_check\") })";
    for (role, tenant_id) in [
        (SEC, Some("ten_a")),
        (AdminRole::TrustAdmin, None),
        (AdminRole::ClientAdmin, None),
        (AdminRole::ProviderAdmin, None),
    ] {
        let new = RoleBindingCreate {
            admin_id: "adm_target".into(),
            role,
            tenant_id: tenant_id.map(Into::into),
        };
        refused(
            committed(&pool, async |tx| {
                admin::create_role_binding(tx, &sec, &new, ACK).await
            })
            .await,
            misfit,
        );
    }
    let second = "Registry(AlreadyExists { constraint: \
                  \"admin_role_binding_admin_id_role_tenant_id_key\" })";
    for tenant_id in [None, Some("ten_a")] {
        let new = RoleBindingCreate {
            admin_id: "adm_target".into(),
            role: AUD,
            tenant_id: tenant_id.map(Into::into),
        };
        refused(
            committed(&pool, async |tx| {
                admin::create_role_binding(tx, &sec, &new, ACK).await
            })
            .await,
            second,
        );
    }
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}

/// A binding enable or disable at another revision is `StaleRevision`, of a
/// missing binding `NotFound`; a rotation, a binding create, a disable and
/// a revocation of a missing target are `NotFound`; none writes anything
/// or takes an ID.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn a_missing_target_or_another_revision_is_refused() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(61);
    let sec = request(KEY_SEC, &ids);
    let before = snapshot(&pool).await;
    for write in [Write::EnableBinding, Write::DisableBinding] {
        let current = expected_of(&pool, write).await;
        for expected in [current - 1, current + 1, 0, i64::MAX] {
            let mut tx = pool.begin().await.unwrap();
            refused(
                call(&mut tx, &sec, write, expected, ACK).await,
                "Registry(StaleRevision)",
            );
            tx.commit().await.unwrap();
        }
    }
    let not_found = "Registry(NotFound)";
    refused(
        committed(&pool, async |tx| {
            admin::enable_role_binding(tx, &sec, "rb_missing", 1, ACK).await
        })
        .await,
        not_found,
    );
    refused(
        committed(&pool, async |tx| {
            admin::disable_role_binding(tx, &sec, "rb_missing", 1).await
        })
        .await,
        not_found,
    );
    refused(
        committed(&pool, async |tx| {
            admin::add_operator_credential(tx, &sec, "adm_missing", &key(2), ACK).await
        })
        .await,
        not_found,
    );
    // The operator is looked up before the key is checked.
    let bad = OperatorKey {
        public_key_der: vec![0x01],
        trust_anchor_ref: ANCHOR.into(),
    };
    refused(
        committed(&pool, async |tx| {
            admin::add_operator_credential(tx, &sec, "adm_missing", &bad, ACK).await
        })
        .await,
        not_found,
    );
    let new = RoleBindingCreate {
        admin_id: "adm_missing".into(),
        role: AUD,
        tenant_id: None,
    };
    refused(
        committed(&pool, async |tx| {
            admin::create_role_binding(tx, &sec, &new, ACK).await
        })
        .await,
        not_found,
    );
    refused(
        committed(&pool, async |tx| {
            admin::disable_operator(tx, &sec, "adm_missing").await
        })
        .await,
        not_found,
    );
    refused(
        committed(&pool, async |tx| {
            admin::revoke_operator_credential(tx, &sec, "crd_missing").await
        })
        .await,
        not_found,
    );
    assert_eq!(snapshot(&pool).await, before);
    no_id_taken(&ids, 61);
    db.drop([pool]).await;
}

/// The identity disable and the credential revocation change a row only
/// from its earlier state (R7): repeated, or of a row another write
/// already narrowed, each is `StaleRevision`, writing nothing (the first
/// `revoked_at` stays) and taking no ID.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn a_repeated_identity_or_credential_narrowing_is_stale() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(71);
    let sec = request(KEY_SEC, &ids);
    committed(&pool, async |tx| {
        admin::disable_operator(tx, &sec, "adm_target").await
    })
    .await
    .unwrap();
    committed(&pool, async |tx| {
        admin::revoke_operator_credential(tx, &sec, "crd_adm_target").await
    })
    .await
    .unwrap();
    let ids = SequentialIds::with_seed(72);
    let later = AdminRequest {
        now: at(9),
        ..request(KEY_SEC, &ids)
    };
    let before = snapshot(&pool).await;
    for admin_id in ["adm_target", "adm_disabled"] {
        refused(
            committed(&pool, async |tx| {
                admin::disable_operator(tx, &later, admin_id).await
            })
            .await,
            "Registry(StaleRevision)",
        );
    }
    for credential_id in ["crd_adm_target", "crd_adm_revoked"] {
        refused(
            committed(&pool, async |tx| {
                admin::revoke_operator_credential(tx, &later, credential_id).await
            })
            .await,
            "Registry(StaleRevision)",
        );
    }
    assert_eq!(snapshot(&pool).await, before);
    no_id_taken(&ids, 72);
    let row = registry::get_admin_credential(&pool, "crd_adm_target")
        .await
        .unwrap();
    assert_eq!(row.revoked_at, Some(stored(5)));
    // A disabled but unrevoked credential is still revoked.
    let done = committed(&pool, async |tx| {
        admin::revoke_operator_credential(tx, &later, "crd_adm_cred_off").await
    })
    .await
    .unwrap();
    assert_eq!(
        (done.row.status, done.row.revoked_at),
        (Status::Disabled, Some(stored(9)))
    );
    db.drop([pool]).await;
}

/// A binding enable of an enabled binding and a disable of a disabled one
/// each advance the revision and record their action again.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn a_repeated_binding_status_write_is_recorded_again() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(81);
    let sec = request(KEY_SEC, &ids);
    for (id, enable, action) in [
        ("rb_adm_target_0", true, "admin_role_binding.enable"),
        ("rb_target_off", false, "admin_role_binding.disable"),
    ] {
        let count = event_count(&pool).await;
        let done = committed(&pool, async |tx| {
            if enable {
                admin::enable_role_binding(tx, &sec, id, 1, ACK)
                    .await
                    .map(applied)
            } else {
                admin::disable_role_binding(tx, &sec, id, 1).await
            }
        })
        .await
        .unwrap();
        assert_eq!(done.row.revision, 2);
        assert_eq!(
            (
                done.event.action.as_str(),
                done.event.previous_revision,
                done.event.new_revision
            ),
            (action, Some(1), Some(2))
        );
        assert_eq!(event_count(&pool).await, count + 1);
    }
    db.drop([pool]).await;
}

/// A key the identity derivation refuses is `PublicKey`, and a trust
/// anchor reference of the wrong format `InvalidTrustAnchorRef`, at an
/// enrollment and a rotation, the key first: nothing written, no ID taken.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn the_credential_input_is_checked_before_any_id() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(91);
    let sec = request(KEY_SEC, &ids);
    let before = snapshot(&pool).await;
    let long = "a".repeat(2049);
    let cases: [(Vec<u8>, &str, &str); 6] = [
        (Vec::new(), ANCHOR, "PublicKey(Empty)"),
        (vec![0x30, 0x2a], ANCHOR, "PublicKey(Truncated)"),
        (Vec::new(), "a b", "PublicKey(Empty)"),
        (spki(1), "", "InvalidTrustAnchorRef"),
        (spki(1), "a\tb", "InvalidTrustAnchorRef"),
        (spki(1), &long, "InvalidTrustAnchorRef"),
    ];
    for (der, anchor, expected) in cases {
        let bad = OperatorKey {
            public_key_der: der,
            trust_anchor_ref: anchor.into(),
        };
        refused(
            committed(&pool, async |tx| {
                admin::enroll_operator(tx, &sec, &bad, ACK).await
            })
            .await,
            expected,
        );
        refused(
            committed(&pool, async |tx| {
                admin::add_operator_credential(tx, &sec, "adm_target", &bad, ACK).await
            })
            .await,
            expected,
        );
    }
    assert_eq!(snapshot(&pool).await, before);
    no_id_taken(&ids, 91);
    db.drop([pool]).await;
}

/// A generator that gives the IDs of `inner` but `id` for `kind`.
struct FixedIds<'a> {
    inner: &'a SequentialIds,
    kind: IdKind,
    id: &'a str,
}

impl IdGenerator for FixedIds<'_> {
    fn new_id(&self, kind: IdKind) -> Result<String, IdError> {
        if kind == self.kind {
            Ok(self.id.into())
        } else {
            self.inner.new_id(kind)
        }
    }
}

/// An enrollment whose generator gives a reserved actor ID for the
/// identity is the registry's `ReservedActorId`, writing nothing.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn a_reserved_identity_id_is_refused() {
    let (db, pool) = seeded().await;
    let inner = SequentialIds::with_seed(95);
    let before = snapshot(&pool).await;
    for id in [registry::DEPLOYMENT_OPERATOR_ACTOR, "recovery_key:019a9f3c"] {
        let ids = FixedIds {
            inner: &inner,
            kind: IdKind::AdminIdentity,
            id,
        };
        let sec = request(KEY_SEC, &ids);
        refused(
            committed(&pool, async |tx| {
                admin::enroll_operator(tx, &sec, &key(1), ACK).await
            })
            .await,
            "Registry(ReservedActorId)",
        );
    }
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}

/// A generator that gives the IDs of `inner` but fails its `fail_at`-th
/// call, counted from 1.
struct FailingIds<'a> {
    inner: &'a SequentialIds,
    calls: AtomicUsize,
    fail_at: usize,
}

impl IdGenerator for FailingIds<'_> {
    fn new_id(&self, kind: IdKind) -> Result<String, IdError> {
        let call = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
        if call == self.fail_at {
            Err(IdError::SourceFailed)
        } else {
            self.inner.new_id(kind)
        }
    }
}

/// A generator failure at any of a write's IDs, the object's or an
/// event's, is `Id(_)` and leaves nothing: a narrowing write's update and
/// an enrollment's identity and first event are rolled back.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn a_failing_generator_leaves_nothing() {
    let (db, pool) = seeded().await;
    let inner = SequentialIds::with_seed(97);
    let before = snapshot(&pool).await;
    for write in WRITES {
        for fail_at in 1..=write.id_kinds().len() {
            let ids = FailingIds {
                inner: &inner,
                calls: AtomicUsize::new(0),
                fail_at,
            };
            refused(run(&pool, &ids, write, KEY_SEC).await, "Id(SourceFailed)");
            assert_eq!(ids.calls.load(Ordering::SeqCst), fail_at, "{write:?}");
        }
    }
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}

/// Every write refuses a transaction that does not run at READ COMMITTED.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn operator_writes_run_only_at_read_committed() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(99);
    let before = snapshot(&pool).await;
    for write in WRITES {
        for level in ["REPEATABLE READ", "SERIALIZABLE"] {
            let expected = expected_of(&pool, write).await;
            let mut tx = pool.begin().await.unwrap();
            sqlx::query(AssertSqlSafe(format!(
                "SET TRANSACTION ISOLATION LEVEL {level}"
            )))
            .execute(&mut *tx)
            .await
            .unwrap();
            refused(
                call(&mut tx, &request(KEY_SEC, &ids), write, expected, ACK).await,
                "UnsupportedIsolation",
            );
            tx.rollback().await.unwrap();
        }
    }
    assert_eq!(snapshot(&pool).await, before);
    no_id_taken(&ids, 99);
    db.drop([pool]).await;
}

/// Every write applies as the runtime role of
/// `docs/proposals/runtime-role-split.md`, which holds only the grants
/// file's privileges, and the chain then verifies as that role.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn every_operator_write_applies_as_the_runtime_role() {
    let (mut db, pool) = seeded().await;
    let runtime = db.runtime_pool().await;
    let ids = SequentialIds::with_seed(43);
    for write in WRITES {
        let count = event_count(&pool).await;
        let done = run(&runtime, &ids, write, KEY_SEC)
            .await
            .unwrap_or_else(|err| panic!("{write:?} as the runtime role: {err:?}"));
        let added = i64::try_from(done.events.len()).unwrap();
        assert_eq!(event_count(&pool).await, count + added, "{write:?}");
    }
    // The last-admin refusal, as the runtime role.
    let first = request(KEY_FIRST, &ids);
    let sec = request(KEY_SEC, &ids);
    committed(&runtime, async |tx| {
        admin::disable_operator(tx, &first, "adm_first").await
    })
    .await
    .unwrap();
    refused(
        committed(&runtime, async |tx| {
            admin::disable_operator(tx, &sec, "adm_sec").await
        })
        .await,
        "LastSecurityAdmin",
    );
    assert_chain_intact(&runtime).await;
    db.drop([pool, runtime]).await;
}

/// An operator enrolled and bound through the library is authorized by
/// the lookup; a disable of its binding, a revocation of its credential
/// and a disable of its identity each stop it, and a re-enable of the
/// binding restores it while its credential and identity are usable.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn a_library_written_operator_authorizes_until_narrowed() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(101);
    let sec = request(KEY_SEC, &ids);
    let enrolled = committed(&pool, async |tx| {
        admin::enroll_operator(tx, &sec, &key(5), ACK)
            .await
            .map(applied)
    })
    .await
    .unwrap();
    let admin_id = enrolled.identity.row.id.clone();
    let new = RoleBindingCreate {
        admin_id: admin_id.clone(),
        role: SEC,
        tenant_id: None,
    };
    let bound = committed(&pool, async |tx| {
        admin::create_role_binding(tx, &sec, &new, ACK)
            .await
            .map(applied)
    })
    .await
    .unwrap();
    let key5 = identity_of(5);
    let by_new = request(&key5, &ids);
    // A write the new operator may perform, refused for its own reason.
    let probe = async || {
        committed(&pool, async |tx| {
            admin::disable_role_binding(tx, &by_new, "rb_missing", 1).await
        })
        .await
    };
    refused(probe().await, "Registry(NotFound)");
    committed(&pool, async |tx| {
        admin::disable_role_binding(tx, &sec, &bound.row.id, 1).await
    })
    .await
    .unwrap();
    refused(probe().await, "Unauthorized");
    committed(&pool, async |tx| {
        admin::enable_role_binding(tx, &sec, &bound.row.id, 2, ACK).await
    })
    .await
    .unwrap();
    refused(probe().await, "Registry(NotFound)");
    committed(&pool, async |tx| {
        admin::disable_operator(tx, &sec, &admin_id).await
    })
    .await
    .unwrap();
    refused(probe().await, "Unauthorized");

    let enrolled = committed(&pool, async |tx| {
        admin::enroll_operator(tx, &sec, &key(6), ACK)
            .await
            .map(applied)
    })
    .await
    .unwrap();
    let new = RoleBindingCreate {
        admin_id: enrolled.identity.row.id.clone(),
        role: SEC,
        tenant_id: None,
    };
    committed(&pool, async |tx| {
        admin::create_role_binding(tx, &sec, &new, ACK).await
    })
    .await
    .unwrap();
    let key6 = identity_of(6);
    let by_six = request(&key6, &ids);
    let probe = async || {
        committed(&pool, async |tx| {
            admin::disable_role_binding(tx, &by_six, "rb_missing", 1).await
        })
        .await
    };
    refused(probe().await, "Registry(NotFound)");
    committed(&pool, async |tx| {
        admin::revoke_operator_credential(tx, &sec, &enrolled.credential.row.id).await
    })
    .await
    .unwrap();
    refused(probe().await, "Unauthorized");
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The DER `SubjectPublicKeyInfo` prefix of an uncompressed P-256 key; the
/// point's 64 coordinate bytes follow.
const P256_SPKI_PREFIX: [u8; 27] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04,
];

/// Two P-256 keys, as their coordinates: RFC 6979 A.2.5's and RFC 7517
/// A.1's.
const P256_POINTS: [[u8; 64]; 2] = [
    [
        0x60, 0xfe, 0xd4, 0xba, 0x25, 0x5a, 0x9d, 0x31, 0xc9, 0x61, 0xeb, 0x74, 0xc6, 0x35, 0x6d,
        0x68, 0xc0, 0x49, 0xb8, 0x92, 0x3b, 0x61, 0xfa, 0x6c, 0xe6, 0x69, 0x62, 0x2e, 0x60, 0xf2,
        0x9f, 0xb6, 0x79, 0x03, 0xfe, 0x10, 0x08, 0xb8, 0xbc, 0x99, 0xa4, 0x1a, 0xe9, 0xe9, 0x56,
        0x28, 0xbc, 0x64, 0xf2, 0xf1, 0xb2, 0x0c, 0x2d, 0x7e, 0x9f, 0x51, 0x77, 0xa3, 0xc2, 0x94,
        0xd4, 0x46, 0x22, 0x99,
    ],
    [
        0x30, 0xa0, 0x42, 0x4c, 0xd2, 0x1c, 0x29, 0x44, 0x83, 0x8a, 0x2d, 0x75, 0xc9, 0x2b, 0x37,
        0xe7, 0x6e, 0xa2, 0x0d, 0x9f, 0x00, 0x89, 0x3a, 0x3b, 0x4e, 0xee, 0x8a, 0x3c, 0x0a, 0xaf,
        0xec, 0x3e, 0xe0, 0x4b, 0x65, 0xe9, 0x24, 0x56, 0xd9, 0x88, 0x8b, 0x52, 0xb3, 0x79, 0xbd,
        0xfb, 0xd5, 0x1e, 0xe8, 0x69, 0xef, 0x1f, 0x0f, 0xc6, 0x5b, 0x66, 0x59, 0x69, 0x5b, 0x6c,
        0xce, 0x08, 0x17, 0x23,
    ],
];

/// The P-256 key `n` of [`P256_POINTS`], as an operator's key.
fn p256_key(n: usize) -> OperatorKey {
    OperatorKey {
        public_key_der: [&P256_SPKI_PREFIX[..], &P256_POINTS[n][..]].concat(),
        trust_anchor_ref: ANCHOR.into(),
    }
}

/// The stored `key_algorithm` of the credential `id`.
async fn key_algorithm(pool: &PgPool, id: &str) -> String {
    sqlx::query_scalar("SELECT key_algorithm FROM admin_credential WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// An enrollment and a credential add record the algorithm of the key
/// they derive the identity from: `ed25519` for an Ed25519 key and `p256`
/// for a P-256 one, each way round.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn an_enrolled_credential_records_its_key_algorithm() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(131);
    let sec = request(KEY_SEC, &ids);
    for (enroll, add, expected) in [
        (key(7), p256_key(0), ["ed25519", "p256"]),
        (p256_key(1), key(8), ["p256", "ed25519"]),
    ] {
        let enrolled = applied(
            committed(&pool, async |tx| {
                admin::enroll_operator(tx, &sec, &enroll, ACK).await
            })
            .await
            .unwrap(),
        );
        let added = applied(
            committed(&pool, async |tx| {
                admin::add_operator_credential(tx, &sec, &enrolled.identity.row.id, &add, ACK).await
            })
            .await
            .unwrap(),
        );
        assert_eq!(
            [
                key_algorithm(&pool, &enrolled.credential.row.id).await,
                key_algorithm(&pool, &added.row.id).await,
            ],
            expected
        );
    }
    db.drop([pool]).await;
}

/// Sets the row's signature algorithm policy as the startup mirror would,
/// without a revision bump.
async fn set_algorithms(pool: &PgPool, policy: AlgorithmPolicy) {
    sqlx::query("UPDATE instance_security_policy SET signature_algorithm_policy = $1")
        .bind(policy.canonical())
        .execute(pool)
        .await
        .unwrap();
}

/// The action, object, revisions and outcome of the last `n` events,
/// oldest first.
async fn last_events(
    pool: &PgPool,
    n: i64,
) -> Vec<(String, String, Option<i64>, Option<i64>, String)> {
    let mut rows: Vec<_> = sqlx::query_as(
        "SELECT action, object_id, previous_revision, new_revision, outcome \
         FROM audit_event ORDER BY sequence DESC LIMIT $1",
    )
    .bind(n)
    .fetch_all(pool)
    .await
    .unwrap();
    rows.reverse();
    rows
}

/// The signature algorithm policy on an operator enrollment and a
/// credential add (`docs/proposals/signature-algorithm-policy.md`, slice
/// 2, after the 2a amendment): a refused key algorithm is
/// `AlgorithmRefused`, 400 `invalid_request`, after the authorization and
/// the key's own checks, with nothing written and no ID taken; the other
/// algorithm still enrolls; a credential enrolled before the refusal stays
/// and can be revoked (U2). A flagged one is accepted, with an
/// `admin_credential.use_flagged_algorithm` event after the credential's
/// own and a WARN naming the credential and the key, never its identity.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn the_signature_algorithm_policy_gates_an_operator_key() {
    gates_an_operator_key(AlgorithmState::Refused).await;
}

/// Slice 4: `blocked` refuses an operator key's new use exactly as
/// `refused` does (the same errors, WARN lines and writes); the library
/// write of a credential enrolled before is not refused (the per-request
/// refusal is the admin layer's, `admin_http_blocked.rs`).
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn a_blocked_algorithm_gates_an_operator_key_as_a_refused_one() {
    gates_an_operator_key(AlgorithmState::Blocked).await;
}

/// [`the_signature_algorithm_policy_gates_an_operator_key`], with `p256` in
/// `refusing_state` (`refused` or `blocked`) for its refusals.
async fn gates_an_operator_key(refusing_state: AlgorithmState) {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(151);
    let sec = request(KEY_SEC, &ids);
    let before_refusal = committed(&pool, async |tx| {
        admin::add_operator_credential(tx, &sec, "adm_target", &p256_key(0), ACK).await
    })
    .await
    .map(applied)
    .unwrap();
    set_algorithms(
        &pool,
        AlgorithmPolicy::default().with(PolicyKey::P256, refusing_state),
    )
    .await;
    let (logs, guard) = Captured::start();
    let used = SequentialIds::with_seed(152);
    let refusing = request(KEY_SEC, &used);
    let before = snapshot(&pool).await;
    let result = committed(&pool, async |tx| {
        admin::enroll_operator(tx, &refusing, &p256_key(1), ACK).await
    })
    .await;
    assert_eq!(
        result.as_ref().map(|_| ()).map_err(from_admin_write),
        Err(AdminHttpError::INVALID_REQUEST)
    );
    refused(result, "AlgorithmRefused");
    refused(
        committed(&pool, async |tx| {
            admin::add_operator_credential(tx, &refusing, "adm_target", &p256_key(1), ACK).await
        })
        .await,
        "AlgorithmRefused",
    );
    // The key's own checks come first.
    let malformed = OperatorKey {
        public_key_der: p256_key(1).public_key_der[1..].to_vec(),
        trust_anchor_ref: ANCHOR.into(),
    };
    let result = committed(&pool, async |tx| {
        admin::enroll_operator(tx, &refusing, &malformed, ACK).await
    })
    .await;
    assert!(
        matches!(result, Err(AdminWriteError::PublicKey(_))),
        "{result:?}"
    );
    assert_eq!(snapshot(&pool).await, before);
    no_id_taken(&used, 152);
    let p256_identity = canonical_public_identity(&p256_key(1).public_key_der).unwrap();
    let secrets = [p256_identity.as_str()];
    assert_eq!(
        logs.take(&secrets),
        [
            warn("refused", "admin_credential.create", None, "p256"),
            warn("refused", "admin_credential.create", None, "p256"),
        ]
    );
    // Ed25519 still enrolls, with no line.
    committed(&pool, async |tx| {
        admin::enroll_operator(tx, &sec, &key(9), ACK).await
    })
    .await
    .unwrap();
    // The credential enrolled before stays, and is revoked as any other.
    let stored = registry::get_admin_credential(&pool, &before_refusal.row.id)
        .await
        .unwrap();
    assert_eq!(stored.status, Status::Enabled);
    committed(&pool, async |tx| {
        admin::revoke_operator_credential(tx, &sec, &before_refusal.row.id).await
    })
    .await
    .unwrap();
    assert_eq!(logs.take(&secrets), []);

    // Flagged: accepted, with the event and the line.
    set_algorithms(
        &pool,
        AlgorithmPolicy::default().with(PolicyKey::P256, AlgorithmState::Flagged),
    )
    .await;
    let enrolled = committed(&pool, async |tx| {
        admin::enroll_operator(tx, &sec, &p256_key(1), ACK).await
    })
    .await
    .map(applied)
    .unwrap();
    let credential_id = enrolled.credential.row.id.clone();
    let expected = |id: &str| {
        (
            "admin_credential.use_flagged_algorithm".to_owned(),
            id.to_owned(),
            None,
            None,
            "success".to_owned(),
        )
    };
    let events = last_events(&pool, 3).await;
    assert_eq!(
        (events[0].0.as_str(), events[1].0.as_str()),
        ("admin_identity.create", "admin_credential.create")
    );
    assert_eq!(events[2], expected(&credential_id));
    let added = committed(&pool, async |tx| {
        admin::add_operator_credential(tx, &sec, &enrolled.identity.row.id, &key(10), ACK).await
    })
    .await
    .map(applied)
    .unwrap();
    // An Ed25519 key: no event of its own.
    assert_eq!(last_events(&pool, 1).await[0].0, "admin_credential.create");
    assert_eq!(added.event.object_id, added.row.id);
    assert_eq!(
        logs.take(&secrets),
        [warn(
            "flagged",
            "admin_credential.create",
            Some(&credential_id),
            "p256"
        )]
    );
    drop(guard);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// An instance `security_admin` `admin` whose one credential
/// `crd_<admin>`, of the public identity `key`, is on `p256`, with the
/// binding `rb_<admin>_0` (plain SQL: the test credentials of
/// `registry::test_support` are `ed25519`).
async fn p256_security_admin(pool: &PgPool, admin: &str, key: &str) {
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
    sqlx::query(
        "INSERT INTO admin_credential \
           (id, admin_id, public_identity, key_algorithm, trust_anchor_ref, status) \
         VALUES ($1, $2, $3, 'p256', 'deployment/operator-ca', 'enabled')",
    )
    .bind(format!("crd_{admin}"))
    .bind(admin)
    .bind(key)
    .execute(pool)
    .await
    .unwrap();
    binding(pool, &format!("rb_{admin}_0"), admin, (SEC, None), true).await;
}

/// The policy with `ed25519` in `state` and every other key `allowed`.
fn ed25519_in(state: AlgorithmState) -> AlgorithmPolicy {
    AlgorithmPolicy::default().with(PolicyKey::Ed25519, state)
}

/// The self-narrowing write `kind` of [`SELF_NARROWING`] by `request`, the
/// operator `admin`'s.
async fn narrow_self(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    admin: &str,
    kind: usize,
) -> Result<(), AdminWriteError> {
    match kind {
        0 => admin::disable_operator(transaction, request, admin)
            .await
            .map(drop),
        1 => admin::revoke_operator_credential(transaction, request, &format!("crd_{admin}"))
            .await
            .map(drop),
        2 => admin::disable_role_binding(transaction, request, &format!("rb_{admin}_0"), 1)
            .await
            .map(drop),
        _ => unreachable!("kind {kind}"),
    }
}

/// The lead's ruling of 2026-12-28 on slice 4: the last-admin check counts
/// only a `security_admin` whose credential's key is not `blocked`, since
/// an operator on a blocked key cannot sign in. With `ed25519` blocked, the
/// bootstrap operator `adm_first` (`ed25519`) does not count, so the
/// `p256` `security_admin` `adm_p` can neither disable itself, revoke its
/// credential nor disable its binding: `LastSecurityAdmin` each, nothing
/// written and no ID taken. Under `refused`, which refuses new use only,
/// `adm_first` counts and each of the three applies (rolled back). Every
/// narrowing write of `adm_first`, already unusable, applies.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn a_narrowing_write_counts_no_security_admin_on_a_blocked_key() {
    let (db, pool) = bootstrapped().await;
    p256_security_admin(&pool, "adm_p", "key_p").await;
    set_algorithms(&pool, ed25519_in(AlgorithmState::Refused)).await;
    let ids = SequentialIds::with_seed(61);
    let p = request("key_p", &ids);
    for (kind, name) in SELF_NARROWING.into_iter().enumerate() {
        let mut transaction = pool.begin().await.unwrap();
        narrow_self(&mut transaction, &p, "adm_p", kind)
            .await
            .unwrap_or_else(|err| panic!("{name} under refused: {err:?}"));
        transaction.rollback().await.unwrap();
    }

    set_algorithms(&pool, ed25519_in(AlgorithmState::Blocked)).await;
    let ids = SequentialIds::with_seed(62);
    let p = request("key_p", &ids);
    let before = snapshot(&pool).await;
    for kind in 0..SELF_NARROWING.len() {
        refused(
            committed(&pool, async |tx| narrow_self(tx, &p, "adm_p", kind).await).await,
            "LastSecurityAdmin",
        );
    }
    assert_eq!(snapshot(&pool).await, before);
    no_id_taken(&ids, 62);

    // `adm_first` is no one to keep: narrowing it applies.
    committed(&pool, async |tx| {
        admin::disable_role_binding(tx, &p, "rb_first", 1).await
    })
    .await
    .unwrap();
    committed(&pool, async |tx| {
        admin::revoke_operator_credential(tx, &p, "crd_first").await
    })
    .await
    .unwrap();
    committed(&pool, async |tx| {
        admin::disable_operator(tx, &p, "adm_first").await
    })
    .await
    .unwrap();
    assert_eq!(active_security_admins(&pool).await, 1);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The same ruling: when no `security_admin` is usable already (every one
/// on a blocked key, as a policy blocked at start may leave it), a
/// narrowing write removes no usable one, so the check passes: an unrelated
/// write (an instance `auditor`'s disable) and the last active, unusable
/// `security_admin`'s own binding disable both apply. Through the library
/// only: the admin API refuses a requester on a blocked key with 401.
/// Before the ruling the second was `LastSecurityAdmin`.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn a_narrowing_write_with_no_usable_security_admin_left_is_not_refused() {
    let (db, pool) = bootstrapped().await;
    inactive_operators(&pool).await;
    set_algorithms(&pool, ed25519_in(AlgorithmState::Blocked)).await;
    assert_eq!(active_security_admins(&pool).await, 1);
    let ids = SequentialIds::with_seed(63);
    let first = request(KEY_FIRST, &ids);
    committed(&pool, async |tx| {
        admin::disable_operator(tx, &first, "adm_aud_i").await
    })
    .await
    .unwrap();
    committed(&pool, async |tx| {
        admin::disable_role_binding(tx, &first, "rb_first", 1).await
    })
    .await
    .unwrap();
    assert_eq!(active_security_admins(&pool).await, 0);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The check locks the usable `security_admin` it counts on, not one on a
/// blocked key: with `ed25519` blocked and two `p256` `security_admin`s,
/// `adm_pa`'s disable of its own binding, open, holds `adm_pb`'s rows (not
/// `adm_first`'s, first by ID but blocked) `FOR SHARE`, so a write to
/// `adm_pb`'s binding waits (here: a probe's lock timeout) while
/// `adm_first`'s is free; once `adm_pa` commits, `adm_pb`'s disable of its
/// own binding is `LastSecurityAdmin`, and one usable `security_admin` is
/// left.
#[tokio::test]
#[ignore = "needs SKYOAUTH_IT_DATABASE_URL"]
async fn the_last_admin_check_locks_a_security_admin_whose_key_is_not_blocked() {
    let (db, pool) = bootstrapped().await;
    p256_security_admin(&pool, "adm_pa", "key_pa").await;
    p256_security_admin(&pool, "adm_pb", "key_pb").await;
    set_algorithms(&pool, ed25519_in(AlgorithmState::Blocked)).await;
    let ids = SequentialIds::with_seed(64);
    let mut tx1 = pool.begin().await.unwrap();
    admin::disable_role_binding(&mut tx1, &request("key_pa", &ids), "rb_adm_pa_0", 1)
        .await
        .unwrap();
    // Probes of the rows the open check holds: `adm_pb`'s binding is
    // locked (a `FOR UPDATE` times out), `adm_first`'s is not.
    for (binding, locked) in [("rb_adm_pb_0", true), ("rb_first", false)] {
        let mut probe = pool.begin().await.unwrap();
        sqlx::query("SET LOCAL lock_timeout = '200ms'")
            .execute(&mut *probe)
            .await
            .unwrap();
        let result = sqlx::query("SELECT FROM admin_role_binding WHERE id = $1 FOR UPDATE")
            .bind(binding)
            .execute(&mut *probe)
            .await;
        match (locked, result) {
            (true, Err(err)) => assert!(format!("{err:?}").contains("55P03"), "{err:?}"),
            (false, Ok(_)) => {}
            (_, other) => panic!("{binding}: {other:?}"),
        }
        probe.rollback().await.unwrap();
    }
    let pb = request("key_pb", &ids);
    tx1.commit().await.unwrap();
    refused(
        committed(&pool, async |tx| {
            admin::disable_role_binding(tx, &pb, "rb_adm_pb_0", 1).await
        })
        .await,
        "LastSecurityAdmin",
    );
    let usable: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM admin_role_binding \
         WHERE role = 'security_admin' AND status = 'enabled' AND admin_id LIKE 'adm_p%'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(usable, 1);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}
