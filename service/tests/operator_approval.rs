//! The operator kinds of the second-approver flow (S5c) on a real
//! database: `operator_enroll`, `operator_credential_add`,
//! `operator_role_binding_create` and `operator_role_binding_enable`, the
//! pending forms of the four gated writes of
//! `skyoauth_service::admin::operator`. Covered: the plan each request
//! stores (its generated IDs, the public key, never anything else) and its
//! digest; the approval by another instance `security_admin` that applies
//! exactly the plan, with its events; the refused approvers (the requester
//! itself, an instance `auditor`, a tenant `trust_admin`, an unknown key)
//! and the requester that lost its role; cancel and reject; a consumed and
//! a revoked operation; a refused write that leaves the operation pending
//! (D14) with the direct write's error; a plan the direct write refuses,
//! 409 `not_approvable` through the approve route's mapping; the scope and
//! revision checks of a pending request; the tenant of a tenant binding
//! read again at the approval, with no oracle for a refused approver; a
//! plan written past its guard; the narrowing writes, never pending, and
//! the last instance `security_admin`; and the runtime role.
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
    fmt::Debug,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use common::TestDb;
use ed25519_dalek::SigningKey;
use log_capture::{Captured, warn};
use serde_json::{Value, json};
use skyoauth_service::{
    admin::{self, AdminRequest, AdminWriteError, OperatorKey, RoleBindingCreate},
    admin_http::{AdminHttpError, from_admin_write, from_approval},
    algorithm_policy::{AlgorithmPolicy, AlgorithmState, PolicyKey},
    identity::canonical_public_identity,
    ids::{IdGenerator, IdKind, test_support::SequentialIds},
    jwk::{Algorithm, DEFAULT_ALLOWED_ALGORITHMS},
    operation::{
        Applied, ApprovalEcho, ApprovalError, ApprovalIds, ApprovalScope, Clock, DigestEnvelope,
        Gated, OperationKind, PendingOperation, PreparedApproval, RevokeIds, approve_operation,
        approve_operation_with_flagged_event, cancel_operation, prepare_approval, reject_operation,
    },
    persistence::{
        self, PgPool,
        registry::{
            self, AdminRole, AdministrativeOperation, AuditActor, BootstrapRequest, ChainVerdict,
            JsonObject, NewAdminCredential, NewAdminIdentity, NewAdminRoleBinding,
            NewAdministrativeOperation, NewAuditEvent, NewTenant, Status, TenantPatch,
            bootstrap_instance, lock_administrative_operation,
            test_support::{append_audit_event, insert_administrative_operation},
            verify_audit_chain,
        },
    },
};
use sqlx::{AssertSqlSafe, Connection, PgConnection, Postgres, Transaction, types::Json};
use tokio::task::JoinHandle;

const INSTANCE_ID: &str = "019a9f3c-5b2e-7c41-9d8e-0123456789ab";
const T0: u64 = 1_790_000_000_123_456;
/// [`skyoauth_service::operation::PENDING_OPERATION_TTL`] in microseconds.
const DAY: u64 = 86_400_000_000;
const INSTANCE: ApprovalScope<'static> = ApprovalScope::Instance;
const SEC: AdminRole = AdminRole::SecurityAdmin;
const AUD: AdminRole = AdminRole::Auditor;
const ALLOWED: &[Algorithm] = DEFAULT_ALLOWED_ALGORITHMS;

/// The bootstrap operator `adm_first`, an instance `security_admin`.
const KEY_FIRST: &str = "spki-sha256:first";
/// The requester `adm_sec`, an instance `security_admin`.
const KEY_SEC: &str = "key_sec";
/// The approver `adm_sec2`, an instance `security_admin`.
const KEY_SEC2: &str = "key_sec2";
/// `adm_aud`, an instance `auditor`.
const KEY_AUD: &str = "key_aud";
/// `adm_trust`, the `trust_admin` of `ten_a`.
const KEY_TRUST: &str = "key_trust";
const KEY_UNKNOWN: &str = "key_unknown";

/// The trust anchor of the credentials the writes register: no event may
/// contain it.
const ANCHOR: &str = "deployment/enrolled-anchor-marker";

/// The DER prefix of an Ed25519 `SubjectPublicKeyInfo` (RFC 8410).
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// `micros` after `T0`, with sub-microsecond digits, so a write truncates
/// it.
fn at(micros: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_micros(T0 + micros) + Duration::from_nanos(789)
}

/// [`at`] as stored: truncated to the microsecond.
fn stored(micros: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_micros(T0 + micros)
}

fn micros(micros: u64) -> i64 {
    i64::try_from(T0 + micros).unwrap()
}

fn object(value: Value) -> JsonObject {
    match value {
        Value::Object(map) => map,
        other => panic!("not an object: {other}"),
    }
}

/// The DER `SubjectPublicKeyInfo` of the Ed25519 key of the seed `n`.
fn spki(n: u8) -> Vec<u8> {
    let mut der = ED25519_SPKI_PREFIX.to_vec();
    der.extend_from_slice(&SigningKey::from_bytes(&[n; 32]).verifying_key().to_bytes());
    der
}

fn identity_of(n: u8) -> String {
    canonical_public_identity(&spki(n)).unwrap()
}

fn key(n: u8) -> OperatorKey {
    OperatorKey {
        public_key_der: spki(n),
        trust_anchor_ref: ANCHOR.into(),
    }
}

/// Unpadded base64url (RFC 4648 section 5), the form a plan stores the key
/// in, written out here so the test does not share the encoder it checks.
fn base64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut text = String::new();
    for chunk in bytes.chunks(3) {
        let mut block = [0u8; 3];
        block[..chunk.len()].copy_from_slice(chunk);
        let bits = u32::from(block[0]) << 16 | u32::from(block[1]) << 8 | u32::from(block[2]);
        for index in 0..=chunk.len() {
            let sextet = (bits >> (18 - 6 * index)) & 0x3f;
            text.push(char::from(ALPHABET[sextet as usize]));
        }
    }
    text
}

/// A clock that always answers the same time.
struct Fixed(SystemTime);

impl Clock for Fixed {
    fn now(&self) -> SystemTime {
        self.0
    }
}

async fn migrated() -> (TestDb, PgPool) {
    let db = TestDb::create().await;
    let pool = db.pool().await;
    persistence::migrate(&pool).await.unwrap();
    (db, pool)
}

/// The operator `admin`, enabled, with the credential `crd_<admin>` of
/// `key` and the enabled binding `rb_<admin>_<index>` per entry of
/// `bindings`.
async fn operator(pool: &PgPool, admin: &str, key: &str, bindings: &[(AdminRole, Option<&str>)]) {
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
    for (index, &binding) in bindings.iter().enumerate() {
        role_binding(pool, &format!("rb_{admin}_{index}"), admin, binding, true).await;
    }
}

async fn role_binding(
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

async fn set_tenant_status(pool: &PgPool, id: &str, status: Status) {
    let revision = registry::get_tenant(pool, id).await.unwrap().revision;
    let patch = TenantPatch {
        name: None,
        status: Some(status),
    };
    registry::test_support::update_tenant(pool, id, revision, &patch)
        .await
        .unwrap();
}

/// Sets `widening_second_approver` as an operator write would, the
/// revision advancing by 1.
async fn set_gate(pool: &PgPool, on: bool) {
    sqlx::query(
        "UPDATE instance_security_policy SET widening_second_approver = $1, \
         revision = revision + 1",
    )
    .bind(on)
    .execute(pool)
    .await
    .unwrap();
}

/// A bootstrapped instance (`adm_first`, [`KEY_FIRST`], `rb_first`), the
/// tenants `ten_a` and `ten_b`, and these operators, each with a
/// credential `crd_<admin>`:
///
/// - `adm_sec` ([`KEY_SEC`]) and `adm_sec2` ([`KEY_SEC2`]), instance
///   `security_admin` (`rb_adm_sec_0`, `rb_adm_sec2_0`): the requester and
///   the approver;
/// - `adm_aud` ([`KEY_AUD`]), instance `auditor`;
/// - `adm_trust` ([`KEY_TRUST`]), `trust_admin` of `ten_a`;
/// - `adm_target` (`key_target`), the writes' target: the enabled `auditor`
///   binding of `ten_a` `rb_adm_target_0`, the disabled instance `auditor`
///   binding `rb_target_off` and the disabled `client_admin` binding of
///   `ten_a` `rb_target_ten`.
///
/// The gate is on: every gated write is pending.
async fn seeded() -> (TestDb, PgPool) {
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
    for id in ["ten_a", "ten_b"] {
        registry::test_support::create_tenant(
            &pool,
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
    operator(&pool, "adm_sec", KEY_SEC, &[(SEC, None)]).await;
    operator(&pool, "adm_sec2", KEY_SEC2, &[(SEC, None)]).await;
    operator(&pool, "adm_aud", KEY_AUD, &[(AUD, None)]).await;
    let trust = (AdminRole::TrustAdmin, Some("ten_a"));
    operator(&pool, "adm_trust", KEY_TRUST, &[trust]).await;
    operator(&pool, "adm_target", "key_target", &[(AUD, Some("ten_a"))]).await;
    role_binding(&pool, "rb_target_off", "adm_target", (AUD, None), false).await;
    let client = (AdminRole::ClientAdmin, Some("ten_a"));
    role_binding(&pool, "rb_target_ten", "adm_target", client, false).await;
    set_gate(&pool, true).await;
    (db, pool)
}

#[track_caller]
fn refused<T: Debug, E: Debug>(result: Result<T, E>, expected: &str) {
    match result {
        Ok(value) => panic!("expected {expected}, got Ok({value:?})"),
        Err(err) => assert_eq!(format!("{err:?}"), expected),
    }
}

/// A gated write and its input.
#[derive(Debug, Clone, Copy)]
enum Write {
    /// [`key`]`(n)`.
    Enroll(u8),
    /// [`key`]`(n)` for `adm_target`.
    AddCredential(u8),
    /// A binding of `adm_target`.
    CreateBinding(AdminRole, Option<&'static str>),
    /// The binding, at its current revision.
    EnableBinding(&'static str),
}

impl Write {
    fn kind(self) -> OperationKind {
        match self {
            Self::Enroll(_) => OperationKind::OperatorEnroll,
            Self::AddCredential(_) => OperationKind::OperatorCredentialAdd,
            Self::CreateBinding(..) => OperationKind::OperatorRoleBindingCreate,
            Self::EnableBinding(_) => OperationKind::OperatorRoleBindingEnable,
        }
    }
}

async fn binding_revision(pool: &PgPool, id: &str) -> i64 {
    registry::get_admin_role_binding(pool, id)
        .await
        .unwrap()
        .revision
}

/// `write` by `presented`, acknowledged, at `at(5)`, in a transaction
/// committed either way; what applied is left out.
async fn submit(
    pool: &PgPool,
    ids: &dyn IdGenerator,
    presented: &str,
    write: Write,
) -> Result<Gated<()>, AdminWriteError> {
    let expected = match write {
        Write::EnableBinding(id) => binding_revision(pool, id).await,
        _ => 0,
    };
    let request = AdminRequest {
        public_identity: presented,
        ids,
        now: at(5),
    };
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut transaction;
    let result = match write {
        Write::Enroll(n) => admin::enroll_operator(tx, &request, &key(n), true)
            .await
            .map(drop_applied),
        Write::AddCredential(n) => {
            admin::add_operator_credential(tx, &request, "adm_target", &key(n), true)
                .await
                .map(drop_applied)
        }
        Write::CreateBinding(role, tenant_id) => {
            let new = RoleBindingCreate {
                admin_id: "adm_target".into(),
                role,
                tenant_id: tenant_id.map(Into::into),
            };
            admin::create_role_binding(tx, &request, &new, true)
                .await
                .map(drop_applied)
        }
        Write::EnableBinding(id) => admin::enable_role_binding(tx, &request, id, expected, true)
            .await
            .map(drop_applied),
    };
    transaction.commit().await.unwrap();
    result
}

fn drop_applied<T>(gated: Gated<T>) -> Gated<()> {
    match gated {
        Gated::Applied(_) => Gated::Applied(()),
        Gated::Pending(pending) => Gated::Pending(pending),
    }
}

/// [`submit`], which must be pending, by [`KEY_SEC`].
async fn pending(pool: &PgPool, ids: &dyn IdGenerator, write: Write) -> PendingOperation {
    match submit(pool, ids, KEY_SEC, write).await {
        Ok(Gated::Pending(pending)) => {
            assert_eq!(pending.kind, write.kind());
            pending
        }
        other => panic!("{write:?} not pending: {other:?}"),
    }
}

fn echo(pending: &PendingOperation) -> ApprovalEcho {
    ApprovalEcho {
        request_digest: pending.request_digest,
        expected_revision: pending.expected_revision,
    }
}

/// [`prepare_approval`] on the instance path at `at(6)`.
async fn prepare(pool: &PgPool, key: &str, op: &str) -> Result<PreparedApproval, ApprovalError> {
    prepare_approval(pool, key, INSTANCE, op, ALLOWED, at(6)).await
}

/// The IDs of `key`'s approval of `op`: `appr_<op>_<key>`,
/// `evt_appr_<op>_<key>` and `evt_write_<op>_<key>`.
fn approval_ids(op: &str, key: &str) -> (String, String, String) {
    (
        format!("appr_{op}_{key}"),
        format!("evt_appr_{op}_{key}"),
        format!("evt_write_{op}_{key}"),
    )
}

async fn approve_in(
    transaction: &mut Transaction<'_, Postgres>,
    key: &str,
    prepared: &PreparedApproval,
    echo: &ApprovalEcho,
    now: u64,
) -> Result<Applied, ApprovalError> {
    let (approve_operation_id, approve_event_id, write_event_id) =
        approval_ids(prepared.operation_id(), key);
    approve_operation(
        transaction,
        key,
        INSTANCE,
        prepared,
        echo,
        &ApprovalIds {
            approve_operation_id: &approve_operation_id,
            approve_event_id: &approve_event_id,
            write_event_id: &write_event_id,
        },
        &Fixed(at(now)),
    )
    .await
}

/// [`approve_in`] at `at(now)`, in a transaction committed either way.
async fn approve(
    pool: &PgPool,
    key: &str,
    prepared: &PreparedApproval,
    echo: &ApprovalEcho,
    now: u64,
) -> Result<Applied, ApprovalError> {
    let mut transaction = pool.begin().await.unwrap();
    let result = approve_in(&mut transaction, key, prepared, echo, now).await;
    transaction.commit().await.unwrap();
    result
}

/// Prepares and approves `pending` by `key` at `at(10)`.
async fn prepare_and_approve(
    pool: &PgPool,
    key: &str,
    pending: &PendingOperation,
) -> Result<Applied, ApprovalError> {
    let prepared = prepare(pool, key, &pending.id).await?;
    approve(pool, key, &prepared, &echo(pending), 10).await
}

/// A cancel (`cancel`) or a reject of `op` by `key` at `at(7)`, committed
/// either way.
async fn revoke(pool: &PgPool, cancel: bool, key: &str, op: &str) -> Result<(), ApprovalError> {
    let name = if cancel { "cancel" } else { "reject" };
    let revoking_operation_id = format!("{name}_{op}_{key}");
    let event_id = format!("evt_{name}_{op}_{key}");
    let ids = RevokeIds {
        revoking_operation_id: &revoking_operation_id,
        event_id: &event_id,
    };
    let mut transaction = pool.begin().await.unwrap();
    let result = if cancel {
        cancel_operation(&mut transaction, key, INSTANCE, op, &ids, at(7)).await
    } else {
        reject_operation(&mut transaction, key, INSTANCE, op, &ids, at(7)).await
    };
    transaction.commit().await.unwrap();
    result
}

/// The operation `id`, read under its lock in a transaction rolled back.
async fn operation(pool: &PgPool, id: &str) -> AdministrativeOperation {
    let mut transaction = pool.begin().await.unwrap();
    let row = lock_administrative_operation(&mut transaction, id)
        .await
        .unwrap()
        .unwrap_or_else(|| panic!("no operation {id}"));
    transaction.rollback().await.unwrap();
    row
}

/// An audit event as stored: ID, tenant, actor, action, object, revisions,
/// outcome and microseconds since the epoch.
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

/// An instance event (no tenant) of the operator `actor`.
fn event(
    id: &str,
    actor: &str,
    action: &str,
    object_id: &str,
    revisions: (Option<i64>, Option<i64>),
    outcome: &str,
    at: u64,
) -> Event {
    (
        id.into(),
        None,
        AuditActor::Operator(actor.into()).canonical_json(),
        action.into(),
        object_id.into(),
        revisions.0,
        revisions.1,
        outcome.into(),
        micros(at),
    )
}

/// The events after the bootstrap event, in sequence order.
async fn events(pool: &PgPool) -> Vec<Event> {
    sqlx::query_as(
        "SELECT id, tenant_id, actor, action, object_id, previous_revision, new_revision, \
         outcome, (extract(epoch FROM timestamp) * 1000000)::bigint \
         FROM audit_event WHERE id <> 'aud_bootstrap' ORDER BY sequence",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

/// The events of `pending`'s request and approval by `key`: the
/// operation's create at `at(5)`, then the approve at `at(10)`.
fn request_and_approve(pending: &PendingOperation, create_event: &str, key: &str) -> Vec<Event> {
    let (_, approve_event_id, _) = approval_ids(&pending.id, key);
    let approver = match key {
        KEY_SEC2 => "adm_sec2",
        KEY_FIRST => "adm_first",
        other => panic!("no approver for {other}"),
    };
    vec![
        event(
            create_event,
            "adm_sec",
            "administrative_operation.create",
            &pending.id,
            (None, Some(1)),
            "success",
            5,
        ),
        event(
            &approve_event_id,
            approver,
            "administrative_operation.approve",
            &pending.id,
            (Some(1), Some(2)),
            "success",
            10,
        ),
    ]
}

async fn assert_chain_intact(pool: &PgPool) {
    let mut connection = pool.acquire().await.unwrap();
    assert!(matches!(
        verify_audit_chain(&mut connection).await.unwrap(),
        ChainVerdict::Intact { .. }
    ));
}

/// Every row an operator write or an operation call may write, as text.
async fn snapshot(pool: &PgPool) -> Vec<String> {
    let mut rows = Vec::new();
    for table in [
        "instance_security_policy",
        "administrative_operation",
        "audit_event",
        "audit_chain_head",
        "admin_identity",
        "admin_credential",
        "admin_role_binding",
        "tenant",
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

/// The operator rows only.
async fn operator_rows(pool: &PgPool) -> Vec<String> {
    snapshot(pool)
        .await
        .into_iter()
        .filter(|row| row.starts_with("admin_"))
        .collect()
}

/// Asserts that `op` is still pending: open, unconsumed, at revision 1.
async fn assert_pending(pool: &PgPool, op: &str) {
    let row = operation(pool, op).await;
    assert_eq!(
        (
            row.outcome.as_str(),
            row.consumed_at,
            row.revoked_at,
            row.revision
        ),
        ("pending", None, None, 1),
        "{op}"
    );
}

/// The ID the `n`th call of a fresh generator gives for `kind`.
fn nth_id(kind: IdKind, n: usize) -> String {
    let ids = SequentialIds::new();
    let mut id = String::new();
    for _ in 0..n {
        id = ids.new_id(kind).unwrap();
    }
    id
}

/// Writes `plan` over the stored plan of the operation `id`, past the
/// immutability guard, and leaves its digest as it was (as
/// `operation_approval.rs` does).
async fn rewrite_plan(pool: &PgPool, id: &str, plan: Value) {
    let mut transaction = pool.begin().await.unwrap();
    for statement in [
        "ALTER TABLE administrative_operation DISABLE TRIGGER administrative_operation_immutable",
        "UPDATE administrative_operation SET immutable_plan = $2, revision = revision + 1 \
         WHERE id = $1",
        "ALTER TABLE administrative_operation \
         ENABLE ALWAYS TRIGGER administrative_operation_immutable",
    ] {
        let query = sqlx::query(statement);
        let query = if statement.starts_with("UPDATE") {
            query.bind(id).bind(Json(plan.clone()))
        } else {
            query
        };
        query.execute(&mut *transaction).await.unwrap();
    }
    transaction.commit().await.unwrap();
}

/// Inserts a pending `kind` operation `id` of `adm_sec` with `plan` and
/// its own digest, requested at `at(5)`, with its create event; returns
/// the echo an approver of it sends.
async fn insert_raw(pool: &PgPool, id: &str, kind: &str, plan: JsonObject) -> ApprovalEcho {
    let digest = DigestEnvelope {
        id,
        tenant_id: None,
        actor_id: "adm_sec",
        kind,
        expected_revision: 0,
        expires_at_us: micros(5 + DAY),
        plan: &plan,
    }
    .digest()
    .unwrap();
    let new = NewAdministrativeOperation {
        id: id.into(),
        tenant_id: None,
        actor_id: "adm_sec".into(),
        kind: kind.into(),
        request_digest: digest.as_bytes().to_vec(),
        expected_revision: 0,
        immutable_plan: plan,
        expires_at: Some(stored(5 + DAY)),
        approves_operation_id: None,
        outcome: "pending".into(),
        audit_id: format!("evt_{id}"),
    };
    let mut transaction = pool.begin().await.unwrap();
    append_audit_event(
        &mut transaction,
        &NewAuditEvent {
            id: new.audit_id.clone(),
            tenant_id: None,
            timestamp: at(5),
            actor: AuditActor::Operator("adm_sec".into()),
            action: "administrative_operation.create".into(),
            object_id: id.into(),
            previous_revision: None,
            new_revision: Some(1),
            outcome: "success".into(),
        },
    )
    .await
    .unwrap();
    insert_administrative_operation(&mut transaction, &new)
        .await
        .unwrap();
    transaction.commit().await.unwrap();
    ApprovalEcho {
        request_digest: digest,
        expected_revision: 0,
    }
}

/// The enrollment plan of [`key`]`(1)` with the first IDs of a fresh
/// generator.
fn enroll_plan() -> JsonObject {
    object(json!({
        "requester_credential_id": "crd_adm_sec",
        "admin_id": nth_id(IdKind::AdminIdentity, 1),
        "credential_id": nth_id(IdKind::AdminCredential, 1),
        "credential_event_id": nth_id(IdKind::AuditEvent, 1),
        "public_key_der": base64url(&spki(1)),
        "trust_anchor_ref": ANCHOR,
        "created_at_us": micros(5),
    }))
}

/// A pending enrollment is an instance operation of `adm_sec` whose plan
/// holds its IDs, the public key, the anchor and the request's time, and
/// nothing is written but the operation and its event; another instance
/// `security_admin` approves it, which writes exactly the plan: the
/// identity and the credential with the plan's IDs, the identity's event
/// with the approval's `write_event_id` and the credential's with the
/// plan's, both of the requester, outcome `success`, at the approval's
/// time. A second approval finds it consumed.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_enrollment_is_pending_until_another_security_admin_applies_its_plan() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::new();
    let operators = operator_rows(&pool).await;
    let pending = pending(&pool, &ids, Write::Enroll(1)).await;
    // The plan's three IDs, then the operation's, then its event's.
    let op_id = nth_id(IdKind::AdministrativeOperation, 1);
    let create_event = nth_id(IdKind::AuditEvent, 2);
    assert_eq!(pending.id, op_id);
    assert_eq!(pending.expected_revision, 0);
    assert_eq!(pending.expires_at, stored(5 + DAY));
    let row = operation(&pool, &op_id).await;
    let plan = enroll_plan();
    assert_eq!(row.immutable_plan, plan);
    assert_eq!(
        (
            row.tenant_id.as_deref(),
            row.actor_id.as_str(),
            row.kind.as_str(),
            row.outcome.as_str(),
            row.audit_id.as_str(),
        ),
        (
            None,
            "adm_sec",
            "operator_enroll",
            "pending",
            create_event.as_str()
        )
    );
    let digest = DigestEnvelope {
        id: &op_id,
        tenant_id: None,
        actor_id: "adm_sec",
        kind: "operator_enroll",
        expected_revision: 0,
        expires_at_us: micros(5 + DAY),
        plan: &plan,
    }
    .digest()
    .unwrap();
    assert_eq!(pending.request_digest, digest);
    assert_eq!(row.request_digest, digest.as_bytes());
    assert_eq!(operator_rows(&pool).await, operators);

    let applied = prepare_and_approve(&pool, KEY_SEC2, &pending).await;
    let Ok(Applied::OperatorEnrolled {
        identity,
        credential,
    }) = applied
    else {
        panic!("not an enrollment: {applied:?}");
    };
    let admin_id = nth_id(IdKind::AdminIdentity, 1);
    let credential_id = nth_id(IdKind::AdminCredential, 1);
    assert_eq!(
        (identity.id.as_str(), identity.status, identity.created_at),
        (admin_id.as_str(), Status::Enabled, stored(5))
    );
    assert_eq!(
        (
            credential.id.as_str(),
            credential.admin_id.as_str(),
            credential.public_identity.clone(),
            credential.trust_anchor_ref.as_str(),
            credential.status,
            credential.revoked_at,
        ),
        (
            credential_id.as_str(),
            admin_id.as_str(),
            identity_of(1),
            ANCHOR,
            Status::Enabled,
            None
        )
    );
    assert_eq!(
        registry::get_admin_identity(&pool, &admin_id)
            .await
            .unwrap(),
        identity
    );
    assert_eq!(
        registry::get_admin_credential(&pool, &credential_id)
            .await
            .unwrap(),
        credential
    );
    // Nothing else: the new operator holds no role.
    let mut written = operator_rows(&pool).await;
    written.retain(|row| !operators.contains(row));
    assert_eq!(written.len(), 2, "{written:?}");

    let (approve_id, _, write_event_id) = approval_ids(&op_id, KEY_SEC2);
    let mut expected = request_and_approve(&pending, &create_event, KEY_SEC2);
    expected.push(event(
        &write_event_id,
        "adm_sec",
        "admin_identity.create",
        &admin_id,
        (None, None),
        "success",
        10,
    ));
    expected.push(event(
        &nth_id(IdKind::AuditEvent, 1),
        "adm_sec",
        "admin_credential.create",
        &credential_id,
        (None, None),
        "success",
        10,
    ));
    assert_eq!(events(&pool).await, expected);
    let row = operation(&pool, &op_id).await;
    assert_eq!(
        (row.outcome.as_str(), row.consumed_at, row.revision),
        ("applied", Some(stored(10)), 2)
    );
    let approval = operation(&pool, &approve_id).await;
    assert_eq!(
        (
            approval.kind.as_str(),
            approval.actor_id.as_str(),
            approval.approves_operation_id.as_deref(),
            approval.tenant_id,
        ),
        ("approve", "adm_sec2", Some(op_id.as_str()), None)
    );
    // No event holds the key or the anchor.
    let texts: Vec<String> = sqlx::query_scalar("SELECT to_jsonb(e)::text FROM audit_event AS e")
        .fetch_all(&pool)
        .await
        .unwrap();
    for text in texts {
        assert!(!text.contains(ANCHOR), "{text}");
        assert!(!text.contains(&base64url(&spki(1))), "{text}");
        assert!(!text.contains(&identity_of(1)), "{text}");
    }

    // Applied once.
    let before = snapshot(&pool).await;
    refused(
        prepare_and_approve(&pool, KEY_FIRST, &pending).await,
        "NotApprovable(Consumed)",
    );
    assert_eq!(snapshot(&pool).await, before);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// A rotation, a tenant and an instance binding create, and the re-enable
/// of a tenant and an instance binding: each pending with its plan, each
/// applied by the approval exactly as planned, with the requester's
/// domain event under the approval's `write_event_id`.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_rotation_and_the_binding_writes_apply_their_plans() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::new();
    let operators = operator_rows(&pool).await;
    let off_revision = binding_revision(&pool, "rb_target_off").await;
    let ten_revision = binding_revision(&pool, "rb_target_ten").await;
    let client = AdminRole::ClientAdmin;
    let writes = [
        (
            Write::AddCredential(2),
            json!({
                "requester_credential_id": "crd_adm_sec",
                "admin_id": "adm_target",
                "credential_id": nth_id(IdKind::AdminCredential, 1),
                "public_key_der": base64url(&spki(2)),
                "trust_anchor_ref": ANCHOR,
            }),
            0,
        ),
        (
            Write::CreateBinding(client, Some("ten_b")),
            json!({
                "requester_credential_id": "crd_adm_sec",
                "binding_id": nth_id(IdKind::AdminRoleBinding, 1),
                "admin_id": "adm_target",
                "role": "client_admin",
                "tenant_id": "ten_b",
            }),
            0,
        ),
        (
            Write::CreateBinding(SEC, None),
            json!({
                "requester_credential_id": "crd_adm_sec",
                "binding_id": nth_id(IdKind::AdminRoleBinding, 2),
                "admin_id": "adm_target",
                "role": "security_admin",
                "tenant_id": null,
            }),
            0,
        ),
        (
            Write::EnableBinding("rb_target_ten"),
            json!({
                "requester_credential_id": "crd_adm_sec",
                "binding_id": "rb_target_ten",
                "admin_id": "adm_target",
                "role": "client_admin",
                "tenant_id": "ten_a",
            }),
            ten_revision,
        ),
        (
            Write::EnableBinding("rb_target_off"),
            json!({
                "requester_credential_id": "crd_adm_sec",
                "binding_id": "rb_target_off",
                "admin_id": "adm_target",
                "role": "auditor",
                "tenant_id": null,
            }),
            off_revision,
        ),
    ];
    let mut operations = Vec::new();
    for (index, (write, plan, expected_revision)) in writes.iter().enumerate() {
        let pending = pending(&pool, &ids, *write).await;
        assert_eq!(
            pending.id,
            nth_id(IdKind::AdministrativeOperation, index + 1)
        );
        assert_eq!(pending.expected_revision, *expected_revision);
        let row = operation(&pool, &pending.id).await;
        assert_eq!(Value::Object(row.immutable_plan), *plan, "{write:?}");
        assert_eq!(
            (row.tenant_id, row.kind.as_str()),
            (None, write.kind().as_str())
        );
        operations.push((pending, nth_id(IdKind::AuditEvent, index + 1)));
    }
    assert_eq!(operator_rows(&pool).await, operators);

    let mut expected_events = events(&pool).await;
    for ((write, plan, expected_revision), (pending, _)) in writes.iter().zip(&operations) {
        let applied = prepare_and_approve(&pool, KEY_SEC2, pending).await;
        let (_, approve_event_id, write_event_id) = approval_ids(&pending.id, KEY_SEC2);
        let (action, object_id, revisions) = match (write, applied) {
            (Write::AddCredential(_), Ok(Applied::OperatorCredential(row))) => {
                assert_eq!(
                    (
                        row.id.as_str(),
                        row.admin_id.as_str(),
                        row.public_identity.clone(),
                        row.trust_anchor_ref.as_str(),
                        row.status,
                        row.revoked_at,
                    ),
                    (
                        plan["credential_id"].as_str().unwrap(),
                        "adm_target",
                        identity_of(2),
                        ANCHOR,
                        Status::Enabled,
                        None
                    )
                );
                let stored = registry::get_admin_credential(&pool, &row.id)
                    .await
                    .unwrap();
                assert_eq!(stored, row);
                ("admin_credential.create", row.id, (None, None))
            }
            (Write::CreateBinding(..), Ok(Applied::OperatorRoleBinding(row))) => {
                assert_eq!(
                    (
                        row.id.as_str(),
                        row.admin_id.as_str(),
                        row.role.as_str(),
                        row.tenant_id.as_deref(),
                        row.status,
                        row.revision,
                    ),
                    (
                        plan["binding_id"].as_str().unwrap(),
                        "adm_target",
                        plan["role"].as_str().unwrap(),
                        plan["tenant_id"].as_str(),
                        Status::Enabled,
                        1
                    )
                );
                assert_eq!(
                    registry::get_admin_role_binding(&pool, &row.id)
                        .await
                        .unwrap(),
                    row
                );
                ("admin_role_binding.create", row.id, (None, Some(1)))
            }
            (Write::EnableBinding(id), Ok(Applied::OperatorRoleBinding(row))) => {
                assert_eq!(
                    (row.id.as_str(), row.status, row.revision),
                    (*id, Status::Enabled, expected_revision + 1)
                );
                assert_eq!(
                    registry::get_admin_role_binding(&pool, id).await.unwrap(),
                    row
                );
                (
                    "admin_role_binding.enable",
                    row.id,
                    (Some(*expected_revision), Some(expected_revision + 1)),
                )
            }
            (write, other) => panic!("{write:?}: {other:?}"),
        };
        expected_events.push(event(
            &approve_event_id,
            "adm_sec2",
            "administrative_operation.approve",
            &pending.id,
            (Some(1), Some(2)),
            "success",
            10,
        ));
        expected_events.push(event(
            &write_event_id,
            "adm_sec",
            action,
            &object_id,
            revisions,
            "success",
            10,
        ));
        assert_eq!(operation(&pool, &pending.id).await.outcome, "applied");
    }
    assert_eq!(events(&pool).await, expected_events);
    // The approved instance `security_admin` binding counts: adm_target is
    // one now.
    let disabled = AdminRequest {
        public_identity: "key_target",
        ids: &ids,
        now: at(20),
    };
    let mut transaction = pool.begin().await.unwrap();
    admin::disable_role_binding(&mut transaction, &disabled, "rb_adm_target_0", 1)
        .await
        .unwrap();
    transaction.rollback().await.unwrap();
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// Only another enabled instance `security_admin` approves: the requester
/// itself is `SelfApproval`; an instance `auditor`, a tenant `trust_admin`
/// and an unknown key are `Unauthorized`; a wrong echo is `EchoMismatch`;
/// each writes nothing and leaves the operation pending. A requester that
/// lost its role since is `RequesterNotAuthorized`.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_approver_is_another_instance_security_admin() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::new();
    let writes = [
        Write::Enroll(1),
        Write::AddCredential(2),
        Write::CreateBinding(AdminRole::TrustAdmin, Some("ten_a")),
        Write::EnableBinding("rb_target_off"),
    ];
    let mut operations = Vec::new();
    for write in writes {
        operations.push(pending(&pool, &ids, write).await);
    }
    let before = snapshot(&pool).await;
    for pending in &operations {
        // The preparation authorizes the approver first.
        for (key, expected) in [
            (KEY_SEC, "SelfApproval"),
            (KEY_AUD, "Unauthorized"),
            (KEY_TRUST, "Unauthorized"),
            (KEY_UNKNOWN, "Unauthorized"),
        ] {
            refused(prepare(&pool, key, &pending.id).await, expected);
        }
        // The approval again, under its locks.
        let prepared = prepare(&pool, KEY_SEC2, &pending.id).await.unwrap();
        for (key, expected) in [
            (KEY_SEC, "SelfApproval"),
            (KEY_AUD, "Unauthorized"),
            (KEY_TRUST, "Unauthorized"),
            (KEY_UNKNOWN, "Unauthorized"),
        ] {
            refused(
                approve(&pool, key, &prepared, &echo(pending), 10).await,
                expected,
            );
        }
        let wrong = ApprovalEcho {
            expected_revision: pending.expected_revision + 1,
            ..echo(pending)
        };
        refused(
            approve(&pool, KEY_SEC2, &prepared, &wrong, 10).await,
            "EchoMismatch",
        );
        // A tenant path never finds an instance operation.
        refused(
            prepare_approval(
                &pool,
                KEY_TRUST,
                ApprovalScope::Tenant("ten_a"),
                &pending.id,
                ALLOWED,
                at(6),
            )
            .await,
            "Unauthorized",
        );
    }
    assert_eq!(snapshot(&pool).await, before);
    for pending in &operations {
        assert_pending(&pool, &pending.id).await;
    }

    // The requester's instance binding disabled (a narrowing write, never
    // gated): its operations are no longer approvable, and nothing else
    // changed.
    let narrowing = AdminRequest {
        public_identity: KEY_FIRST,
        ids: &ids,
        now: at(8),
    };
    let mut transaction = pool.begin().await.unwrap();
    admin::disable_role_binding(&mut transaction, &narrowing, "rb_adm_sec_0", 1)
        .await
        .unwrap();
    transaction.commit().await.unwrap();
    let before = snapshot(&pool).await;
    for pending in &operations {
        refused(
            prepare_and_approve(&pool, KEY_SEC2, pending).await,
            "RequesterNotAuthorized",
        );
        assert_pending(&pool, &pending.id).await;
    }
    assert_eq!(snapshot(&pool).await, before);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The requester cancels and another instance `security_admin` rejects;
/// neither the other way round, nor an `auditor`. A cancelled or rejected
/// operation is not approvable, and nothing of the write exists.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn cancel_is_the_requesters_and_reject_another_security_admins() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::new();
    let operators = operator_rows(&pool).await;
    let writes = [
        Write::Enroll(1),
        Write::AddCredential(2),
        Write::CreateBinding(AdminRole::TrustAdmin, Some("ten_a")),
        Write::EnableBinding("rb_target_off"),
    ];
    for (index, write) in writes.into_iter().enumerate() {
        let cancelled = pending(&pool, &ids, write).await;
        let rejected = pending(&pool, &ids, write).await;
        let before = snapshot(&pool).await;
        for key in [KEY_SEC2, KEY_AUD, KEY_TRUST] {
            refused(
                revoke(&pool, true, key, &cancelled.id).await,
                "Unauthorized",
            );
        }
        refused(
            revoke(&pool, false, KEY_SEC, &rejected.id).await,
            "SelfApproval",
        );
        for key in [KEY_AUD, KEY_TRUST] {
            refused(
                revoke(&pool, false, key, &rejected.id).await,
                "Unauthorized",
            );
        }
        assert_eq!(snapshot(&pool).await, before);

        // Prepared before, approved after.
        let prepared = prepare(&pool, KEY_SEC2, &cancelled.id).await.unwrap();
        revoke(&pool, true, KEY_SEC, &cancelled.id).await.unwrap();
        revoke(&pool, false, KEY_SEC2, &rejected.id).await.unwrap();
        assert_eq!(operation(&pool, &cancelled.id).await.outcome, "cancelled");
        assert_eq!(operation(&pool, &rejected.id).await.outcome, "rejected");
        let before = snapshot(&pool).await;
        refused(
            approve(&pool, KEY_SEC2, &prepared, &echo(&cancelled), 10).await,
            "NotApprovable(Revoked)",
        );
        refused(
            prepare_and_approve(&pool, KEY_FIRST, &rejected).await,
            "NotApprovable(Revoked)",
        );
        assert_eq!(snapshot(&pool).await, before, "{index}");
    }
    assert_eq!(operator_rows(&pool).await, operators);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// Runs `steps` with the gate off, as a single approver would.
async fn with_gate_off(pool: &PgPool, steps: impl AsyncFnOnce()) {
    set_gate(pool, false).await;
    steps().await;
    set_gate(pool, true).await;
}

/// A write the approval refuses (D14) rolls back and leaves the operation
/// pending, with the direct write's error: a key registered since the
/// request, a binding created since, a binding whose revision moved.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_refused_approval_leaves_the_operation_pending() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(1);
    let direct = SequentialIds::with_seed(2);
    let enroll = pending(&pool, &ids, Write::Enroll(1)).await;
    let add = pending(&pool, &ids, Write::AddCredential(1)).await;
    let binding = Write::CreateBinding(AdminRole::TrustAdmin, Some("ten_a"));
    let create = pending(&pool, &ids, binding).await;
    let enable = pending(&pool, &ids, Write::EnableBinding("rb_target_off")).await;
    let disable = |id: &'static str| {
        let direct = &direct;
        let pool = &pool;
        async move {
            let request = AdminRequest {
                public_identity: KEY_SEC2,
                ids: direct,
                now: at(8),
            };
            let revision = binding_revision(pool, id).await;
            let mut transaction = pool.begin().await.unwrap();
            admin::disable_role_binding(&mut transaction, &request, id, revision)
                .await
                .unwrap();
            transaction.commit().await.unwrap();
        }
    };
    with_gate_off(&pool, async || {
        // The key of both pending writes, registered for another operator.
        let applied = submit(&pool, &direct, KEY_SEC2, Write::Enroll(1)).await;
        assert!(matches!(applied, Ok(Gated::Applied(()))), "{applied:?}");
        let applied = submit(&pool, &direct, KEY_SEC2, binding).await;
        assert!(matches!(applied, Ok(Gated::Applied(()))), "{applied:?}");
        let enable = Write::EnableBinding("rb_target_off");
        let applied = submit(&pool, &direct, KEY_SEC2, enable).await;
        assert!(matches!(applied, Ok(Gated::Applied(()))), "{applied:?}");
    })
    .await;
    disable("rb_target_off").await;

    let before = snapshot(&pool).await;
    for (pending, expected) in [
        (
            &enroll,
            "Operator(Registry(AlreadyExists { constraint: \"admin_credential_public_identity_key\" }))",
        ),
        (
            &add,
            "Operator(Registry(AlreadyExists { constraint: \"admin_credential_public_identity_key\" }))",
        ),
        (
            &create,
            "Operator(Registry(AlreadyExists { constraint: \"admin_role_binding_admin_id_role_tenant_id_key\" }))",
        ),
        (&enable, "Operator(Registry(StaleRevision))"),
    ] {
        refused(
            prepare_and_approve(&pool, KEY_SEC2, pending).await,
            expected,
        );
        assert_pending(&pool, &pending.id).await;
    }
    assert_eq!(snapshot(&pool).await, before);
    // Still pending: the requester may cancel them.
    for pending in [&enroll, &add, &create, &enable] {
        revoke(&pool, true, KEY_SEC, &pending.id).await.unwrap();
    }
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The wire status and code of an error.
fn wire(err: &AdminHttpError) -> (u16, &'static str) {
    (err.status().as_u16(), err.code().as_str())
}

/// A plan the direct write refuses, inserted with its own digest (no
/// request writes one: the request runs the same checks first), is refused
/// at the approval with the direct write's error, which the approve route
/// answers 409 `not_approvable` (no retry of the approve can succeed), not
/// 500 and not the 404 of a missing operation: a key that is not a
/// `SubjectPublicKeyInfo`, a trust anchor reference of another format, an
/// operator or a binding that does not exist. Nothing is written and the
/// operation stays pending.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_plan_the_direct_write_refuses_is_not_approvable() {
    let (db, pool) = seeded().await;
    // A DER `NULL`: framed as DER, but no `SEQUENCE`.
    let not_spki = base64url(&[0x05, 0x00]);
    let with = |mut plan: JsonObject, member: &str, value: &str| {
        plan.insert(member.into(), value.into());
        plan
    };
    let add_plan = |admin_id: &str| {
        object(json!({
            "requester_credential_id": "crd_adm_sec",
            "admin_id": admin_id,
            "credential_id": "crd_new",
            "public_key_der": base64url(&spki(2)),
            "trust_anchor_ref": ANCHOR,
        }))
    };
    let binding_plan = |binding_id: &str, admin_id: &str| {
        object(json!({
            "requester_credential_id": "crd_adm_sec",
            "binding_id": binding_id,
            "admin_id": admin_id,
            "role": "auditor",
            "tenant_id": null,
        }))
    };
    let not_spki_error = "Operator(PublicKey(NotSpki))";
    let anchor_error = "Operator(InvalidTrustAnchorRef)";
    let missing = "Operator(Registry(NotFound))";
    let cases = [
        (
            "op_enroll_key",
            "operator_enroll",
            with(enroll_plan(), "public_key_der", &not_spki),
            not_spki_error,
        ),
        (
            "op_enroll_anchor",
            "operator_enroll",
            with(enroll_plan(), "trust_anchor_ref", "has a space"),
            anchor_error,
        ),
        (
            "op_add_key",
            "operator_credential_add",
            with(add_plan("adm_target"), "public_key_der", &not_spki),
            not_spki_error,
        ),
        (
            "op_add_anchor",
            "operator_credential_add",
            with(add_plan("adm_target"), "trust_anchor_ref", "has a space"),
            anchor_error,
        ),
        (
            "op_add_operator",
            "operator_credential_add",
            add_plan("adm_missing"),
            missing,
        ),
        (
            "op_create_operator",
            "operator_role_binding_create",
            binding_plan("rb_new", "adm_missing"),
            missing,
        ),
        (
            "op_enable_binding",
            "operator_role_binding_enable",
            binding_plan("rb_missing", "adm_target"),
            missing,
        ),
    ];
    let mut echoes = Vec::new();
    for (id, kind, plan, _) in &cases {
        echoes.push(insert_raw(&pool, id, kind, plan.clone()).await);
    }
    let before = snapshot(&pool).await;
    for ((id, _, _, expected), echo) in cases.iter().zip(&echoes) {
        let prepared = prepare(&pool, KEY_SEC2, id).await.unwrap();
        let err = approve(&pool, KEY_SEC2, &prepared, echo, 10)
            .await
            .expect_err(id);
        assert_eq!(format!("{err:?}"), *expected, "{id}");
        assert_eq!(wire(&from_approval(&err)), (409, "not_approvable"), "{id}");
        assert_pending(&pool, id).await;
    }
    assert_eq!(snapshot(&pool).await, before);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// With the gate on, a pending request still runs the direct write's
/// checks the database would otherwise run only at its write: a binding
/// whose scope does not fit its role is the `0005` scope check's error, and
/// an enable at a revision other than the stored one `StaleRevision`, both
/// at the request, with no operation, no event and no ID taken.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_pending_request_checks_the_scope_and_the_revision() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::new();
    let request = AdminRequest {
        public_identity: KEY_SEC,
        ids: &ids,
        now: at(5),
    };
    let before = snapshot(&pool).await;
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
        let mut transaction = pool.begin().await.unwrap();
        let result = admin::create_role_binding(&mut transaction, &request, &new, true).await;
        transaction.commit().await.unwrap();
        refused(result.map(drop_applied), misfit);
    }
    let current = binding_revision(&pool, "rb_target_off").await;
    for expected in [current - 1, current + 1, 0, i64::MAX] {
        let mut transaction = pool.begin().await.unwrap();
        let result =
            admin::enable_role_binding(&mut transaction, &request, "rb_target_off", expected, true)
                .await;
        transaction.commit().await.unwrap();
        refused(result.map(drop_applied), "Registry(StaleRevision)");
    }
    assert_eq!(snapshot(&pool).await, before);
    // No ID was taken: the generator's next IDs are its first.
    for kind in [
        IdKind::AdminRoleBinding,
        IdKind::AdministrativeOperation,
        IdKind::AuditEvent,
    ] {
        assert_eq!(ids.new_id(kind).unwrap(), nth_id(kind, 1), "{kind:?}");
    }
    db.drop([pool]).await;
}

/// A tenant binding's create or re-enable is refused at the approval while
/// its tenant is disabled (`Operator(TenantDisabled)`, the operation still
/// pending), after the approver's checks, so a refused approver learns
/// nothing of the tenant; an instance binding reads no tenant; cancel and
/// reject read none either; once the tenant is enabled again the approval
/// applies.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_tenant_binding_is_not_approved_in_a_disabled_tenant() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::new();
    let create = pending(
        &pool,
        &ids,
        Write::CreateBinding(AdminRole::TrustAdmin, Some("ten_a")),
    )
    .await;
    let enable = pending(&pool, &ids, Write::EnableBinding("rb_target_ten")).await;
    let instance = pending(&pool, &ids, Write::EnableBinding("rb_target_off")).await;
    let instance_create = pending(&pool, &ids, Write::CreateBinding(SEC, None)).await;
    let cancelled = pending(
        &pool,
        &ids,
        Write::CreateBinding(AdminRole::ProviderAdmin, Some("ten_a")),
    )
    .await;
    let rejected = pending(
        &pool,
        &ids,
        Write::CreateBinding(AdminRole::ClientAdmin, Some("ten_a")),
    )
    .await;
    set_tenant_status(&pool, "ten_a", Status::Disabled).await;

    // A disabled tenant refuses the request too.
    refused(
        submit(
            &pool,
            &ids,
            KEY_SEC,
            Write::CreateBinding(AUD, Some("ten_a")),
        )
        .await,
        "TenantDisabled",
    );
    let before = snapshot(&pool).await;
    for pending in [&create, &enable] {
        let prepared = prepare(&pool, KEY_SEC2, &pending.id).await.unwrap();
        for (key, expected) in [
            (KEY_SEC, "SelfApproval"),
            (KEY_AUD, "Unauthorized"),
            (KEY_TRUST, "Unauthorized"),
            (KEY_UNKNOWN, "Unauthorized"),
        ] {
            refused(
                approve(&pool, key, &prepared, &echo(pending), 10).await,
                expected,
            );
        }
        refused(
            approve(&pool, KEY_SEC2, &prepared, &echo(pending), 10).await,
            "Operator(TenantDisabled)",
        );
        assert_pending(&pool, &pending.id).await;
    }
    assert_eq!(snapshot(&pool).await, before);
    revoke(&pool, true, KEY_SEC, &cancelled.id).await.unwrap();
    revoke(&pool, false, KEY_SEC2, &rejected.id).await.unwrap();
    for pending in [&instance, &instance_create] {
        let applied = prepare_and_approve(&pool, KEY_SEC2, pending).await;
        assert!(
            matches!(applied, Ok(Applied::OperatorRoleBinding(_))),
            "{applied:?}"
        );
    }

    set_tenant_status(&pool, "ten_a", Status::Enabled).await;
    for pending in [&create, &enable] {
        let applied = prepare_and_approve(&pool, KEY_SEC2, pending).await;
        let Ok(Applied::OperatorRoleBinding(row)) = applied else {
            panic!("not applied: {applied:?}");
        };
        assert_eq!(
            (row.tenant_id.as_deref(), row.status),
            (Some("ten_a"), Status::Enabled)
        );
    }
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The narrowing writes apply at once with the gate on, whatever is
/// pending; a pending widening never counts as an instance
/// `security_admin`, so the last one still may not remove itself.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_narrowing_writes_are_never_pending_and_keep_the_last_security_admin() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::new();
    let promote = pending(&pool, &ids, Write::CreateBinding(SEC, None)).await;
    let narrowing = |key| AdminRequest {
        public_identity: key,
        ids: &ids,
        now: at(8),
    };
    let mut transaction = pool.begin().await.unwrap();
    let request = narrowing(KEY_SEC);
    admin::disable_role_binding(&mut transaction, &request, "rb_first", 1)
        .await
        .unwrap();
    admin::revoke_operator_credential(&mut transaction, &request, "crd_adm_target")
        .await
        .unwrap();
    admin::disable_operator(&mut transaction, &request, "adm_aud")
        .await
        .unwrap();
    let request = narrowing(KEY_SEC2);
    admin::disable_role_binding(&mut transaction, &request, "rb_adm_sec_0", 1)
        .await
        .unwrap();
    transaction.commit().await.unwrap();
    // adm_sec2 is the last instance `security_admin`.
    let before = snapshot(&pool).await;
    let mut transaction = pool.begin().await.unwrap();
    let request = narrowing(KEY_SEC2);
    refused(
        admin::disable_role_binding(&mut transaction, &request, "rb_adm_sec2_0", 1).await,
        "LastSecurityAdmin",
    );
    refused(
        admin::disable_operator(&mut transaction, &request, "adm_sec2").await,
        "LastSecurityAdmin",
    );
    transaction.commit().await.unwrap();
    // The pending promotion's requester lost its role: not approvable.
    refused(
        prepare_and_approve(&pool, KEY_SEC2, &promote).await,
        "RequesterNotAuthorized",
    );
    assert_eq!(snapshot(&pool).await, before);
    assert_pending(&pool, &promote.id).await;
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The guard refuses a plain write of a plan; a plan written past it is
/// `PlanIntegrity` at the approval, before any write, whether it was
/// written before or after the preparation; a stored plan with a member
/// more, or a padded key, is `PlanIntegrity` even with its own digest.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_plan_written_past_its_guard_is_plan_integrity() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::new();
    let enroll = pending(&pool, &ids, Write::Enroll(1)).await;
    let create = pending(&pool, &ids, Write::CreateBinding(AUD, None)).await;
    let enable = pending(&pool, &ids, Write::EnableBinding("rb_target_off")).await;
    let before = snapshot(&pool).await;
    let err = sqlx::query(
        "UPDATE administrative_operation SET immutable_plan = '{}'::jsonb, \
         revision = revision + 1 WHERE id = $1",
    )
    .bind(&enroll.id)
    .execute(&pool)
    .await
    .unwrap_err();
    let code = err.as_database_error().and_then(|e| e.code());
    assert_eq!(code.as_deref(), Some("SK001"), "{err}");
    assert_eq!(snapshot(&pool).await, before);

    // After the preparation: another key, a wider role, another binding.
    let mut other_key = operation(&pool, &enroll.id).await.immutable_plan;
    other_key.insert("public_key_der".into(), base64url(&spki(9)).into());
    let mut wider = operation(&pool, &create.id).await.immutable_plan;
    wider.insert("role".into(), "security_admin".into());
    let mut other_binding = operation(&pool, &enable.id).await.immutable_plan;
    other_binding.insert("binding_id".into(), "rb_adm_target_0".into());
    for (pending, plan) in [
        (&enroll, other_key),
        (&create, wider),
        (&enable, other_binding),
    ] {
        let prepared = prepare(&pool, KEY_SEC2, &pending.id).await.unwrap();
        rewrite_plan(&pool, &pending.id, Value::Object(plan)).await;
        let before = snapshot(&pool).await;
        refused(
            approve(&pool, KEY_SEC2, &prepared, &echo(pending), 10).await,
            "PlanIntegrity",
        );
        // Prepared again from the row as it is: its digest does not match.
        let prepared = prepare(&pool, KEY_SEC2, &pending.id).await.unwrap();
        refused(
            approve(&pool, KEY_SEC2, &prepared, &echo(pending), 10).await,
            "PlanIntegrity",
        );
        assert_eq!(snapshot(&pool).await, before);
    }

    // A member more, and a padded key, each with its own digest.
    let mut extra = enroll_plan();
    extra.insert("private_key".into(), "never".into());
    let mut padded = enroll_plan();
    padded.insert(
        "public_key_der".into(),
        format!("{}=", base64url(&spki(1))).into(),
    );
    for (id, plan) in [("op_extra", extra), ("op_padded", padded)] {
        insert_raw(&pool, id, "operator_enroll", plan).await;
        refused(prepare(&pool, KEY_SEC2, id).await, "PlanIntegrity");
        assert_pending(&pool, id).await;
    }
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// Whether a statement of another transaction that takes `strength` on the
/// row `id` of `table` would wait.
async fn conflicts(pool: &PgPool, table: &str, id: &str, strength: &str) -> bool {
    let mut other = pool.begin().await.unwrap();
    let result = sqlx::query(AssertSqlSafe(format!(
        "SELECT FROM {table} WHERE id = $1 {strength} NOWAIT"
    )))
    .bind(id)
    .execute(&mut *other)
    .await;
    other.rollback().await.unwrap();
    match result {
        Ok(done) => {
            assert_eq!(done.rows_affected(), 1, "{table} {id}");
            false
        }
        Err(err) => {
            let code = err.as_database_error().and_then(|e| e.code());
            assert_eq!(code.as_deref(), Some("55P03"), "{table} {id}: {err}");
            true
        }
    }
}

/// A detached connection and its backend PID.
async fn connection(pool: &PgPool) -> (PgConnection, i32) {
    let mut connection = pool.acquire().await.unwrap().detach();
    let pid = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut connection)
        .await
        .unwrap();
    (connection, pid)
}

/// Waits until the backend `blocked`, which runs `task`, waits for a lock
/// held by `holder`. Fails at once if `task` finished without waiting.
async fn wait_until_blocked<T>(pool: &PgPool, blocked: i32, holder: i32, task: &JoinHandle<T>) {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let waiting: bool = sqlx::query_scalar("SELECT $1 = ANY (pg_blocking_pids($2))")
                .bind(holder)
                .bind(blocked)
                .fetch_one(pool)
                .await
                .unwrap();
            if waiting {
                return;
            }
            assert!(!task.is_finished(), "finished without waiting for the lock");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("never waited for the lock");
}

/// `statement` on the row `id`, in a transaction on its own connection
/// that stays open; returns the connection's backend PID.
async fn hold(pool: &PgPool, statement: &'static str, id: &str) -> (PgConnection, i32) {
    let (mut connection, pid) = connection(pool).await;
    sqlx::query("BEGIN").execute(&mut connection).await.unwrap();
    sqlx::query(statement)
        .bind(id)
        .execute(&mut connection)
        .await
        .unwrap();
    (connection, pid)
}

/// The approval of `pending` by [`KEY_SEC2`] on its own connection, in a
/// transaction committed either way; returns the backend PID and the task.
async fn spawn_approve(
    pool: &PgPool,
    pending: &PendingOperation,
) -> (i32, JoinHandle<Result<Applied, ApprovalError>>) {
    let prepared = prepare(pool, KEY_SEC2, &pending.id).await.unwrap();
    let echo = echo(pending);
    let (mut connection, pid) = connection(pool).await;
    let task = tokio::spawn(async move {
        let mut transaction = connection.begin().await.unwrap();
        let result = approve_in(&mut transaction, KEY_SEC2, &prepared, &echo, 10).await;
        transaction.commit().await.unwrap();
        connection.close().await.unwrap();
        result
    });
    (pid, task)
}

/// The approval's lock order: an enable's binding `FOR NO KEY UPDATE`
/// before the operation row; a tenant binding's tenant `FOR SHARE` after
/// the operation row, before the write.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_approval_locks_the_binding_then_the_operation_then_the_tenant() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::new();
    let enable = pending(&pool, &ids, Write::EnableBinding("rb_target_ten")).await;
    let create = pending(
        &pool,
        &ids,
        Write::CreateBinding(AdminRole::TrustAdmin, Some("ten_a")),
    )
    .await;

    // Waiting for the operation row, the enable already holds its binding
    // and has not read the tenant.
    let (mut holder, holder_pid) = hold(
        &pool,
        "SELECT FROM administrative_operation WHERE id = $1 FOR NO KEY UPDATE",
        &enable.id,
    )
    .await;
    let (pid, task) = spawn_approve(&pool, &enable).await;
    wait_until_blocked(&pool, pid, holder_pid, &task).await;
    let binding = "admin_role_binding";
    assert!(conflicts(&pool, binding, "rb_target_ten", "FOR NO KEY UPDATE").await);
    // `FOR NO KEY UPDATE`, not `FOR SHARE`, which a share lock would not
    // wait for.
    assert!(conflicts(&pool, binding, "rb_target_ten", "FOR SHARE").await);
    assert!(!conflicts(&pool, "tenant", "ten_a", "FOR UPDATE").await);
    sqlx::query("ROLLBACK").execute(&mut holder).await.unwrap();
    let applied = tokio::time::timeout(Duration::from_secs(30), task)
        .await
        .unwrap()
        .unwrap();
    assert!(
        matches!(applied, Ok(Applied::OperatorRoleBinding(_))),
        "{applied:?}"
    );
    holder.close().await.unwrap();

    // Waiting for the tenant, the create holds the operation row and has
    // written no binding.
    let (mut holder, holder_pid) = hold(
        &pool,
        "SELECT FROM tenant WHERE id = $1 FOR UPDATE",
        "ten_a",
    )
    .await;
    let (pid, task) = spawn_approve(&pool, &create).await;
    wait_until_blocked(&pool, pid, holder_pid, &task).await;
    let operation_row = "administrative_operation";
    assert!(conflicts(&pool, operation_row, &create.id, "FOR NO KEY UPDATE").await);
    sqlx::query("ROLLBACK").execute(&mut holder).await.unwrap();
    let applied = tokio::time::timeout(Duration::from_secs(30), task)
        .await
        .unwrap()
        .unwrap();
    assert!(
        matches!(applied, Ok(Applied::OperatorRoleBinding(_))),
        "{applied:?}"
    );
    holder.close().await.unwrap();
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// An enable's binding whose operator, role or tenant is not the plan's
/// any more (written past the `0005` immutability guard, which no write
/// can do) is `PlanIntegrity` at the approval, before its write; the
/// operation stays pending.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_enable_whose_binding_is_not_the_plans_is_plan_integrity() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::new();
    for (binding, column, value) in [
        ("rb_target_off", "role", "security_admin"),
        ("rb_target_ten", "tenant_id", "ten_b"),
        ("rb_target_off", "admin_id", "adm_aud"),
    ] {
        let enable = pending(&pool, &ids, Write::EnableBinding(binding)).await;
        let prepared = prepare(&pool, KEY_SEC2, &enable.id).await.unwrap();
        let mut transaction = pool.begin().await.unwrap();
        // Past the revision guard too, so the binding keeps the revision the
        // operation expects and only the plan comparison can refuse it.
        for statement in [
            "ALTER TABLE admin_role_binding DISABLE TRIGGER admin_role_binding_immutable"
                .to_owned(),
            "ALTER TABLE admin_role_binding DISABLE TRIGGER admin_role_binding_revision".to_owned(),
            format!("UPDATE admin_role_binding SET {column} = $2 WHERE id = $1"),
            "ALTER TABLE admin_role_binding ENABLE ALWAYS TRIGGER admin_role_binding_immutable"
                .to_owned(),
            "ALTER TABLE admin_role_binding ENABLE ALWAYS TRIGGER admin_role_binding_revision"
                .to_owned(),
        ] {
            let query = sqlx::query(AssertSqlSafe(statement.clone()));
            let query = if statement.starts_with("UPDATE") {
                query.bind(binding).bind(value)
            } else {
                query
            };
            query.execute(&mut *transaction).await.unwrap();
        }
        transaction.commit().await.unwrap();
        let before = snapshot(&pool).await;
        refused(
            approve(&pool, KEY_SEC2, &prepared, &echo(&enable), 10).await,
            "PlanIntegrity",
        );
        assert_eq!(snapshot(&pool).await, before, "{column}");
        assert_pending(&pool, &enable.id).await;
        revoke(&pool, true, KEY_SEC, &enable.id).await.unwrap();
    }
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// Every request, approval, cancel and reject of an operator kind applies
/// as the runtime role of `docs/proposals/runtime-role-split.md`.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn every_operator_kind_applies_as_the_runtime_role() {
    let (mut db, pool) = seeded().await;
    let runtime = db.runtime_pool().await;
    let ids = SequentialIds::new();
    for write in [
        Write::Enroll(1),
        Write::AddCredential(2),
        Write::CreateBinding(AdminRole::TrustAdmin, Some("ten_a")),
        Write::EnableBinding("rb_target_off"),
    ] {
        let applied = pending(&runtime, &ids, write).await;
        let cancelled = pending(&runtime, &ids, write).await;
        let rejected = pending(&runtime, &ids, write).await;
        revoke(&runtime, true, KEY_SEC, &cancelled.id)
            .await
            .unwrap();
        revoke(&runtime, false, KEY_SEC2, &rejected.id)
            .await
            .unwrap();
        prepare_and_approve(&runtime, KEY_SEC2, &applied)
            .await
            .unwrap_or_else(|err| panic!("{write:?} as the runtime role: {err:?}"));
    }
    assert_chain_intact(&pool).await;
    db.drop([pool, runtime]).await;
}

/// Sets the row's signature algorithm policy to `ed25519 = state`, the
/// others allowed, as the startup mirror would, without a revision bump.
async fn set_ed25519(pool: &PgPool, state: AlgorithmState) {
    let policy = AlgorithmPolicy::default().with(PolicyKey::Ed25519, state);
    sqlx::query("UPDATE instance_security_policy SET signature_algorithm_policy = $1")
        .bind(policy.canonical())
        .execute(pool)
        .await
        .unwrap();
}

/// No ID of the kinds a gated operator write draws was taken from `ids`.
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

/// The ID [`approve_flagged`] gives the flagged-use event of `op`.
fn flagged_event_id(op: &str) -> String {
    format!("evt_flag_{op}")
}

/// Prepares and approves `pending` by [`KEY_SEC2`] at `at(10)` through
/// the entry point that carries a flagged-use event ID, in a transaction
/// committed either way.
async fn approve_flagged(
    pool: &PgPool,
    pending: &PendingOperation,
) -> Result<Applied, ApprovalError> {
    let prepared = prepare(pool, KEY_SEC2, &pending.id).await?;
    let (approve_operation_id, approve_event_id, write_event_id) =
        approval_ids(&pending.id, KEY_SEC2);
    let flagged = flagged_event_id(&pending.id);
    let mut transaction = pool.begin().await.unwrap();
    let result = approve_operation_with_flagged_event(
        &mut transaction,
        KEY_SEC2,
        INSTANCE,
        &prepared,
        &echo(pending),
        &ApprovalIds {
            approve_operation_id: &approve_operation_id,
            approve_event_id: &approve_event_id,
            write_event_id: &write_event_id,
        },
        &flagged,
        &Fixed(at(10)),
    )
    .await;
    transaction.commit().await.unwrap();
    result
}

/// The events of the action `admin_credential.use_flagged_algorithm`.
async fn flagged_events(pool: &PgPool) -> Vec<Event> {
    events(pool)
        .await
        .into_iter()
        .filter(|event| event.3 == "admin_credential.use_flagged_algorithm")
        .collect()
}

/// Slice 4 on the operator kinds: `blocked` refuses an enrollment's and a
/// rotation's request exactly as `refused` does (400 `invalid_request`,
/// nothing written, no ID taken). At the approve, the requester's own
/// credential is read against the policy after the requester and approver
/// rows are locked (the lead's ruling (d)): with its key blocked, the
/// operation is refused as one whose requester was disabled,
/// `RequesterNotAuthorized` (409 `conflict`), before the plan's key is
/// checked, nothing written, still pending, with a WARN
/// `signature_algorithm.blocked` on the surface `approval_requester`; under
/// `refused` the plan's key is refused (`not_approvable`), and once allowed
/// the operation applies.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_blocked_algorithm_gates_the_operator_kinds() {
    let (db, pool) = seeded().await;
    let (logs, guard) = Captured::start();
    let ed25519 = "ed25519";
    let surface = "admin_credential.create";

    // Refused at the request, as `refused` is.
    set_ed25519(&pool, AlgorithmState::Blocked).await;
    let before = snapshot(&pool).await;
    let refusing = SequentialIds::with_seed(71);
    for write in [Write::Enroll(11), Write::AddCredential(12)] {
        let result = submit(&pool, &refusing, KEY_SEC, write).await;
        let err = result.as_ref().map(|_| ()).unwrap_err();
        assert_eq!(
            (
                from_admin_write(err).status().as_u16(),
                from_admin_write(err).code().as_str()
            ),
            (400, "invalid_request")
        );
        refused(result, "AlgorithmRefused");
    }
    assert_eq!(snapshot(&pool).await, before);
    no_id_taken(&refusing, 71);
    assert_eq!(
        logs.take(&[]),
        [
            warn("refused", surface, None, ed25519),
            warn("refused", surface, None, ed25519),
        ]
    );

    // Requested while allowed, by `adm_sec`, whose credential is `ed25519`
    // too; approved after the block: the requester's key is read first.
    set_ed25519(&pool, AlgorithmState::Allowed).await;
    let ids = SequentialIds::new();
    let enroll = pending(&pool, &ids, Write::Enroll(13)).await;
    let add = pending(&pool, &ids, Write::AddCredential(14)).await;
    assert_eq!(logs.take(&[]), []);
    set_ed25519(&pool, AlgorithmState::Blocked).await;
    let before = snapshot(&pool).await;
    for pending in [&enroll, &add] {
        let err = approve_flagged(&pool, pending).await.unwrap_err();
        assert_eq!(format!("{err:?}"), "RequesterNotAuthorized");
        assert_eq!(wire(&from_approval(&err)), (409, "conflict"));
        assert_pending(&pool, &pending.id).await;
    }
    assert_eq!(snapshot(&pool).await, before);
    assert_eq!(
        logs.take(&[KEY_SEC]),
        [
            warn("blocked", "approval_requester", None, ed25519),
            warn("blocked", "approval_requester", None, ed25519),
        ]
    );
    // Refused rather than blocked: the requester passes, and the plan's key
    // is refused (409 `not_approvable`), as under `refused` alone.
    set_ed25519(&pool, AlgorithmState::Refused).await;
    let before = snapshot(&pool).await;
    let err = approve_flagged(&pool, &enroll).await.unwrap_err();
    assert_eq!(format!("{err:?}"), "Operator(AlgorithmRefused)");
    assert_eq!(snapshot(&pool).await, before);
    logs.take(&[]);
    // Allowed again: the same operation applies.
    set_ed25519(&pool, AlgorithmState::Allowed).await;
    approve_flagged(&pool, &enroll).await.unwrap();
    assert_eq!(logs.take(&[]), []);
    drop(guard);
    db.drop([pool]).await;
}

/// The signature algorithm policy on the operator kinds
/// (`docs/proposals/signature-algorithm-policy.md`, slice 2, on S5c's
/// flow). A refused key algorithm refuses an enrollment's and a
/// rotation's request, `AlgorithmRefused`, 400 `invalid_request`, with no
/// operation, no event and no ID taken; a binding carries no key and is
/// not checked. The approval reads the policy again after the operation
/// row: an algorithm refused since the request is `AlgorithmRefused`, 409
/// `not_approvable`, nothing written and the operation still pending. A
/// flagged one is approved with one `admin_credential.use_flagged_algorithm`
/// event after the write's, by the requester, with a WARN; a pending
/// request writes no such event (only its WARN, with the planned credential
/// ID); the original `approve_operation`, which brings no ID for it,
/// applies with an ID from the production generator; an allowed one writes
/// none.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_signature_algorithm_policy_gates_the_operator_kinds() {
    let (db, pool) = seeded().await;
    let (logs, guard) = Captured::start();
    let ed25519 = "ed25519";
    let surface = "admin_credential.create";

    // Refused at the request.
    set_ed25519(&pool, AlgorithmState::Refused).await;
    let before = snapshot(&pool).await;
    let refusing = SequentialIds::with_seed(71);
    for write in [Write::Enroll(11), Write::AddCredential(12)] {
        let result = submit(&pool, &refusing, KEY_SEC, write).await;
        let err = result.as_ref().map(|_| ()).unwrap_err();
        assert_eq!(
            (
                from_admin_write(err).status().as_u16(),
                from_admin_write(err).code().as_str()
            ),
            (400, "invalid_request")
        );
        refused(result, "AlgorithmRefused");
    }
    assert_eq!(snapshot(&pool).await, before);
    no_id_taken(&refusing, 71);
    assert_eq!(
        logs.take(&[]),
        [
            warn("refused", surface, None, ed25519),
            warn("refused", surface, None, ed25519),
        ]
    );
    // A binding carries no key: still pending.
    let ids = SequentialIds::new();
    pending(&pool, &ids, Write::CreateBinding(AUD, None)).await;

    // Requested while allowed, approved after a narrowing: 409, pending.
    set_ed25519(&pool, AlgorithmState::Allowed).await;
    let enroll = pending(&pool, &ids, Write::Enroll(13)).await;
    let add = pending(&pool, &ids, Write::AddCredential(14)).await;
    assert_eq!(logs.take(&[]), []);
    set_ed25519(&pool, AlgorithmState::Refused).await;
    let before = snapshot(&pool).await;
    for pending in [&enroll, &add] {
        let err = approve_flagged(&pool, pending).await.unwrap_err();
        assert_eq!(format!("{err:?}"), "Operator(AlgorithmRefused)");
        assert_eq!(wire(&from_approval(&err)), (409, "not_approvable"));
        assert_pending(&pool, &pending.id).await;
    }
    assert_eq!(snapshot(&pool).await, before);
    assert_eq!(
        logs.take(&[]),
        [
            warn("refused", surface, None, ed25519),
            warn("refused", surface, None, ed25519),
        ]
    );

    // Flagged: the same operations apply, each with its event.
    set_ed25519(&pool, AlgorithmState::Flagged).await;
    let Applied::OperatorEnrolled { credential, .. } =
        approve_flagged(&pool, &enroll).await.unwrap()
    else {
        panic!("not an enrollment");
    };
    let enrolled = credential.id;
    let tail = events(&pool).await;
    let (_, _, write_event_id) = approval_ids(&enroll.id, KEY_SEC2);
    let flag = event(
        &flagged_event_id(&enroll.id),
        "adm_sec",
        "admin_credential.use_flagged_algorithm",
        &enrolled,
        (None, None),
        "success",
        10,
    );
    // The identity's event, the credential's (the plan's ID), then the
    // flagged use, last.
    let last = &tail[tail.len() - 3..];
    assert_eq!(
        (last[0].0.as_str(), last[1].3.as_str()),
        (write_event_id.as_str(), "admin_credential.create")
    );
    assert_eq!(last[2], flag);
    let Applied::OperatorCredential(added) = approve_flagged(&pool, &add).await.unwrap() else {
        panic!("not a rotation");
    };
    let tail = events(&pool).await;
    let last = &tail[tail.len() - 2..];
    assert_eq!(
        (last[0].3.as_str(), last[0].4.as_str()),
        ("admin_credential.create", added.id.as_str())
    );
    assert_eq!(last[1].0, flagged_event_id(&add.id));
    assert_eq!(
        last[1].2,
        AuditActor::Operator("adm_sec".into()).canonical_json()
    );
    assert_eq!(flagged_events(&pool).await.len(), 2);
    assert_eq!(
        logs.take(&[]),
        [
            warn("flagged", surface, Some(&enrolled), ed25519),
            warn("flagged", surface, Some(&added.id), ed25519),
        ]
    );

    // A pending request writes no flagged-use event, only its WARN.
    let enroll = pending(&pool, &ids, Write::Enroll(15)).await;
    assert_eq!(flagged_events(&pool).await.len(), 2);
    let plan = operation(&pool, &enroll.id).await.immutable_plan;
    let planned = plan["credential_id"].as_str().unwrap().to_owned();
    assert_eq!(
        logs.take(&[]),
        [warn("flagged", surface, Some(&planned), ed25519)]
    );

    // Through the original `approve_operation`, which brings no ID for the
    // event: applied, with an ID from the production generator.
    let legacy = pending(&pool, &ids, Write::Enroll(16)).await;
    let Applied::OperatorEnrolled { credential, .. } =
        prepare_and_approve(&pool, KEY_SEC2, &legacy).await.unwrap()
    else {
        panic!("not an enrollment");
    };
    let flagged = flagged_events(&pool).await;
    assert_eq!(flagged.len(), 3);
    let generated = flagged[2].0.strip_prefix("evt_").unwrap();
    assert_eq!(generated.len(), 26, "{}", flagged[2].0);
    assert!(
        generated
            .bytes()
            .all(|b| b"0123456789abcdefghjkmnpqrstvwxyz".contains(&b)),
        "{}",
        flagged[2].0
    );
    assert_eq!(events(&pool).await.last(), flagged.last());
    assert_eq!(
        flagged[2],
        event(
            &flagged[2].0,
            "adm_sec",
            "admin_credential.use_flagged_algorithm",
            &credential.id,
            (None, None),
            "success",
            10,
        )
    );
    assert_eq!(
        logs.take(&[]),
        [
            warn("flagged", surface, Some(&credential.id), ed25519),
            warn("flagged", surface, Some(&credential.id), ed25519),
        ]
    );

    // Allowed again: the approval writes no flagged-use event.
    set_ed25519(&pool, AlgorithmState::Allowed).await;
    approve_flagged(&pool, &enroll).await.unwrap();
    assert_eq!(flagged_events(&pool).await.len(), 3);
    assert_eq!(logs.take(&[]), []);
    drop(guard);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}
