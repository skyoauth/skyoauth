//! The egress kinds of the second-approver flow on a real database:
//! `egress_allowlist_entry_create` and `egress_allowlist_entry_enable`, the
//! pending forms of the two widening writes of
//! `skyoauth_service::admin::egress`
//! (`docs/proposals/egress-gated-operation-kinds.md`). Covered: the
//! approval by another instance `security_admin` that applies exactly the
//! plan, with its events, and consumes the operation; the refused
//! approvers (the requester itself, an instance `auditor`, a tenant
//! `trust_admin`, an unknown key, a tenant path) and the requester that
//! lost its role; the stale-plan refusals (a disable since the enable's
//! request, a pair created since, a pair already present at the request, a
//! taken entry ID), each 409 `not_approvable` through the approve route's
//! mapping, with nothing written and the operation still pending; a plan
//! the direct write refuses; a plan written past its guard; an expired
//! operation; cancel and reject; the entry's lock (after the operation row,
//! `FOR NO KEY UPDATE`, so an enable's approval and a disable serialize on
//! it, and a source approval and an enable's approval do not deadlock); the
//! runtime role; and the admin router's approve route, which answers the
//! approved entry (the request routes are `admin_http_egress.rs`'s).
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
    fmt::Debug,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use common::TestDb;
use ed25519_dalek::SigningKey;
use serde_json::{Value, json};
use skyoauth_service::{
    admin::{self, AdminRequest, AdminWriteError, EgressEntryCreate},
    admin_http::{
        AdminHttpError, AdminState, admin_router, from_approval, test_support::with_admin_peer,
    },
    ids::{IdGenerator, IdKind, test_support::SequentialIds},
    jwk::{Algorithm, DEFAULT_ALLOWED_ALGORITHMS},
    operation::{
        Applied, ApprovalEcho, ApprovalError, ApprovalIds, ApprovalScope, Clock, DigestEnvelope,
        Gated, OperationKind, PendingOperation, PreparedApproval, RevokeIds, Submission,
        approve_operation, cancel_operation, prepare_approval, reject_operation,
    },
    persistence::{
        self, PgPool,
        registry::{
            self, AdminRole, AdministrativeOperation, AssertionProfile, AuditActor,
            BootstrapRequest, ChainVerdict, EgressAllowlistEntry, EgressPurpose, JsonObject,
            NewAdminCredential, NewAdminIdentity, NewAdminRoleBinding, NewAdministrativeOperation,
            NewAuditEvent, NewEgressAllowlistEntry, NewTenant, NewTrustSource, ReplayMode, Status,
            TrustSource, TrustSourceKind, bootstrap_instance, lock_administrative_operation,
            test_support::{append_audit_event, insert_administrative_operation},
            verify_audit_chain,
        },
    },
    trust::{SourceWriteError, submit_create_source},
};
use sqlx::{AssertSqlSafe, Connection, PgConnection, Postgres, Transaction, types::Json};
use tokio::task::JoinHandle;
use tower::ServiceExt;

const INSTANCE_ID: &str = "019a9f3c-5b2e-7c41-9d8e-0123456789ab";
const T0: u64 = 1_790_000_000_123_456;
/// [`skyoauth_service::operation::PENDING_OPERATION_TTL`] in microseconds.
const DAY: u64 = 86_400_000_000;
const INSTANCE: ApprovalScope<'static> = ApprovalScope::Instance;
const TENANT_A: ApprovalScope<'static> = ApprovalScope::Tenant("ten_a");
const SEC: AdminRole = AdminRole::SecurityAdmin;
const ALLOWED: &[Algorithm] = DEFAULT_ALLOWED_ALGORITHMS;

/// The bootstrap operator `adm_first`, an instance `security_admin`.
const KEY_FIRST: &str = "spki-sha256:first";
/// The requester `adm_sec`, an instance `security_admin`.
const KEY_SEC: &str = "key_sec";
/// The approver `adm_sec2`, an instance `security_admin`.
const KEY_SEC2: &str = "key_sec2";
/// `adm_aud`, an instance `auditor`.
const KEY_AUD: &str = "key_aud";
/// `adm_trust`, the `trust_admin` of `ten_a`: the requester of the source
/// writes.
const KEY_TRUST: &str = "key_trust";
const KEY_UNKNOWN: &str = "key_unknown";

/// The enabled `oidc_discovery` entry `egr_disc`.
const DISCOVERY: &str = "https://issuer.example/.well-known/openid-configuration";
/// The enabled `oidc_discovery` entry `egr_disc2`.
const DISCOVERY2: &str = "https://issuer2.example/.well-known/openid-configuration";
/// The disabled `oidc_discovery` entry `egr_off`.
const DISCOVERY_OFF: &str = "https://off.example/.well-known/openid-configuration";
/// Destinations no entry has.
const CREATED: &str = "https://created.example/.well-known/openid-configuration";
const CREATED2: &str = "https://created2.example/.well-known/openid-configuration";
const CREATED3: &str = "https://created3.example/.well-known/openid-configuration";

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
/// `key` and the enabled binding `rb_<admin>_0` of `role` in `tenant_id`.
async fn operator(pool: &PgPool, admin: &str, key: &str, role: AdminRole, tenant_id: Option<&str>) {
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
    registry::test_support::create_admin_role_binding(
        pool,
        &NewAdminRoleBinding {
            id: format!("rb_{admin}_0"),
            admin_id: admin.into(),
            role,
            tenant_id: tenant_id.map(Into::into),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
}

/// The entry `id` written with the bare registry writer, at revision 1.
async fn seed_entry(
    pool: &PgPool,
    id: &str,
    purpose: EgressPurpose,
    destination: &str,
    status: Status,
) {
    registry::test_support::create_egress_allowlist_entry(
        pool,
        &NewEgressAllowlistEntry {
            id: id.into(),
            purpose,
            exact_destination: destination.into(),
            status,
        },
    )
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
/// tenant `ten_a`, these operators, each with a credential `crd_<admin>`
/// and a binding `rb_<admin>_0`:
///
/// - `adm_sec` ([`KEY_SEC`]) and `adm_sec2` ([`KEY_SEC2`]), instance
///   `security_admin`: the requester and the approver;
/// - `adm_aud` ([`KEY_AUD`]), instance `auditor`;
/// - `adm_trust` ([`KEY_TRUST`]), `trust_admin` of `ten_a`;
///
/// and the `oidc_discovery` entries `egr_disc` ([`DISCOVERY`]) and
/// `egr_disc2` ([`DISCOVERY2`]), enabled, and `egr_off`
/// ([`DISCOVERY_OFF`]), disabled, each at revision 1.
///
/// The gate is on: every widening egress write is pending.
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
    registry::test_support::create_tenant(
        &pool,
        &NewTenant {
            id: "ten_a".into(),
            name: "Tenant ten_a".into(),
            secret_namespace: "ns_ten_a".into(),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    operator(&pool, "adm_sec", KEY_SEC, SEC, None).await;
    operator(&pool, "adm_sec2", KEY_SEC2, SEC, None).await;
    operator(&pool, "adm_aud", KEY_AUD, AdminRole::Auditor, None).await;
    let trust = AdminRole::TrustAdmin;
    operator(&pool, "adm_trust", KEY_TRUST, trust, Some("ten_a")).await;
    let discovery = EgressPurpose::OidcDiscovery;
    seed_entry(&pool, "egr_disc", discovery, DISCOVERY, Status::Enabled).await;
    seed_entry(&pool, "egr_disc2", discovery, DISCOVERY2, Status::Enabled).await;
    seed_entry(&pool, "egr_off", discovery, DISCOVERY_OFF, Status::Disabled).await;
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

/// A gated egress write and its input.
#[derive(Debug, Clone, Copy)]
enum Write {
    /// An `oidc_discovery` entry for the destination, with the status.
    Create(&'static str, Status),
    /// The entry, at its current revision.
    Enable(&'static str),
}

impl Write {
    fn kind(self) -> OperationKind {
        match self {
            Self::Create(..) => OperationKind::EgressAllowlistEntryCreate,
            Self::Enable(_) => OperationKind::EgressAllowlistEntryEnable,
        }
    }
}

async fn entry(pool: &PgPool, id: &str) -> EgressAllowlistEntry {
    registry::get_egress_allowlist_entry(pool, id)
        .await
        .unwrap()
}

/// `write` by `presented`, acknowledged, at `at(5)`, in a transaction
/// committed either way; an applied write answers its entry.
async fn submit(
    pool: &PgPool,
    ids: &dyn IdGenerator,
    presented: &str,
    write: Write,
) -> Result<Gated<EgressAllowlistEntry>, AdminWriteError> {
    let request = AdminRequest {
        public_identity: presented,
        ids,
        now: at(5),
    };
    let expected = match write {
        Write::Enable(id) => entry(pool, id).await.revision,
        Write::Create(..) => 0,
    };
    let mut transaction = pool.begin().await.unwrap();
    let tx = &mut transaction;
    let result = match write {
        Write::Create(destination, status) => {
            let new = EgressEntryCreate {
                purpose: EgressPurpose::OidcDiscovery,
                exact_destination: destination.into(),
                status,
            };
            admin::create_egress_entry(tx, &request, &new, true).await
        }
        Write::Enable(id) => admin::enable_egress_entry(tx, &request, id, expected, true).await,
    };
    transaction.commit().await.unwrap();
    result.map(|gated| match gated {
        Gated::Applied(done) => Gated::Applied(done.row),
        Gated::Pending(pending) => Gated::Pending(pending),
    })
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

/// The direct disable of the entry `id` at its current revision by
/// [`KEY_SEC2`] (a narrowing write, never gated), committed.
async fn disable(pool: &PgPool, ids: &dyn IdGenerator, id: &str) -> EgressAllowlistEntry {
    let request = AdminRequest {
        public_identity: KEY_SEC2,
        ids,
        now: at(8),
    };
    let expected = entry(pool, id).await.revision;
    let mut transaction = pool.begin().await.unwrap();
    let done = admin::disable_egress_entry(&mut transaction, &request, id, expected)
        .await
        .unwrap();
    transaction.commit().await.unwrap();
    done.row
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
    scope: ApprovalScope<'_>,
    prepared: &PreparedApproval,
    echo: &ApprovalEcho,
    now: u64,
) -> Result<Applied, ApprovalError> {
    let (approve_operation_id, approve_event_id, write_event_id) =
        approval_ids(prepared.operation_id(), key);
    approve_operation(
        transaction,
        key,
        scope,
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

/// [`approve_in`] on the instance path at `at(now)`, in a transaction
/// committed either way.
async fn approve(
    pool: &PgPool,
    key: &str,
    prepared: &PreparedApproval,
    echo: &ApprovalEcho,
    now: u64,
) -> Result<Applied, ApprovalError> {
    let mut transaction = pool.begin().await.unwrap();
    let result = approve_in(&mut transaction, key, INSTANCE, prepared, echo, now).await;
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

/// The entry an approval applied.
#[track_caller]
fn applied_entry(result: Result<Applied, ApprovalError>) -> EgressAllowlistEntry {
    match result {
        Ok(Applied::EgressAllowlistEntry(row)) => row,
        other => panic!("not an egress entry: {other:?}"),
    }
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

/// An instance event (no tenant) of the operator `actor`, outcome
/// `success`.
fn event(
    id: &str,
    actor: &str,
    action: &str,
    object_id: &str,
    revisions: (Option<i64>, Option<i64>),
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
        "success".into(),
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

async fn assert_chain_intact(pool: &PgPool) {
    let mut connection = pool.acquire().await.unwrap();
    assert!(matches!(
        verify_audit_chain(&mut connection).await.unwrap(),
        ChainVerdict::Intact { .. }
    ));
}

/// Every row an egress write, a source write or an operation call may
/// write, as text.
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
        "egress_allowlist_entry",
        "trust_source",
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

/// The `egress_allowlist_entry` rows only.
async fn entry_rows(pool: &PgPool) -> Vec<String> {
    snapshot(pool)
        .await
        .into_iter()
        .filter(|row| row.starts_with("egress_allowlist_entry "))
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

/// The ID the `n`th call of a generator of `seed` gives for `kind`.
fn nth_id(seed: u64, kind: IdKind, n: usize) -> String {
    let ids = SequentialIds::with_seed(seed);
    let mut id = String::new();
    for _ in 0..n {
        id = ids.new_id(kind).unwrap();
    }
    id
}

/// The plan of an egress kind.
fn plan(entry_id: &str, purpose: &str, destination: &str, status: &str) -> JsonObject {
    object(json!({
        "requester_credential_id": "crd_adm_sec",
        "entry_id": entry_id,
        "purpose": purpose,
        "exact_destination": destination,
        "status": status,
    }))
}

/// Writes `plan` over the stored plan of the operation `id`, past the
/// immutability guard, and leaves its digest as it was (as
/// `operation_approval.rs` does).
async fn rewrite_plan(pool: &PgPool, id: &str, plan: JsonObject) {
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

/// Inserts a pending `kind` operation `id` of `adm_sec` at
/// `expected_revision` with `plan` and its own digest, requested at
/// `at(5)`, with its create event; returns the echo an approver of it
/// sends.
async fn insert_raw(
    pool: &PgPool,
    id: &str,
    kind: &str,
    expected_revision: i64,
    plan: JsonObject,
) -> ApprovalEcho {
    let digest = DigestEnvelope {
        id,
        tenant_id: None,
        actor_id: "adm_sec",
        kind,
        expected_revision,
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
        expected_revision,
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
        expected_revision,
    }
}

/// The wire status and code of an error.
fn wire(err: &AdminHttpError) -> (u16, &'static str) {
    (err.status().as_u16(), err.code().as_str())
}

/// A pending create and enable are instance operations of `adm_sec` whose
/// plans hold the entry's ID and members, and nothing is written but the
/// operations and their events; another instance `security_admin`
/// approves each, which writes exactly the plan: the entry created with
/// the plan's ID, purpose, destination and status at revision 1, the
/// disabled entry enabled at the next revision, each with its domain event
/// of the requester under the approval's `write_event_id`, outcome
/// `success`, at the approval's time; the operations are consumed. A
/// second approval finds each consumed.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn another_security_admin_applies_each_egress_plan() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(1);
    let entries = entry_rows(&pool).await;
    let writes = [
        Write::Create(CREATED, Status::Enabled),
        Write::Create(CREATED2, Status::Disabled),
        Write::Enable("egr_off"),
    ];
    let mut operations = Vec::new();
    let mut expected_events = Vec::new();
    let mut created = 0;
    for (index, write) in writes.into_iter().enumerate() {
        let pending = pending(&pool, &ids, write).await;
        let (stored_plan, expected_revision) = match write {
            Write::Create(destination, status) => {
                created += 1;
                let entry_id = nth_id(1, IdKind::EgressEntry, created);
                let plan = plan(&entry_id, "oidc_discovery", destination, status.as_str());
                (plan, 0)
            }
            Write::Enable(id) => (plan(id, "oidc_discovery", DISCOVERY_OFF, "disabled"), 1),
        };
        // Each request takes its entry's ID (a create), then the
        // operation's, then its event's.
        let op_id = nth_id(1, IdKind::AdministrativeOperation, index + 1);
        let create_event = nth_id(1, IdKind::AuditEvent, index + 1);
        assert_eq!(pending.id, op_id);
        assert_eq!(pending.expected_revision, expected_revision);
        assert_eq!(pending.expires_at, stored(5 + DAY));
        let row = operation(&pool, &op_id).await;
        assert_eq!(row.immutable_plan, stored_plan, "{write:?}");
        let kind = write.kind().as_str();
        assert_eq!(
            (
                row.tenant_id.as_deref(),
                row.actor_id.as_str(),
                row.kind.as_str(),
                row.expected_revision,
                row.outcome.as_str(),
                row.audit_id.as_str(),
            ),
            (
                None,
                "adm_sec",
                kind,
                expected_revision,
                "pending",
                create_event.as_str()
            )
        );
        let digest = DigestEnvelope {
            id: &op_id,
            tenant_id: None,
            actor_id: "adm_sec",
            kind,
            expected_revision,
            expires_at_us: micros(5 + DAY),
            plan: &stored_plan,
        }
        .digest()
        .unwrap();
        assert_eq!(pending.request_digest, digest);
        assert_eq!(row.request_digest, digest.as_bytes());
        expected_events.push(event(
            &create_event,
            "adm_sec",
            "administrative_operation.create",
            &op_id,
            (None, Some(1)),
            5,
        ));
        operations.push((write, pending, stored_plan));
    }
    assert_eq!(entry_rows(&pool).await, entries);
    assert_eq!(events(&pool).await, expected_events);

    for (write, pending, stored_plan) in &operations {
        let row = applied_entry(prepare_and_approve(&pool, KEY_SEC2, pending).await);
        let entry_id = stored_plan["entry_id"].as_str().unwrap();
        let status = match write {
            Write::Create(_, status) => *status,
            Write::Enable(_) => Status::Enabled,
        };
        let (action, revisions) = match write {
            Write::Create(..) => ("egress_allowlist_entry.create", (None, Some(1))),
            Write::Enable(_) => ("egress_allowlist_entry.enable", (Some(1), Some(2))),
        };
        assert_eq!(
            (
                row.id.as_str(),
                row.purpose,
                row.exact_destination.as_str(),
                row.status,
                row.revision,
            ),
            (
                entry_id,
                EgressPurpose::OidcDiscovery,
                stored_plan["exact_destination"].as_str().unwrap(),
                status,
                revisions.1.unwrap(),
            ),
            "{write:?}"
        );
        assert_eq!(entry(&pool, entry_id).await, row);
        let (approve_id, approve_event_id, write_event_id) = approval_ids(&pending.id, KEY_SEC2);
        expected_events.push(event(
            &approve_event_id,
            "adm_sec2",
            "administrative_operation.approve",
            &pending.id,
            (Some(1), Some(2)),
            10,
        ));
        expected_events.push(event(
            &write_event_id,
            "adm_sec",
            action,
            entry_id,
            revisions,
            10,
        ));
        let consumed = operation(&pool, &pending.id).await;
        assert_eq!(
            (
                consumed.outcome.as_str(),
                consumed.consumed_at,
                consumed.revision
            ),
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
            ("approve", "adm_sec2", Some(pending.id.as_str()), None)
        );
    }
    assert_eq!(events(&pool).await, expected_events);
    // Nothing else: two entries more, one changed.
    let mut written = entry_rows(&pool).await;
    written.retain(|row| !entries.contains(row));
    assert_eq!(written.len(), 3, "{written:?}");

    // Applied once.
    let before = snapshot(&pool).await;
    for (_, pending, _) in &operations {
        refused(
            prepare_and_approve(&pool, KEY_FIRST, pending).await,
            "NotApprovable(Consumed)",
        );
    }
    assert_eq!(snapshot(&pool).await, before);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// Only another enabled instance `security_admin` approves on the instance
/// path: the requester itself is `SelfApproval`; an instance `auditor`, a
/// tenant `trust_admin` and an unknown key are `Unauthorized`; an instance
/// `security_admin` on a tenant path is `NotFound`; a wrong echo is
/// `EchoMismatch`; each writes nothing and leaves the operation pending. A
/// requester that lost its role since is `RequesterNotAuthorized`.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_approver_is_another_instance_security_admin() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(2);
    let operations = [
        pending(&pool, &ids, Write::Create(CREATED, Status::Enabled)).await,
        pending(&pool, &ids, Write::Enable("egr_off")).await,
    ];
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
        // A tenant path never finds an instance operation.
        for (key, expected) in [(KEY_SEC2, "NotFound"), (KEY_TRUST, "Unauthorized")] {
            refused(
                prepare_approval(&pool, key, TENANT_A, &pending.id, ALLOWED, at(6)).await,
                expected,
            );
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
        let mut transaction = pool.begin().await.unwrap();
        let result = approve_in(
            &mut transaction,
            KEY_SEC2,
            TENANT_A,
            &prepared,
            &echo(pending),
            10,
        )
        .await;
        transaction.commit().await.unwrap();
        refused(result, "NotFound");
        let wrong = ApprovalEcho {
            expected_revision: pending.expected_revision + 1,
            ..echo(pending)
        };
        refused(
            approve(&pool, KEY_SEC2, &prepared, &wrong, 10).await,
            "EchoMismatch",
        );
    }
    assert_eq!(snapshot(&pool).await, before);
    for pending in &operations {
        assert_pending(&pool, &pending.id).await;
    }

    // The requester's instance binding disabled (a narrowing write, never
    // gated): its operations are no longer approvable.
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

/// A plan the stored state no longer admits is refused at the approval
/// with the direct write's error inside `Egress`, which the approve route
/// answers 409 `not_approvable` (no retry of the approve can succeed):
/// an enable whose entry was disabled since the request (`StaleRevision`:
/// the entry's status is no longer the plan's either, but the revision is
/// checked before the members, so the moved revision is the answer, not
/// `PlanIntegrity`), a create whose pair
/// was created since, a create whose pair was there at the request (a
/// duplicate create goes pending), a create whose entry ID was taken since
/// (each `AlreadyExists`). Nothing is written and each operation stays
/// pending, so the requester may still cancel it.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_stale_plan_is_not_approvable_and_stays_pending() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(3);
    let direct = SequentialIds::with_seed(4);
    let disabled = pending(&pool, &ids, Write::Enable("egr_disc")).await;
    let meanwhile = pending(&pool, &ids, Write::Create(CREATED, Status::Enabled)).await;
    let present = pending(&pool, &ids, Write::Create(DISCOVERY, Status::Enabled)).await;
    let taken = pending(&pool, &ids, Write::Create(CREATED2, Status::Enabled)).await;
    let taken_id = operation(&pool, &taken.id).await.immutable_plan["entry_id"]
        .as_str()
        .unwrap()
        .to_owned();

    disable(&pool, &direct, "egr_disc").await;
    set_gate(&pool, false).await;
    let applied = submit(
        &pool,
        &direct,
        KEY_SEC2,
        Write::Create(CREATED, Status::Disabled),
    )
    .await;
    assert!(matches!(applied, Ok(Gated::Applied(_))), "{applied:?}");
    set_gate(&pool, true).await;
    let elsewhere = EgressPurpose::TokenReview;
    seed_entry(&pool, &taken_id, elsewhere, CREATED3, Status::Disabled).await;

    let pair =
        "AlreadyExists { constraint: \"egress_allowlist_entry_purpose_exact_destination_key\" }";
    let id_taken = "AlreadyExists { constraint: \"egress_allowlist_entry_pkey\" }";
    let before = snapshot(&pool).await;
    for (pending, expected) in [
        (&disabled, "StaleRevision".to_owned()),
        (&meanwhile, pair.to_owned()),
        (&present, pair.to_owned()),
        (&taken, id_taken.to_owned()),
    ] {
        let err = prepare_and_approve(&pool, KEY_SEC2, pending)
            .await
            .expect_err(&pending.id);
        assert_eq!(
            format!("{err:?}"),
            format!("Egress(Registry({expected}))"),
            "{}",
            pending.id
        );
        assert_eq!(wire(&from_approval(&err)), (409, "not_approvable"));
        assert_pending(&pool, &pending.id).await;
    }
    assert_eq!(snapshot(&pool).await, before);
    // Still pending: the requester may cancel them.
    for pending in [&disabled, &meanwhile, &present, &taken] {
        revoke(&pool, true, KEY_SEC, &pending.id).await.unwrap();
    }
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// A plan the direct write refuses, inserted with its own digest (no
/// request writes one: the request runs the same checks first), is refused
/// at the approval with the direct write's error, 409 `not_approvable` on
/// the wire: a create's destination that fails the rule
/// (`InvalidDestination`), an enable of a missing entry (`NotFound`), an
/// enable of an entry whose stored destination fails the rule
/// (`InvalidStoredDestination`). An enable whose entry's purpose,
/// destination or status is not the plan's is `PlanIntegrity`. Nothing is
/// written and each operation stays pending.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_plan_the_direct_write_refuses_is_not_approvable() {
    let (db, pool) = seeded().await;
    // The pathless `token_review` URL of the A29 fixture: not the form the
    // URL parser serializes.
    let pathless = "https://k8s-a.example:6443";
    let review = EgressPurpose::TokenReview;
    seed_entry(&pool, "egr_bad", review, pathless, Status::Disabled).await;
    let discovery = "oidc_discovery";
    let not_approvable = (409, "not_approvable");
    let cases = [
        (
            "op_create_wildcard",
            "egress_allowlist_entry_create",
            0,
            plan("egr_new", discovery, "https://*.example/", "enabled"),
            "Egress(InvalidDestination)",
            Some(not_approvable),
        ),
        (
            "op_enable_missing",
            "egress_allowlist_entry_enable",
            1,
            plan("egr_missing", discovery, DISCOVERY_OFF, "disabled"),
            "Egress(Registry(NotFound))",
            Some(not_approvable),
        ),
        (
            "op_enable_pathless",
            "egress_allowlist_entry_enable",
            1,
            plan("egr_bad", "token_review", pathless, "disabled"),
            "Egress(InvalidStoredDestination)",
            Some(not_approvable),
        ),
        (
            "op_enable_purpose",
            "egress_allowlist_entry_enable",
            1,
            plan("egr_off", "token_review", DISCOVERY_OFF, "disabled"),
            "PlanIntegrity",
            None,
        ),
        (
            "op_enable_destination",
            "egress_allowlist_entry_enable",
            1,
            plan("egr_off", discovery, DISCOVERY, "disabled"),
            "PlanIntegrity",
            None,
        ),
        (
            "op_enable_status",
            "egress_allowlist_entry_enable",
            1,
            plan("egr_off", discovery, DISCOVERY_OFF, "enabled"),
            "PlanIntegrity",
            None,
        ),
    ];
    let mut echoes = Vec::new();
    for (id, kind, expected_revision, plan, _, _) in &cases {
        echoes.push(insert_raw(&pool, id, kind, *expected_revision, plan.clone()).await);
    }
    let before = snapshot(&pool).await;
    for ((id, _, _, _, expected, on_wire), echo) in cases.iter().zip(&echoes) {
        let prepared = prepare(&pool, KEY_SEC2, id).await.unwrap();
        let err = approve(&pool, KEY_SEC2, &prepared, echo, 10)
            .await
            .expect_err(id);
        assert_eq!(format!("{err:?}"), *expected, "{id}");
        if let Some(on_wire) = on_wire {
            assert_eq!(wire(&from_approval(&err)), *on_wire, "{id}");
        }
        assert_pending(&pool, id).await;
    }
    assert_eq!(snapshot(&pool).await, before);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The guard refuses a plain write of a plan; a plan written past it is
/// `PlanIntegrity` at the approval, before any write, whether it was
/// written before or after the preparation; a stored plan with a member
/// more is `PlanIntegrity` even with its own digest.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_plan_written_past_its_guard_is_plan_integrity() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(5);
    let create = pending(&pool, &ids, Write::Create(CREATED, Status::Disabled)).await;
    let enable = pending(&pool, &ids, Write::Enable("egr_off")).await;
    let before = snapshot(&pool).await;
    let err = sqlx::query(
        "UPDATE administrative_operation SET immutable_plan = '{}'::jsonb, \
         revision = revision + 1 WHERE id = $1",
    )
    .bind(&create.id)
    .execute(&pool)
    .await
    .unwrap_err();
    let code = err.as_database_error().and_then(|e| e.code());
    assert_eq!(code.as_deref(), Some("SK001"), "{err}");
    assert_eq!(snapshot(&pool).await, before);

    // After the preparation: an enabled entry in place of a disabled one,
    // another destination, another entry.
    let mut enabled = operation(&pool, &create.id).await.immutable_plan;
    enabled.insert("status".into(), "enabled".into());
    let mut other_destination = operation(&pool, &create.id).await.immutable_plan;
    other_destination.insert("exact_destination".into(), CREATED2.into());
    let mut other_entry = operation(&pool, &enable.id).await.immutable_plan;
    other_entry.insert("entry_id".into(), "egr_disc".into());
    for (pending, plan) in [
        (&create, enabled),
        (&create, other_destination),
        (&enable, other_entry),
    ] {
        let prepared = prepare(&pool, KEY_SEC2, &pending.id).await.unwrap();
        rewrite_plan(&pool, &pending.id, plan).await;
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

    // A member more, with its own digest.
    let mut extra = plan("egr_extra", "oidc_discovery", CREATED3, "enabled");
    extra.insert("tenant_id".into(), "ten_a".into());
    insert_raw(&pool, "op_extra", "egress_allowlist_entry_create", 0, extra).await;
    refused(prepare(&pool, KEY_SEC2, "op_extra").await, "PlanIntegrity");
    assert_pending(&pool, "op_extra").await;
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// An operation approved at its expiry or after is `NotApprovable(Expired)`
/// and writes nothing. The requester cancels and another instance
/// `security_admin` rejects; neither the other way round, nor an `auditor`
/// or a `trust_admin`. A cancelled or rejected operation is not
/// approvable, and nothing of the write exists.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_expired_cancelled_or_rejected_operation_is_not_approvable() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(6);
    let entries = entry_rows(&pool).await;
    let writes = [
        Write::Create(CREATED, Status::Enabled),
        Write::Enable("egr_off"),
    ];
    for write in writes {
        let expired = pending(&pool, &ids, write).await;
        let prepared = prepare(&pool, KEY_SEC2, &expired.id).await.unwrap();
        let before = snapshot(&pool).await;
        for now in [5 + DAY, 6 + DAY] {
            refused(
                approve(&pool, KEY_SEC2, &prepared, &echo(&expired), now).await,
                "NotApprovable(Expired)",
            );
        }
        assert_eq!(snapshot(&pool).await, before);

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
        assert_eq!(snapshot(&pool).await, before, "{write:?}");
    }
    assert_eq!(entry_rows(&pool).await, entries);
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

/// The approval of the operation `op` with `echo` by [`KEY_SEC2`] on
/// `scope`, prepared now, on its own connection, in a transaction
/// committed either way; returns the backend PID and the task.
async fn spawn_approve(
    pool: &PgPool,
    scope: ApprovalScope<'static>,
    op: &str,
    echo: ApprovalEcho,
) -> (i32, JoinHandle<Result<Applied, ApprovalError>>) {
    let prepared = prepare_approval(pool, KEY_SEC2, scope, op, ALLOWED, at(6))
        .await
        .unwrap();
    let (mut connection, pid) = connection(pool).await;
    let task = tokio::spawn(async move {
        let mut transaction = connection.begin().await.unwrap();
        let result = approve_in(&mut transaction, KEY_SEC2, scope, &prepared, &echo, 10).await;
        transaction.commit().await.unwrap();
        connection.close().await.unwrap();
        result
    });
    (pid, task)
}

async fn joined<T>(task: JoinHandle<T>) -> T {
    tokio::time::timeout(Duration::from_secs(30), task)
        .await
        .unwrap()
        .unwrap()
}

/// The approval locks the entry of an enable after the operation row:
/// waiting for the operation row, it holds no lock on the entry. Once it
/// has the entry (`FOR NO KEY UPDATE`, which a `FOR SHARE` waits for too),
/// an enable's approval and a disable of the same entry serialize on it: a
/// disable committed first makes the approval `StaleRevision` (the
/// operation left pending); an approval committed first makes the disable
/// at the old revision `StaleRevision`.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_enable_approval_and_a_disable_serialize_on_the_entry() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(7);
    let enable_off = pending(&pool, &ids, Write::Enable("egr_off")).await;
    let enable_on = pending(&pool, &ids, Write::Enable("egr_disc")).await;
    let entry_table = "egress_allowlist_entry";

    // Waiting for the operation row, the approval has not locked the entry.
    let (mut holder, holder_pid) = connection(&pool).await;
    sqlx::query("BEGIN").execute(&mut holder).await.unwrap();
    sqlx::query("SELECT FROM administrative_operation WHERE id = $1 FOR NO KEY UPDATE")
        .bind(&enable_off.id)
        .execute(&mut holder)
        .await
        .unwrap();
    let (pid, task) = spawn_approve(&pool, INSTANCE, &enable_off.id, echo(&enable_off)).await;
    wait_until_blocked(&pool, pid, holder_pid, &task).await;
    assert!(!conflicts(&pool, entry_table, "egr_off", "FOR UPDATE").await);
    sqlx::query("ROLLBACK").execute(&mut holder).await.unwrap();
    let row = applied_entry(joined(task).await);
    assert_eq!((row.status, row.revision), (Status::Enabled, 2));

    // A disable holds the entry until it commits; the approval waits for
    // it, then finds the revision moved.
    let request = AdminRequest {
        public_identity: KEY_SEC2,
        ids: &ids,
        now: at(8),
    };
    let mut transaction = holder.begin().await.unwrap();
    admin::disable_egress_entry(&mut transaction, &request, "egr_disc", 1)
        .await
        .unwrap();
    let (pid, task) = spawn_approve(&pool, INSTANCE, &enable_on.id, echo(&enable_on)).await;
    wait_until_blocked(&pool, pid, holder_pid, &task).await;
    transaction.commit().await.unwrap();
    refused(joined(task).await, "Egress(Registry(StaleRevision))");
    assert_pending(&pool, &enable_on.id).await;
    let row = entry(&pool, "egr_disc").await;
    assert_eq!((row.status, row.revision), (Status::Disabled, 2));

    // The approval holds the entry until it commits, `FOR NO KEY UPDATE`,
    // which a `FOR SHARE` waits for too; a disable at the revision it read
    // waits for it, then finds the revision moved.
    let enable_on = pending(&pool, &ids, Write::Enable("egr_disc2")).await;
    let prepared = prepare(&pool, KEY_SEC2, &enable_on.id).await.unwrap();
    let mut transaction = holder.begin().await.unwrap();
    let echoed = echo(&enable_on);
    let row = applied_entry(
        approve_in(&mut transaction, KEY_SEC2, INSTANCE, &prepared, &echoed, 10).await,
    );
    assert_eq!((row.status, row.revision), (Status::Enabled, 2));
    for strength in ["FOR NO KEY UPDATE", "FOR SHARE"] {
        assert!(conflicts(&pool, entry_table, "egr_disc2", strength).await);
    }
    let (mut other, other_pid) = connection(&pool).await;
    let task = tokio::spawn(async move {
        let ids = SequentialIds::with_seed(8);
        let request = AdminRequest {
            public_identity: KEY_SEC2,
            ids: &ids,
            now: at(12),
        };
        let mut transaction = other.begin().await.unwrap();
        let result = admin::disable_egress_entry(&mut transaction, &request, "egr_disc2", 1).await;
        transaction.commit().await.unwrap();
        other.close().await.unwrap();
        result
    });
    wait_until_blocked(&pool, other_pid, holder_pid, &task).await;
    transaction.commit().await.unwrap();
    refused(joined(task).await, "Registry(StaleRevision)");
    let row = entry(&pool, "egr_disc2").await;
    assert_eq!((row.status, row.revision), (Status::Enabled, 2));
    assert_eq!(operation(&pool, &enable_on.id).await.outcome, "applied");
    holder.close().await.unwrap();
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// An egress approval reads no policy row (the toggle and the signature
/// algorithm policy are not its concern) and no tenant row: while an
/// applied, uncommitted approval of a create and of an enable holds its
/// locks, another transaction locks the policy row and the tenant
/// `FOR UPDATE` (which waits for any row lock) at once.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_egress_approval_locks_no_policy_or_tenant_row() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(14);
    for write in [
        Write::Create(CREATED, Status::Enabled),
        Write::Enable("egr_off"),
    ] {
        let pending = pending(&pool, &ids, write).await;
        let prepared = prepare(&pool, KEY_SEC2, &pending.id).await.unwrap();
        let mut transaction = pool.begin().await.unwrap();
        let echoed = echo(&pending);
        applied_entry(
            approve_in(&mut transaction, KEY_SEC2, INSTANCE, &prepared, &echoed, 10).await,
        );
        let mut other = pool.begin().await.unwrap();
        for statement in [
            "SELECT FROM instance_security_policy FOR UPDATE NOWAIT",
            "SELECT FROM tenant FOR UPDATE NOWAIT",
        ] {
            let done = sqlx::query(statement)
                .execute(&mut *other)
                .await
                .unwrap_or_else(|err| panic!("{write:?}: {statement}: {err:?}"));
            assert_eq!(done.rows_affected(), 1, "{write:?}: {statement}");
        }
        other.rollback().await.unwrap();
        transaction.rollback().await.unwrap();
        revoke(&pool, true, KEY_SEC, &pending.id).await.unwrap();
    }
    db.drop([pool]).await;
}

/// An `oidc_discovery` source of `ten_a` with `discovery_url`.
fn oidc(id: &str, discovery_url: &str) -> NewTrustSource {
    NewTrustSource {
        id: id.into(),
        tenant_id: "ten_a".into(),
        name: format!("source-{id}"),
        kind: TrustSourceKind::OidcDiscovery,
        exact_issuer: format!("https://{id}.example"),
        discovery_url: Some(discovery_url.into()),
        jwks_keyset_id: None,
        cluster_id: None,
        token_review_endpoint: None,
        ca_bundle_ref: None,
        ca_fingerprint: None,
        reviewer_credential_ref: None,
        review_timeout_ms: None,
        audiences: vec!["https://identity.example.com".into()],
        algorithms: Some(vec!["RS256".into()]),
        proof_bounds: object(json!({"max_ttl_s": 600})),
        assertion_profile: AssertionProfile::OnDemandJwt,
        stale_revocation_acknowledged: None,
        replay_mode: ReplayMode::SingleUse,
        status: Status::Enabled,
    }
}

/// A source create of `discovery_url` by [`KEY_TRUST`] as the operation
/// `op`, in a transaction committed either way.
async fn request_source(
    pool: &PgPool,
    op: &str,
    discovery_url: &str,
) -> Result<Gated<TrustSource>, SourceWriteError> {
    let event_id = format!("evt_{op}");
    let submission = Submission {
        public_identity: KEY_TRUST,
        acknowledge_widening: true,
        operation_id: op,
        event_id: &event_id,
        now: at(5),
    };
    let mut transaction = pool.begin().await.unwrap();
    let result =
        submit_create_source(&mut transaction, &submission, &oidc(op, discovery_url)).await;
    transaction.commit().await.unwrap();
    result
}

/// [`request_source`], which must be pending.
async fn pending_source(pool: &PgPool, op: &str, discovery_url: &str) -> PendingOperation {
    match request_source(pool, op, discovery_url).await {
        Ok(Gated::Pending(pending)) => pending,
        other => panic!("{op} not pending: {other:?}"),
    }
}

/// A source request reads the committed entry, never a pending egress
/// operation (the A05 distinction of
/// `docs/proposals/egress-gated-operation-kinds.md`, section 7): with a
/// duplicate create of its destination pending, a source on an enabled
/// entry is accepted (pending under the gate), and one on a disabled entry
/// is refused with `EgressNotAllowed`; the duplicate's approval is
/// `AlreadyExists` and changes nothing. A destination with no entry stays
/// refused while its create is pending, and after the approval of a
/// disabled create too: a disabled entry allows nothing.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_source_request_reads_the_committed_entry_not_a_pending_create() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(15);
    let not_allowed = "EgressNotAllowed { member: \"discovery_url\" }";
    let on_enabled = pending(&pool, &ids, Write::Create(DISCOVERY, Status::Enabled)).await;
    let on_disabled = pending(&pool, &ids, Write::Create(DISCOVERY_OFF, Status::Enabled)).await;
    let disabled_create = pending(&pool, &ids, Write::Create(CREATED, Status::Disabled)).await;

    pending_source(&pool, "op_src_enabled", DISCOVERY).await;
    refused(
        request_source(&pool, "op_src_disabled", DISCOVERY_OFF).await,
        not_allowed,
    );
    refused(
        request_source(&pool, "op_src_created", CREATED).await,
        not_allowed,
    );

    let pair = "Egress(Registry(AlreadyExists { constraint: \
                \"egress_allowlist_entry_purpose_exact_destination_key\" }))";
    for duplicate in [&on_enabled, &on_disabled] {
        let before = snapshot(&pool).await;
        refused(prepare_and_approve(&pool, KEY_SEC2, duplicate).await, pair);
        assert_eq!(snapshot(&pool).await, before);
        assert_pending(&pool, &duplicate.id).await;
    }
    let row = applied_entry(prepare_and_approve(&pool, KEY_SEC2, &disabled_create).await);
    assert_eq!(
        (row.exact_destination.as_str(), row.status),
        (CREATED, Status::Disabled)
    );
    for (op, destination) in [
        ("op_src_disabled_after", DISCOVERY_OFF),
        ("op_src_created_after", CREATED),
    ] {
        refused(request_source(&pool, op, destination).await, not_allowed);
    }
    pending_source(&pool, "op_src_enabled_after", DISCOVERY).await;
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// A FRESH source request for a disabled entry's destination, while an
/// enable of that entry is pending, is refused (`EgressNotAllowed`) and
/// writes nothing: only the committed entry counts. This is the new
/// submission, distinct from retrying the approval of a source request
/// that already exists (proposal section 7). After the enable commits, a
/// fresh submission is accepted and pending under the gate.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_fresh_source_request_is_refused_while_an_enable_is_pending_then_accepted() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(16);
    let enable = pending(&pool, &ids, Write::Enable("egr_off")).await;

    let before = snapshot(&pool).await;
    refused(
        request_source(&pool, "op_src_fresh_before", DISCOVERY_OFF).await,
        "EgressNotAllowed { member: \"discovery_url\" }",
    );
    assert_eq!(snapshot(&pool).await, before);
    assert_pending(&pool, &enable.id).await;

    let row = applied_entry(prepare_and_approve(&pool, KEY_SEC2, &enable).await);
    assert_eq!(
        (row.exact_destination.as_str(), row.status),
        (DISCOVERY_OFF, Status::Enabled)
    );
    pending_source(&pool, "op_src_fresh_after", DISCOVERY_OFF).await;
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// An enable's approval checks the locked row's destination before its
/// compare-and-set, so nothing the update would do can stand in for
/// `InvalidStoredDestination`: with a trigger that refuses every update of
/// an entry, the approval of an entry with a valid destination fails at the
/// update (an `Egress(Registry(..))` error), and of one whose stored
/// destination fails the rule, at its revision and as planned, is
/// `InvalidStoredDestination`. Both stay pending.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_enable_approval_checks_the_stored_destination_before_its_update() {
    let (db, pool) = seeded().await;
    let pathless = "https://k8s-a.example:6443";
    let review = EgressPurpose::TokenReview;
    seed_entry(&pool, "egr_bad", review, pathless, Status::Disabled).await;
    let kind = "egress_allowlist_entry_enable";
    let bad = plan("egr_bad", "token_review", pathless, "disabled");
    let good = plan("egr_off", "oidc_discovery", DISCOVERY_OFF, "disabled");
    let bad_echo = insert_raw(&pool, "op_enable_bad", kind, 1, bad).await;
    let good_echo = insert_raw(&pool, "op_enable_good", kind, 1, good).await;
    sqlx::raw_sql(
        "CREATE FUNCTION refuse_entry_update() RETURNS trigger LANGUAGE plpgsql AS \
         $$ BEGIN RAISE EXCEPTION 'every entry update is refused here'; END $$; \
         CREATE TRIGGER refuse_entry_update BEFORE UPDATE ON egress_allowlist_entry \
         FOR EACH ROW EXECUTE FUNCTION refuse_entry_update();",
    )
    .execute(&pool)
    .await
    .unwrap();
    let before = snapshot(&pool).await;
    let prepared = prepare(&pool, KEY_SEC2, "op_enable_good").await.unwrap();
    let err = approve(&pool, KEY_SEC2, &prepared, &good_echo, 10)
        .await
        .expect_err("the trigger refuses the update");
    assert!(
        format!("{err:?}").starts_with("Egress(Registry("),
        "{err:?}"
    );
    let prepared = prepare(&pool, KEY_SEC2, "op_enable_bad").await.unwrap();
    refused(
        approve(&pool, KEY_SEC2, &prepared, &bad_echo, 10).await,
        "Egress(InvalidStoredDestination)",
    );
    assert_eq!(snapshot(&pool).await, before);
    for op in ["op_enable_good", "op_enable_bad"] {
        assert_pending(&pool, op).await;
    }
    sqlx::raw_sql(
        "DROP TRIGGER refuse_entry_update ON egress_allowlist_entry; \
         DROP FUNCTION refuse_entry_update();",
    )
    .execute(&pool)
    .await
    .unwrap();
    db.drop([pool]).await;
}

/// A source approval and an enable's approval of the same entry do not
/// deadlock, whichever locks the entry first: the source approval reads it
/// `FOR SHARE` and the enable's approval takes it `FOR NO KEY UPDATE`, each
/// after its own operation row, so the second waits for the first and both
/// apply.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_source_approval_and_an_enable_approval_do_not_deadlock() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(9);
    let (mut holder, holder_pid) = connection(&pool).await;

    // The enable's approval first.
    let source = pending_source(&pool, "op_src_after", DISCOVERY2).await;
    let enable = pending(&pool, &ids, Write::Enable("egr_disc2")).await;
    let prepared = prepare(&pool, KEY_SEC2, &enable.id).await.unwrap();
    let mut transaction = holder.begin().await.unwrap();
    let echoed = echo(&enable);
    let row = applied_entry(
        approve_in(&mut transaction, KEY_SEC2, INSTANCE, &prepared, &echoed, 10).await,
    );
    assert_eq!(row.revision, 2);
    let (pid, task) = spawn_approve(&pool, TENANT_A, &source.id, echo(&source)).await;
    wait_until_blocked(&pool, pid, holder_pid, &task).await;
    transaction.commit().await.unwrap();
    let applied = joined(task).await;
    assert!(matches!(applied, Ok(Applied::Source(_))), "{applied:?}");

    // The source approval first.
    let source = pending_source(&pool, "op_src_before", DISCOVERY).await;
    let enable = pending(&pool, &ids, Write::Enable("egr_disc")).await;
    let prepared = prepare_approval(&pool, KEY_SEC2, TENANT_A, &source.id, ALLOWED, at(6))
        .await
        .unwrap();
    let mut transaction = holder.begin().await.unwrap();
    let echoed = echo(&source);
    let applied = approve_in(&mut transaction, KEY_SEC2, TENANT_A, &prepared, &echoed, 10).await;
    assert!(matches!(applied, Ok(Applied::Source(_))), "{applied:?}");
    let (pid, task) = spawn_approve(&pool, INSTANCE, &enable.id, echo(&enable)).await;
    wait_until_blocked(&pool, pid, holder_pid, &task).await;
    transaction.commit().await.unwrap();
    let row = applied_entry(joined(task).await);
    assert_eq!((row.id.as_str(), row.revision), ("egr_disc", 2));

    for id in ["op_src_after", "op_src_before"] {
        assert_eq!(operation(&pool, id).await.outcome, "applied");
    }
    holder.close().await.unwrap();
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// Every request, approval, cancel and reject of an egress kind applies as
/// the runtime role of `docs/proposals/runtime-role-split.md`.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn every_egress_kind_applies_as_the_runtime_role() {
    let (mut db, pool) = seeded().await;
    let runtime = db.runtime_pool().await;
    let ids = SequentialIds::with_seed(10);
    for write in [
        Write::Create(CREATED, Status::Enabled),
        Write::Enable("egr_off"),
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
        applied_entry(prepare_and_approve(&runtime, KEY_SEC2, &applied).await);
    }
    assert_chain_intact(&pool).await;
    db.drop([pool, runtime]).await;
}

const OPS: &str = "/admin/v1/operations";

/// `body` (none when `None`) sent by `key` to `method route` through the
/// tests' fake acceptor: the status and the JSON body.
async fn send(
    router: &Router,
    key: &str,
    method: Method,
    route: &str,
    body: Option<&Value>,
) -> (StatusCode, Value) {
    let request = Request::builder()
        .method(method)
        .uri(route)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.map(Value::to_string).unwrap_or_default()))
        .unwrap();
    let response = router
        .clone()
        .oneshot(with_admin_peer(request, key))
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

/// The approve of the operation `op` by `key` through the admin router's
/// instance approve route, echoing the digest and revision the operation
/// read route serves.
async fn approve_route(router: &Router, key: &str, op: &str) -> (StatusCode, Value) {
    let (status, operation) =
        send(router, KEY_SEC2, Method::GET, &format!("{OPS}/{op}"), None).await;
    assert_eq!(status, StatusCode::OK, "{operation}");
    let echo = json!({
        "request_digest": operation["request_digest"],
        "expected_revision": operation["expected_revision"],
    });
    let route = format!("{OPS}/{op}/approve");
    send(router, key, Method::POST, &route, Some(&echo)).await
}

/// Over the admin router's approve route, another instance
/// `security_admin` approves a pending create and a pending enable and
/// receives the entry, exactly `{"result":"applied","operation_id":...,
/// "object":...}` with the entry as the tenant-free instance view shows it;
/// the requester is refused (403), and a stale enable is 409
/// `not_approvable`, left pending.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_approve_route_answers_the_approved_entry() {
    let (db, pool) = seeded().await;
    let ids = SequentialIds::with_seed(11);
    let create = pending(&pool, &ids, Write::Create(CREATED, Status::Enabled)).await;
    let enable = pending(&pool, &ids, Write::Enable("egr_off")).await;
    let stale = pending(&pool, &ids, Write::Enable("egr_disc")).await;
    disable(&pool, &SequentialIds::with_seed(12), "egr_disc").await;
    let state = AdminState::new(pool.clone(), Arc::new(Fixed(at(10))))
        .with_ids(Arc::new(SequentialIds::with_seed(13)));
    let router = admin_router(state);
    let entry_id = nth_id(11, IdKind::EgressEntry, 1);
    for (pending, object) in [
        (
            &create,
            json!({
                "id": entry_id,
                "purpose": "oidc_discovery",
                "exact_destination": CREATED,
                "status": "enabled",
                "revision": 1,
            }),
        ),
        (
            &enable,
            json!({
                "id": "egr_off",
                "purpose": "oidc_discovery",
                "exact_destination": DISCOVERY_OFF,
                "status": "enabled",
                "revision": 2,
            }),
        ),
    ] {
        let (status, body) = approve_route(&router, KEY_SEC, &pending.id).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_pending(&pool, &pending.id).await;
        let (status, body) = approve_route(&router, KEY_SEC2, &pending.id).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            body,
            json!({
                "result": "applied",
                "operation_id": pending.id,
                "object": object,
            })
        );
        assert_eq!(operation(&pool, &pending.id).await.outcome, "applied");
    }
    let row = entry(&pool, &entry_id).await;
    assert_eq!((row.status, row.revision), (Status::Enabled, 1));

    let before = snapshot(&pool).await;
    let (status, body) = approve_route(&router, KEY_SEC2, &stale.id).await;
    assert_eq!(
        (status, body),
        (StatusCode::CONFLICT, json!({ "error": "not_approvable" }))
    );
    assert_pending(&pool, &stale.id).await;
    assert_eq!(snapshot(&pool).await, before);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}
