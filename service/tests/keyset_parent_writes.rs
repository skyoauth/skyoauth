//! The keyset writes of `crate::trust::keyset_parent` on a real database
//! (A1): `submit_create_keyset` and `submit_update_keyset` through the
//! second-approver gate. A create is widening, enabled or disabled, and a
//! re-enable (a disabled keyset made enabled, renamed or not) too; every
//! other update (a rename, a disable, both, an unchanged write) applies at
//! once with the outcome `success` and no acknowledgement. The pending
//! `trust_keyset_create` and `trust_keyset_enable` operations and their
//! approval: applied by a distinct instance `security_admin`, never by the
//! requester, and refused, with nothing written, in a disabled tenant, at a
//! moved revision and for a name taken since the request. `single_actor_mode`,
//! a missing acknowledgement, another tenant's keyset, the audit events and
//! their outcomes, the admin API's approve route rendering the keyset, and
//! the runtime role. Then (A2) the isolation check, a missing policy row,
//! the order of the acknowledgement and the tenant's status, the lock order
//! (the tenant row before the keyset row), a re-enable plan's
//! `prior_name`, and the admin API's keyset routes
//! (`/admin/v1/tenants/{tenant}/keysets` and `.../keysets/{keyset}`), also
//! as the runtime role, their reads with no write privilege (A3).
//!
//! Every helper commits the outer transaction even when the call returned
//! an error, so each refusal also shows that the call's savepoint left
//! nothing behind ([`snapshot`]).
//!
//! The tenants, keysets, operators and policy row are seeded with plain
//! SQL. The database tests need `SKYOAUTH_IT_DATABASE_URL` (see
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
use serde_json::{Value, json};
use skyoauth_service::{
    admin_http::{AdminState, admin_router, test_support::with_admin_peer},
    ids::test_support::SequentialIds,
    jwk::{Algorithm, DEFAULT_ALLOWED_ALGORITHMS},
    operation::{
        Applied, ApprovalEcho, ApprovalError, ApprovalIds, ApprovalScope, Clock, Gated,
        OperationKind, PendingOperation, PreparedApproval, Submission, approve_operation,
        prepare_approval,
    },
    persistence::{
        self, PgPool,
        registry::{
            AuditActor, ChainVerdict, NewTrustKeyset, Status, TrustKeyset, TrustKeysetChanges,
            verify_audit_chain,
        },
    },
    trust::{KeysetWriteError, submit_create_keyset, submit_update_keyset},
};
use sqlx::{AssertSqlSafe, Postgres, Transaction};
use tower::ServiceExt;

const INSTANCE_ID: &str = "019a9f3c-5b2e-7c41-9d8e-0123456789ab";
const T0: u64 = 1_790_000_000_123_456;
/// One hour in microseconds: the admin router's clock is `T0` plus this.
const HOUR: u64 = 3_600_000_000;
const TEN_A: ApprovalScope<'static> = ApprovalScope::Tenant("ten_a");
const ALLOWED: &[Algorithm] = DEFAULT_ALLOWED_ALGORITHMS;
const OP_A: &str = "/admin/v1/tenants/ten_a/operations";

/// `ten_a`'s `trust_admin`: the requester.
const KEY_TRUST: &str = "spki-sha256:trust";
/// `ten_a`'s other `trust_admin`.
const KEY_OTHER: &str = "spki-sha256:other";
/// `ten_a`'s `trust_admin` who is also an instance `security_admin`: the
/// one actor of `single_actor_mode`.
const KEY_BOTH: &str = "spki-sha256:both";
/// `ten_b`'s `trust_admin`.
const KEY_TRUST_B: &str = "spki-sha256:trust_b";
/// Instance `security_admin`s without a tenant role: the approvers.
const KEY_SEC: &str = "spki-sha256:sec";
const KEY_SEC2: &str = "spki-sha256:sec2";

fn at(micros: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_micros(T0 + micros)
}

fn micros(micros: u64) -> i64 {
    i64::try_from(T0 + micros).unwrap()
}

/// The approvals' clock and the admin router's: one hour after `T0`.
struct FixedClock;

impl Clock for FixedClock {
    fn now(&self) -> SystemTime {
        at(HOUR)
    }
}

/// The seeded database (plain SQL): the policy row (revision 1,
/// `widening_second_approver` on, `single_actor_mode` off), the tenants
/// `ten_a` (the enabled keysets `ks_on` and `ks_x`, the disabled `ks_off`)
/// and `ten_b` (the enabled `ks_b`), and the operators of the `KEY_*`
/// constants, each with one credential `crd_<admin>`.
async fn seeded() -> (TestDb, PgPool) {
    let db = TestDb::create().await;
    let pool = db.pool().await;
    persistence::migrate(&pool).await.unwrap();
    sqlx::query(
        "INSERT INTO instance_security_policy \
           (instance_id, widening_second_approver, single_actor_mode) VALUES ($1, true, false)",
    )
    .bind(INSTANCE_ID)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::raw_sql(
        "INSERT INTO tenant (id, name, secret_namespace, status) VALUES \
           ('ten_a', 'Tenant A', 'ns_a', 'enabled'), \
           ('ten_b', 'Tenant B', 'ns_b', 'enabled'); \
         INSERT INTO trust_keyset (id, tenant_id, name, status) VALUES \
           ('ks_on', 'ten_a', 'keyset-on', 'enabled'), \
           ('ks_x', 'ten_a', 'keyset-x', 'enabled'), \
           ('ks_off', 'ten_a', 'keyset-off', 'disabled'), \
           ('ks_b', 'ten_b', 'keyset-b', 'enabled');",
    )
    .execute(&pool)
    .await
    .unwrap();
    let a = Some("ten_a");
    for (admin, key, role, tenant) in [
        ("adm_trust", KEY_TRUST, "trust_admin", a),
        ("adm_other", KEY_OTHER, "trust_admin", a),
        ("adm_both", KEY_BOTH, "trust_admin", a),
        ("adm_trust_b", KEY_TRUST_B, "trust_admin", Some("ten_b")),
        ("adm_sec", KEY_SEC, "security_admin", None),
        ("adm_sec2", KEY_SEC2, "security_admin", None),
    ] {
        sqlx::query(
            "INSERT INTO admin_identity (id, status, created_at) \
             VALUES ($1, 'enabled', timestamptz 'epoch' + $2 * interval '1 microsecond')",
        )
        .bind(admin)
        .bind(micros(0))
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO admin_credential \
               (id, admin_id, public_identity, key_algorithm, trust_anchor_ref, status) \
             VALUES ($1, $2, $3, 'ed25519', 'deployment/operator-ca', 'enabled')",
        )
        .bind(format!("crd_{admin}"))
        .bind(admin)
        .bind(key)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO admin_role_binding (id, admin_id, role, tenant_id, status) \
             VALUES ($1, $2, $3, $4, 'enabled')",
        )
        .bind(format!("rb_{admin}"))
        .bind(admin)
        .bind(role)
        .bind(tenant)
        .execute(&pool)
        .await
        .unwrap();
    }
    sqlx::query(
        "INSERT INTO admin_role_binding (id, admin_id, role, tenant_id, status) \
         VALUES ('rb_adm_both_sec', 'adm_both', 'security_admin', NULL, 'enabled')",
    )
    .execute(&pool)
    .await
    .unwrap();
    (db, pool)
}

/// Both flags of the policy row, as an operator write and the startup
/// mirror would set them.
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

/// `status` set on the tenant `id` with plain SQL (its revision advanced).
async fn set_tenant(pool: &PgPool, id: &str, status: &str) {
    sqlx::query("UPDATE tenant SET status = $2, revision = revision + 1 WHERE id = $1")
        .bind(id)
        .bind(status)
        .execute(pool)
        .await
        .unwrap();
}

#[track_caller]
fn refused<T: Debug, E: Debug>(result: Result<T, E>, expected: &str) {
    match result {
        Ok(value) => panic!("expected {expected}, got Ok({value:?})"),
        Err(err) => assert_eq!(format!("{err:?}"), expected),
    }
}

fn submission<'a>(key: &'a str, op: &'a str, event_id: &'a str, ack: bool) -> Submission<'a> {
    Submission {
        public_identity: key,
        acknowledge_widening: ack,
        operation_id: op,
        event_id,
        now: at(0),
    }
}

fn new_keyset(tenant_id: &str, id: &str, name: &str, status: Status) -> NewTrustKeyset {
    NewTrustKeyset {
        id: id.into(),
        tenant_id: tenant_id.into(),
        name: name.into(),
        status,
    }
}

type Written = Result<Gated<TrustKeyset>, KeysetWriteError>;

/// [`submit_create_keyset`] of `new` by `key` as the operation `op` (event
/// `evt_<op>`), in a transaction committed either way.
async fn create(pool: &PgPool, key: &str, op: &str, ack: bool, new: &NewTrustKeyset) -> Written {
    let event_id = format!("evt_{op}");
    let mut transaction = pool.begin().await.unwrap();
    let result =
        submit_create_keyset(&mut transaction, &submission(key, op, &event_id, ack), new).await;
    transaction.commit().await.unwrap();
    result
}

/// [`submit_update_keyset`] of the keyset `id` of `tenant` at `revision`
/// to `name` and `status`, as [`create`].
async fn update(
    pool: &PgPool,
    key: &str,
    op: &str,
    ack: bool,
    (tenant, id, revision): (&str, &str, i64),
    name: &str,
    status: Status,
) -> Written {
    let event_id = format!("evt_{op}");
    let mut transaction = pool.begin().await.unwrap();
    let result = submit_update_keyset(
        &mut transaction,
        &submission(key, op, &event_id, ack),
        tenant,
        id,
        revision,
        &TrustKeysetChanges {
            name: name.into(),
            status,
        },
    )
    .await;
    transaction.commit().await.unwrap();
    result
}

#[track_caller]
fn pending(result: Written) -> PendingOperation {
    match result {
        Ok(Gated::Pending(pending)) => pending,
        other => panic!("not pending: {other:?}"),
    }
}

#[track_caller]
fn applied(result: Written) -> TrustKeyset {
    match result {
        Ok(Gated::Applied(keyset)) => keyset,
        other => panic!("not applied: {other:?}"),
    }
}

/// The keyset as written: its tenant, name, status and revision.
fn row(keyset: &TrustKeyset) -> (&str, &str, Status, i64) {
    (
        keyset.tenant_id.as_str(),
        keyset.name.as_str(),
        keyset.status,
        keyset.revision,
    )
}

/// The stored keyset `id`: its tenant, name, status and revision.
async fn stored(pool: &PgPool, id: &str) -> Option<(String, String, String, i64)> {
    sqlx::query_as("SELECT tenant_id, name, status, revision FROM trust_keyset WHERE id = $1")
        .bind(id)
        .fetch_optional(pool)
        .await
        .unwrap()
}

fn stored_as(
    tenant: &str,
    name: &str,
    status: &str,
    revision: i64,
) -> Option<(String, String, String, i64)> {
    Some((tenant.into(), name.into(), status.into(), revision))
}

/// An audit event as stored: ID, tenant, actor, action, object, revisions
/// and outcome.
type Event = (
    String,
    Option<String>,
    String,
    String,
    String,
    Option<i64>,
    Option<i64>,
    String,
);

fn event(
    id: &str,
    actor: &str,
    action: &str,
    object_id: &str,
    revisions: (Option<i64>, Option<i64>),
    outcome: &str,
) -> Event {
    (
        id.into(),
        Some("ten_a".into()),
        AuditActor::Operator(actor.into()).canonical_json(),
        action.into(),
        object_id.into(),
        revisions.0,
        revisions.1,
        outcome.into(),
    )
}

/// Every event, in sequence order.
async fn events(pool: &PgPool) -> Vec<Event> {
    sqlx::query_as(
        "SELECT id, tenant_id, actor, action, object_id, previous_revision, new_revision, \
         outcome FROM audit_event ORDER BY sequence",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

async fn last_event(pool: &PgPool) -> Event {
    events(pool).await.pop().unwrap()
}

async fn assert_chain_intact(pool: &PgPool) {
    let mut connection = pool.acquire().await.unwrap();
    assert!(matches!(
        verify_audit_chain(&mut connection).await.unwrap(),
        ChainVerdict::Intact { .. }
    ));
}

/// Every row a keyset write or an approval may write, as text.
async fn snapshot(pool: &PgPool) -> Vec<String> {
    let mut rows = Vec::new();
    for table in [
        "instance_security_policy",
        "tenant",
        "administrative_operation",
        "audit_event",
        "audit_chain_head",
        "trust_keyset",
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

/// The operation `id`: its tenant, actor, kind, expected revision, plan
/// and outcome.
async fn operation(
    pool: &PgPool,
    id: &str,
) -> (Option<String>, String, String, i64, Value, String) {
    let (tenant, actor, kind, expected_revision, plan, outcome): (
        Option<String>,
        String,
        String,
        i64,
        sqlx::types::Json<Value>,
        String,
    ) = sqlx::query_as(
        "SELECT tenant_id, actor_id, kind, expected_revision, immutable_plan, outcome \
         FROM administrative_operation WHERE id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .unwrap();
    (tenant, actor, kind, expected_revision, plan.0, outcome)
}

fn echo(pending: &PendingOperation) -> ApprovalEcho {
    ApprovalEcho {
        request_digest: pending.request_digest,
        expected_revision: pending.expected_revision,
    }
}

async fn prepare(pool: &PgPool, key: &str, op: &str) -> Result<PreparedApproval, ApprovalError> {
    prepare_approval(pool, key, TEN_A, op, ALLOWED, at(1)).await
}

/// The approval of `op` by `key` on the `ten_a` path (prepared, then
/// approved at the [`FixedClock`]), in a transaction committed either way;
/// its approve operation is `appr_<op>_<n>`, its events `evt_appr_<op>_<n>`
/// and `evt_write_<op>_<n>`.
async fn approve(
    pool: &PgPool,
    key: &str,
    pending: &PendingOperation,
    n: u32,
) -> Result<Applied, ApprovalError> {
    let prepared = prepare(pool, key, &pending.id).await?;
    let tag = format!("{}_{n}", pending.id);
    let approve_operation_id = format!("appr_{tag}");
    let approve_event_id = format!("evt_appr_{tag}");
    let write_event_id = format!("evt_write_{tag}");
    let mut transaction = pool.begin().await.unwrap();
    let result = approve_operation(
        &mut transaction,
        key,
        TEN_A,
        &prepared,
        &echo(pending),
        &ApprovalIds {
            approve_operation_id: &approve_operation_id,
            approve_event_id: &approve_event_id,
            write_event_id: &write_event_id,
        },
        &FixedClock,
    )
    .await;
    transaction.commit().await.unwrap();
    result
}

#[track_caller]
fn applied_keyset(result: Result<Applied, ApprovalError>) -> TrustKeyset {
    match result {
        Ok(Applied::Keyset(keyset)) => keyset,
        other => panic!("not a keyset: {other:?}"),
    }
}

/// Under the gate, a create is pending whether the new keyset is enabled or
/// disabled: without `acknowledge_widening` it is refused and writes
/// nothing; acknowledged, it writes its operation (`trust_keyset_create`,
/// expected revision 0, the plan of exactly the requester's credential, the
/// ID, the name and the status) and its `administrative_operation.create`
/// event, and no keyset. Neither the requester nor another `trust_admin`
/// may approve it; an instance `security_admin` does, which inserts the
/// keyset in the operation's tenant at revision 1 with the requested status
/// and appends the approve event and the `trust_keyset.create` event, its
/// actor the requester, and consumes the operation.
///
/// This test fails if a disabled create stopped being gated.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_create_is_gated_enabled_or_disabled_until_a_second_approver_applies_it() {
    let (db, pool) = seeded().await;
    for (n, status, status_name) in [
        (1, Status::Enabled, "enabled"),
        (2, Status::Disabled, "disabled"),
    ] {
        let id = format!("ks_new{n}");
        let name = format!("keyset-new{n}");
        let new = new_keyset("ten_a", &id, &name, status);
        let op_id = format!("op_c{n}");
        let before = snapshot(&pool).await;
        refused(
            create(&pool, KEY_TRUST, &op_id, false, &new).await,
            "WideningNotAcknowledged",
        );
        assert_eq!(snapshot(&pool).await, before);

        let op = pending(create(&pool, KEY_TRUST, &op_id, true, &new).await);
        assert_eq!(op.id, op_id);
        assert_eq!(op.kind, OperationKind::TrustKeysetCreate);
        assert_eq!(op.expected_revision, 0);
        assert_eq!(stored(&pool, &id).await, None);
        assert_eq!(
            operation(&pool, &op_id).await,
            (
                Some("ten_a".into()),
                "adm_trust".into(),
                "trust_keyset_create".into(),
                0,
                json!({
                    "requester_credential_id": "crd_adm_trust",
                    "keyset_id": id,
                    "name": name,
                    "status": status_name,
                }),
                "pending".into(),
            )
        );
        assert_eq!(
            last_event(&pool).await,
            event(
                &format!("evt_{op_id}"),
                "adm_trust",
                "administrative_operation.create",
                &op_id,
                (None, Some(1)),
                "success"
            )
        );

        // The requester and another trust_admin of the tenant may not
        // approve; nothing is written.
        let before = snapshot(&pool).await;
        for key in [KEY_TRUST, KEY_OTHER] {
            refused(approve(&pool, key, &op, n).await, "Unauthorized");
        }
        assert_eq!(snapshot(&pool).await, before);

        let keyset = applied_keyset(approve(&pool, KEY_SEC, &op, n).await);
        assert_eq!(keyset.id, id);
        assert_eq!(row(&keyset), ("ten_a", name.as_str(), status, 1));
        assert_eq!(
            stored(&pool, &id).await,
            stored_as("ten_a", &name, status_name, 1)
        );
        let tag = format!("{op_id}_{n}");
        let all = events(&pool).await;
        assert_eq!(
            all[all.len() - 2..],
            [
                event(
                    &format!("evt_appr_{tag}"),
                    "adm_sec",
                    "administrative_operation.approve",
                    &op_id,
                    (Some(1), Some(2)),
                    "success"
                ),
                event(
                    &format!("evt_write_{tag}"),
                    "adm_trust",
                    "trust_keyset.create",
                    &id,
                    (None, Some(1)),
                    "success"
                ),
            ]
        );
        assert_eq!(operation(&pool, &op_id).await.5, "applied");
        // Approved once only.
        refused(
            approve(&pool, KEY_SEC2, &op, n + 10).await,
            "NotApprovable(Consumed)",
        );
    }
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// A create always needs the acknowledgement, and applies at once when the
/// gate allows it: with `widening_second_approver` off, outcome
/// `success_widening`; on with `single_actor_mode`, by a requester who is
/// also an instance `security_admin`, `success_single_actor`, while a
/// requester who is not stays pending. The ID or the name of a keyset the
/// tenant holds is refused at once, writing nothing.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_create_applies_at_once_when_the_gate_allows_it() {
    let (db, pool) = seeded().await;
    set_policy(&pool, false, false).await;
    let new = new_keyset("ten_a", "ks_w", "keyset-w", Status::Disabled);
    let before = snapshot(&pool).await;
    refused(
        create(&pool, KEY_TRUST, "op_w", false, &new).await,
        "WideningNotAcknowledged",
    );
    assert_eq!(snapshot(&pool).await, before);
    let keyset = applied(create(&pool, KEY_TRUST, "op_w", true, &new).await);
    assert_eq!(row(&keyset), ("ten_a", "keyset-w", Status::Disabled, 1));
    assert_eq!(
        last_event(&pool).await,
        event(
            "evt_op_w",
            "adm_trust",
            "trust_keyset.create",
            "ks_w",
            (None, Some(1)),
            "success_widening"
        )
    );
    // No operation was written for an applied create.
    let operations: i64 = sqlx::query_scalar("SELECT count(*) FROM administrative_operation")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(operations, 0);

    // Taken: the ID (of this tenant or another's) and the name.
    let before = snapshot(&pool).await;
    for (id, name, constraint) in [
        ("ks_on", "keyset-fresh", "trust_keyset_pkey"),
        ("ks_b", "keyset-fresh", "trust_keyset_pkey"),
        ("ks_fresh", "keyset-on", "trust_keyset_tenant_id_name_key"),
    ] {
        let new = new_keyset("ten_a", id, name, Status::Enabled);
        refused(
            create(&pool, KEY_TRUST, "op_taken", true, &new).await,
            &format!("Registry(AlreadyExists {{ constraint: {constraint:?} }})"),
        );
    }
    assert_eq!(snapshot(&pool).await, before);

    set_policy(&pool, true, true).await;
    let new = new_keyset("ten_a", "ks_s", "keyset-s", Status::Enabled);
    let keyset = applied(create(&pool, KEY_BOTH, "op_s", true, &new).await);
    assert_eq!(row(&keyset), ("ten_a", "keyset-s", Status::Enabled, 1));
    assert_eq!(
        last_event(&pool).await,
        event(
            "evt_op_s",
            "adm_both",
            "trust_keyset.create",
            "ks_s",
            (None, Some(1)),
            "success_single_actor"
        )
    );
    let new = new_keyset("ten_a", "ks_p", "keyset-p", Status::Enabled);
    let op = pending(create(&pool, KEY_TRUST, "op_p", true, &new).await);
    assert_eq!(op.kind, OperationKind::TrustKeysetCreate);
    assert_eq!(stored(&pool, "ks_p").await, None);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// Every update but a re-enable applies at once with the outcome `success`
/// under the gate, without the acknowledgement and whatever it says: an
/// unchanged update of an enabled keyset (lead ruling: it is not gated), a
/// rename, a disable, a rename of a disabled keyset, a rename and a disable
/// together, and an unchanged write of a disabled keyset. The action is
/// `trust_keyset.disable` for a status-only change and
/// `trust_keyset.update` otherwise, an unchanged write included; the
/// previous revision is the stored one. A re-enable, renamed or not, is
/// pending without changing the keyset (`trust_keyset_enable` at the stored
/// revision, the plan of exactly the requester's credential, the ID and the
/// requested name), and refused without the acknowledgement.
///
/// This test fails if a re-enable stopped being gated.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn only_a_re_enable_is_gated_among_the_updates() {
    let (db, pool) = seeded().await;
    let direct = [
        // ack, keyset, revision, name, status, then the action and the
        // stored row.
        (
            false,
            "ks_on",
            1,
            "keyset-on",
            Status::Enabled,
            "trust_keyset.update",
            ("keyset-on", "enabled", 2),
        ),
        (
            true,
            "ks_on",
            2,
            "keyset-on",
            Status::Enabled,
            "trust_keyset.update",
            ("keyset-on", "enabled", 3),
        ),
        (
            false,
            "ks_on",
            3,
            "keyset-on-renamed",
            Status::Enabled,
            "trust_keyset.update",
            ("keyset-on-renamed", "enabled", 4),
        ),
        (
            false,
            "ks_on",
            4,
            "keyset-on-renamed",
            Status::Disabled,
            "trust_keyset.disable",
            ("keyset-on-renamed", "disabled", 5),
        ),
        (
            true,
            "ks_on",
            5,
            "keyset-on-again",
            Status::Disabled,
            "trust_keyset.update",
            ("keyset-on-again", "disabled", 6),
        ),
        (
            false,
            "ks_on",
            6,
            "keyset-on-again",
            Status::Disabled,
            "trust_keyset.update",
            ("keyset-on-again", "disabled", 7),
        ),
        (
            false,
            "ks_x",
            1,
            "keyset-x-renamed",
            Status::Disabled,
            "trust_keyset.update",
            ("keyset-x-renamed", "disabled", 2),
        ),
    ];
    for (n, (ack, id, revision, name, status, action, after)) in direct.into_iter().enumerate() {
        let op = format!("op_d{n}");
        let keyset = applied(
            update(
                &pool,
                KEY_TRUST,
                &op,
                ack,
                ("ten_a", id, revision),
                name,
                status,
            )
            .await,
        );
        assert_eq!(row(&keyset), ("ten_a", name, status, revision + 1), "{op}");
        assert_eq!(
            stored(&pool, id).await,
            stored_as("ten_a", after.0, after.1, after.2),
            "{op}"
        );
        assert_eq!(
            last_event(&pool).await,
            event(
                &format!("evt_{op}"),
                "adm_trust",
                action,
                id,
                (Some(revision), Some(revision + 1)),
                "success"
            ),
            "{op}"
        );
    }
    let operations: i64 = sqlx::query_scalar("SELECT count(*) FROM administrative_operation")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(operations, 0);

    // A re-enable, of `ks_off` as seeded and of `ks_on` disabled above,
    // renamed or not.
    for (op_id, id, revision, name, prior_name) in [
        ("op_e1", "ks_off", 1, "keyset-off", "keyset-off"),
        ("op_e2", "ks_on", 7, "keyset-on-enabled", "keyset-on-again"),
    ] {
        let before = snapshot(&pool).await;
        refused(
            update(
                &pool,
                KEY_TRUST,
                op_id,
                false,
                ("ten_a", id, revision),
                name,
                Status::Enabled,
            )
            .await,
            "WideningNotAcknowledged",
        );
        assert_eq!(snapshot(&pool).await, before);
        let stored_before = stored(&pool, id).await;
        let op = pending(
            update(
                &pool,
                KEY_TRUST,
                op_id,
                true,
                ("ten_a", id, revision),
                name,
                Status::Enabled,
            )
            .await,
        );
        assert_eq!(op.kind, OperationKind::TrustKeysetEnable);
        assert_eq!(op.expected_revision, revision);
        assert_eq!(stored(&pool, id).await, stored_before);
        assert_eq!(
            operation(&pool, op_id).await,
            (
                Some("ten_a".into()),
                "adm_trust".into(),
                "trust_keyset_enable".into(),
                revision,
                json!({
                    "requester_credential_id": "crd_adm_trust",
                    "keyset_id": id,
                    "name": name,
                    "prior_name": prior_name,
                }),
                "pending".into(),
            )
        );
        assert_eq!(
            last_event(&pool).await,
            event(
                &format!("evt_{op_id}"),
                "adm_trust",
                "administrative_operation.create",
                op_id,
                (None, Some(1)),
                "success"
            )
        );
    }
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// A pending re-enable is applied by an instance `security_admin` other
/// than the requester: the keyset becomes enabled with the plan's name at
/// the next revision, with `trust_keyset.enable` when the name stays and
/// `trust_keyset.update` when it changes, its actor the requester. With the
/// gate off a re-enable applies at once with `success_widening`, still only
/// when acknowledged.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_pending_re_enable_is_applied_by_a_second_approver() {
    let (db, pool) = seeded().await;
    // `ks_x` disabled first, directly, so two disabled keysets.
    applied(
        update(
            &pool,
            KEY_TRUST,
            "op_dx",
            false,
            ("ten_a", "ks_x", 1),
            "keyset-x",
            Status::Disabled,
        )
        .await,
    );
    let same = pending(
        update(
            &pool,
            KEY_TRUST,
            "op_same",
            true,
            ("ten_a", "ks_off", 1),
            "keyset-off",
            Status::Enabled,
        )
        .await,
    );
    let renamed = pending(
        update(
            &pool,
            KEY_TRUST,
            "op_renamed",
            true,
            ("ten_a", "ks_x", 2),
            "keyset-x-back",
            Status::Enabled,
        )
        .await,
    );
    let before = snapshot(&pool).await;
    for key in [KEY_TRUST, KEY_OTHER] {
        refused(approve(&pool, key, &same, 0).await, "Unauthorized");
    }
    assert_eq!(snapshot(&pool).await, before);

    for (op, id, revision, name, action) in [
        (&same, "ks_off", 1, "keyset-off", "trust_keyset.enable"),
        (&renamed, "ks_x", 2, "keyset-x-back", "trust_keyset.update"),
    ] {
        let keyset = applied_keyset(approve(&pool, KEY_SEC, op, 1).await);
        assert_eq!(keyset.id, id);
        assert_eq!(row(&keyset), ("ten_a", name, Status::Enabled, revision + 1));
        assert_eq!(
            stored(&pool, id).await,
            stored_as("ten_a", name, "enabled", revision + 1)
        );
        assert_eq!(
            last_event(&pool).await,
            event(
                &format!("evt_write_{}_1", op.id),
                "adm_trust",
                action,
                id,
                (Some(revision), Some(revision + 1)),
                "success"
            )
        );
        assert_eq!(operation(&pool, &op.id).await.5, "applied");
    }

    set_policy(&pool, false, false).await;
    applied(
        update(
            &pool,
            KEY_TRUST,
            "op_d2",
            false,
            ("ten_a", "ks_off", 2),
            "keyset-off",
            Status::Disabled,
        )
        .await,
    );
    refused(
        update(
            &pool,
            KEY_TRUST,
            "op_now",
            false,
            ("ten_a", "ks_off", 3),
            "keyset-off",
            Status::Enabled,
        )
        .await,
        "WideningNotAcknowledged",
    );
    let keyset = applied(
        update(
            &pool,
            KEY_TRUST,
            "op_now",
            true,
            ("ten_a", "ks_off", 3),
            "keyset-off",
            Status::Enabled,
        )
        .await,
    );
    assert_eq!(row(&keyset), ("ten_a", "keyset-off", Status::Enabled, 4));
    assert_eq!(
        last_event(&pool).await,
        event(
            "evt_op_now",
            "adm_trust",
            "trust_keyset.enable",
            "ks_off",
            (Some(3), Some(4)),
            "success_widening"
        )
    );
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// Under `single_actor_mode`, a requester who is also an instance
/// `security_admin` applies a create and a re-enable at once
/// (`success_single_actor`). Without it, the same operator's pending
/// operation is `SelfApproval` for that operator, and applied by another
/// approver.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn single_actor_mode_applies_at_once_and_the_requester_cannot_approve() {
    let (db, pool) = seeded().await;
    set_policy(&pool, true, true).await;
    let keyset = applied(
        update(
            &pool,
            KEY_BOTH,
            "op_s1",
            true,
            ("ten_a", "ks_off", 1),
            "keyset-off",
            Status::Enabled,
        )
        .await,
    );
    assert_eq!(row(&keyset), ("ten_a", "keyset-off", Status::Enabled, 2));
    assert_eq!(
        last_event(&pool).await,
        event(
            "evt_op_s1",
            "adm_both",
            "trust_keyset.enable",
            "ks_off",
            (Some(1), Some(2)),
            "success_single_actor"
        )
    );

    set_policy(&pool, true, false).await;
    let new = new_keyset("ten_a", "ks_self", "keyset-self", Status::Enabled);
    let op_c = pending(create(&pool, KEY_BOTH, "op_self_c", true, &new).await);
    applied(
        update(
            &pool,
            KEY_BOTH,
            "op_d",
            false,
            ("ten_a", "ks_off", 2),
            "keyset-off",
            Status::Disabled,
        )
        .await,
    );
    let op_e = pending(
        update(
            &pool,
            KEY_BOTH,
            "op_self_e",
            true,
            ("ten_a", "ks_off", 3),
            "keyset-off",
            Status::Enabled,
        )
        .await,
    );
    let before = snapshot(&pool).await;
    for op in [&op_c, &op_e] {
        refused(approve(&pool, KEY_BOTH, op, 1).await, "SelfApproval");
    }
    assert_eq!(snapshot(&pool).await, before);
    let created = applied_keyset(approve(&pool, KEY_SEC, &op_c, 2).await);
    assert_eq!(row(&created), ("ten_a", "keyset-self", Status::Enabled, 1));
    let enabled = applied_keyset(approve(&pool, KEY_SEC, &op_e, 2).await);
    assert_eq!(row(&enabled), ("ten_a", "keyset-off", Status::Enabled, 4));
    assert_eq!(
        last_event(&pool).await,
        event(
            "evt_write_op_self_e_2",
            "adm_both",
            "trust_keyset.enable",
            "ks_off",
            (Some(3), Some(4)),
            "success"
        )
    );
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// A pending create or re-enable is not approved, and nothing is written,
/// the operation staying pending: in a tenant disabled since the request
/// (`Keyset(TenantDisabled)`), at a revision moved since the request
/// (`Keyset(Registry(StaleRevision))`) and with a name another keyset of
/// the tenant took since the request
/// (`Keyset(Registry(AlreadyExists { .. }))`). Once the tenant is enabled
/// again, a pending operation whose target did not move is applied.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_approval_is_refused_in_a_disabled_tenant_at_a_moved_revision_or_a_taken_name() {
    let (db, pool) = seeded().await;
    let new = new_keyset("ten_a", "ks_c", "keyset-c", Status::Enabled);
    let op_c = pending(create(&pool, KEY_TRUST, "op_c", true, &new).await);
    let op_e = pending(
        update(
            &pool,
            KEY_TRUST,
            "op_e",
            true,
            ("ten_a", "ks_off", 1),
            "keyset-off",
            Status::Enabled,
        )
        .await,
    );

    set_tenant(&pool, "ten_a", "disabled").await;
    let before = snapshot(&pool).await;
    for op in [&op_c, &op_e] {
        refused(
            approve(&pool, KEY_SEC, op, 1).await,
            "Keyset(TenantDisabled)",
        );
    }
    assert_eq!(snapshot(&pool).await, before);
    set_tenant(&pool, "ten_a", "enabled").await;

    // A name taken since the request: `ks_on` renamed to the create's name.
    applied(
        update(
            &pool,
            KEY_TRUST,
            "op_take",
            false,
            ("ten_a", "ks_on", 1),
            "keyset-c",
            Status::Enabled,
        )
        .await,
    );
    let before = snapshot(&pool).await;
    refused(
        approve(&pool, KEY_SEC, &op_c, 2).await,
        "Keyset(Registry(AlreadyExists { constraint: \"trust_keyset_tenant_id_name_key\" }))",
    );
    assert_eq!(snapshot(&pool).await, before);
    assert_eq!(operation(&pool, "op_c").await.5, "pending");

    // A re-enable with a new name that another keyset took since.
    let op_n = pending(
        update(
            &pool,
            KEY_TRUST,
            "op_n",
            true,
            ("ten_a", "ks_off", 1),
            "keyset-later",
            Status::Enabled,
        )
        .await,
    );
    applied(
        update(
            &pool,
            KEY_TRUST,
            "op_take2",
            false,
            ("ten_a", "ks_x", 1),
            "keyset-later",
            Status::Enabled,
        )
        .await,
    );
    let before = snapshot(&pool).await;
    refused(
        approve(&pool, KEY_SEC, &op_n, 3).await,
        "Keyset(Registry(AlreadyExists { constraint: \"trust_keyset_tenant_id_name_key\" }))",
    );
    assert_eq!(snapshot(&pool).await, before);

    // The first re-enable is still at its revision: applied.
    let keyset = applied_keyset(approve(&pool, KEY_SEC, &op_e, 4).await);
    assert_eq!(row(&keyset), ("ten_a", "keyset-off", Status::Enabled, 2));
    // The other one has moved since: stale, nothing written.
    let before = snapshot(&pool).await;
    refused(
        approve(&pool, KEY_SEC, &op_n, 5).await,
        "Keyset(Registry(StaleRevision))",
    );
    assert_eq!(snapshot(&pool).await, before);
    assert_eq!(operation(&pool, "op_n").await.5, "pending");
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// A disabled tenant takes no create and no re-enable (after the
/// acknowledgement), gated or not, and no rename or unchanged update of an
/// enabled keyset (the rule of a trust source update that is not
/// disable-only); a disable, and an unchanged write of a disabled keyset,
/// still apply. Each refusal writes nothing.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_disabled_tenant_takes_no_create_re_enable_or_rename_but_a_disable() {
    let (db, pool) = seeded().await;
    set_tenant(&pool, "ten_a", "disabled").await;
    for (gate, single_actor) in [(true, false), (false, false)] {
        set_policy(&pool, gate, single_actor).await;
        let before = snapshot(&pool).await;
        let new = new_keyset("ten_a", "ks_new", "keyset-new", Status::Disabled);
        refused(
            create(&pool, KEY_TRUST, "op_c", false, &new).await,
            "WideningNotAcknowledged",
        );
        refused(
            create(&pool, KEY_TRUST, "op_c", true, &new).await,
            "TenantDisabled",
        );
        refused(
            update(
                &pool,
                KEY_TRUST,
                "op_e",
                true,
                ("ten_a", "ks_off", 1),
                "keyset-off",
                Status::Enabled,
            )
            .await,
            "TenantDisabled",
        );
        for (id, name, status) in [
            ("ks_on", "keyset-on", Status::Enabled),
            ("ks_on", "keyset-renamed", Status::Enabled),
            ("ks_on", "keyset-renamed", Status::Disabled),
            ("ks_off", "keyset-renamed", Status::Disabled),
        ] {
            refused(
                update(
                    &pool,
                    KEY_TRUST,
                    "op_u",
                    true,
                    ("ten_a", id, 1),
                    name,
                    status,
                )
                .await,
                "TenantDisabled",
            );
        }
        assert_eq!(snapshot(&pool).await, before);
    }
    let keyset = applied(
        update(
            &pool,
            KEY_TRUST,
            "op_d",
            false,
            ("ten_a", "ks_on", 1),
            "keyset-on",
            Status::Disabled,
        )
        .await,
    );
    assert_eq!(row(&keyset), ("ten_a", "keyset-on", Status::Disabled, 2));
    assert_eq!(last_event(&pool).await.3, "trust_keyset.disable");
    let keyset = applied(
        update(
            &pool,
            KEY_TRUST,
            "op_same",
            false,
            ("ten_a", "ks_off", 1),
            "keyset-off",
            Status::Disabled,
        )
        .await,
    );
    assert_eq!(row(&keyset), ("ten_a", "keyset-off", Status::Disabled, 2));
    assert_eq!(last_event(&pool).await.3, "trust_keyset.update");
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// Only a `trust_admin` of the keyset's tenant writes it: another tenant's
/// keyset on this tenant's path is `NotFound`, as an unknown one; on its own
/// tenant's path, and a create in another tenant, `Unauthorized`. A moved
/// revision is `StaleRevision`, a name another keyset holds
/// `AlreadyExists`, and the `0004` checks refuse an empty name before any
/// statement and every other bad value before an operation is queued. Each
/// refusal writes nothing.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_requests_refusals_write_nothing() {
    let (db, pool) = seeded().await;
    let before = snapshot(&pool).await;
    let enabled = Status::Enabled;
    for (target, name, expected) in [
        (("ten_a", "ks_b", 1), "keyset-b", "Registry(NotFound)"),
        (("ten_a", "ks_none", 1), "keyset-none", "Registry(NotFound)"),
        (("ten_b", "ks_b", 1), "keyset-b", "Unauthorized"),
        (
            ("ten_a", "ks_on", 2),
            "keyset-on",
            "Registry(StaleRevision)",
        ),
        (
            ("ten_a", "ks_on", 1),
            "keyset-x",
            "Registry(AlreadyExists { constraint: \"trust_keyset_tenant_id_name_key\" })",
        ),
        (
            ("ten_a", "ks_on", 1),
            "",
            "Registry(Invariant { kind: Check, constraint: Some(\"trust_keyset_name_check\") })",
        ),
        (
            ("ten_a", "ks_on", 1),
            "two words",
            "Registry(Invariant { kind: Check, constraint: Some(\"trust_keyset_name_no_space_check\") })",
        ),
        // A re-enable of another tenant's keyset, and with a bad name.
        (("ten_a", "ks_b", 1), "keyset-b", "Registry(NotFound)"),
        (
            ("ten_a", "ks_off", 1),
            "two words",
            "Registry(Invariant { kind: Check, constraint: Some(\"trust_keyset_name_no_space_check\") })",
        ),
    ] {
        refused(
            update(&pool, KEY_TRUST, "op_r", true, target, name, enabled).await,
            expected,
        );
    }
    let long_name = "n".repeat(2049);
    for (tenant, id, name, expected) in [
        ("ten_b", "ks_new", "keyset-new", "Unauthorized"),
        (
            "ten_a",
            "",
            "keyset-new",
            "Registry(Invariant { kind: Check, constraint: Some(\"trust_keyset_id_check\") })",
        ),
        (
            "ten_a",
            "ks_new",
            "",
            "Registry(Invariant { kind: Check, constraint: Some(\"trust_keyset_name_check\") })",
        ),
        (
            "ten_a",
            "ks_new",
            "tab\there",
            "Registry(Invariant { kind: Check, constraint: Some(\"trust_keyset_name_no_space_check\") })",
        ),
        (
            "ten_a",
            "ks_new",
            long_name.as_str(),
            "Registry(Invariant { kind: Check, constraint: Some(\"trust_keyset_name_octet_length_check\") })",
        ),
    ] {
        let new = new_keyset(tenant, id, name, Status::Disabled);
        refused(create(&pool, KEY_TRUST, "op_r", true, &new).await, expected);
    }
    // An operator of another tenant, and one with no tenant role.
    refused(
        update(
            &pool,
            KEY_TRUST_B,
            "op_r",
            false,
            ("ten_a", "ks_on", 1),
            "keyset-on",
            Status::Disabled,
        )
        .await,
        "Unauthorized",
    );
    refused(
        update(
            &pool,
            KEY_SEC,
            "op_r",
            false,
            ("ten_a", "ks_on", 1),
            "keyset-on",
            Status::Disabled,
        )
        .await,
        "Unauthorized",
    );
    assert_eq!(snapshot(&pool).await, before);
    db.drop([pool]).await;
}

/// The writes and the approval of both kinds under the runtime role.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn every_keyset_parent_write_applies_as_the_runtime_role() {
    let (mut db, pool) = seeded().await;
    let runtime = db.runtime_pool().await;
    let new = new_keyset("ten_a", "ks_rt", "keyset-rt", Status::Enabled);
    let op_c = pending(create(&runtime, KEY_TRUST, "op_rt_c", true, &new).await);
    let op_e = pending(
        update(
            &runtime,
            KEY_TRUST,
            "op_rt_e",
            true,
            ("ten_a", "ks_off", 1),
            "keyset-off-rt",
            Status::Enabled,
        )
        .await,
    );
    applied_keyset(approve(&runtime, KEY_SEC, &op_c, 1).await);
    applied_keyset(approve(&runtime, KEY_SEC, &op_e, 1).await);
    let keyset = applied(
        update(
            &runtime,
            KEY_TRUST,
            "op_rt_d",
            false,
            ("ten_a", "ks_rt", 1),
            "keyset-rt-renamed",
            Status::Disabled,
        )
        .await,
    );
    assert_eq!(
        row(&keyset),
        ("ten_a", "keyset-rt-renamed", Status::Disabled, 2)
    );
    set_policy(&pool, false, false).await;
    applied(
        create(
            &runtime,
            KEY_TRUST,
            "op_rt_w",
            true,
            &new_keyset("ten_a", "ks_rt2", "keyset-rt2", Status::Enabled),
        )
        .await,
    );
    assert_chain_intact(&pool).await;
    db.drop([runtime, pool]).await;
}

fn router(pool: &PgPool) -> Router {
    let state = AdminState::new(pool.clone(), Arc::new(FixedClock))
        .with_ids(Arc::new(SequentialIds::new()));
    admin_router(state)
}

/// `body` sent by `key` to `method uri`: the status and the JSON body.
async fn send(
    router: &Router,
    key: &str,
    method: Method,
    uri: &str,
    body: &str,
) -> (StatusCode, Value) {
    let request = Request::builder()
        .method(&method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_owned()))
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

/// The approve route's echo of the operation `id`, from its read.
async fn http_echo(router: &Router, id: &str) -> Value {
    let (status, read) = send(router, KEY_SEC, Method::GET, &format!("{OP_A}/{id}"), "").await;
    assert_eq!(status, StatusCode::OK, "{read:?}");
    json!({
        "request_digest": read["request_digest"],
        "expected_revision": read["expected_revision"],
    })
}

/// The admin API's approve route applies a pending `trust_keyset_create`
/// and `trust_keyset_enable` and answers the keyset it wrote, every column
/// (200). A pending operation that can no longer apply is 409: a disabled
/// tenant `tenant_disabled`, a moved keyset `not_approvable`, and nothing
/// is written.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_approve_route_answers_the_keyset_of_each_new_kind() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let new = new_keyset("ten_a", "ks_h", "keyset-h", Status::Disabled);
    let op_c = pending(create(&pool, KEY_TRUST, "op_hc", true, &new).await);
    let op_e = pending(
        update(
            &pool,
            KEY_TRUST,
            "op_he",
            true,
            ("ten_a", "ks_off", 1),
            "keyset-off-h",
            Status::Enabled,
        )
        .await,
    );
    let op_s = pending(
        update(
            &pool,
            KEY_TRUST,
            "op_hs",
            true,
            ("ten_a", "ks_off", 1),
            "keyset-off",
            Status::Enabled,
        )
        .await,
    );

    set_tenant(&pool, "ten_a", "disabled").await;
    let before = snapshot(&pool).await;
    for op in [&op_c, &op_e] {
        let echo = http_echo(&router, &op.id).await;
        let uri = format!("{OP_A}/{}/approve", op.id);
        let (status, body) = send(&router, KEY_SEC, Method::POST, &uri, &echo.to_string()).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body:?}");
        assert_eq!(body, json!({"error": "tenant_disabled"}));
    }
    assert_eq!(snapshot(&pool).await, before);
    set_tenant(&pool, "ten_a", "enabled").await;

    for (op, expected) in [
        (
            &op_c,
            json!({
                "id": "ks_h", "tenant_id": "ten_a", "name": "keyset-h",
                "status": "disabled", "revision": 1,
            }),
        ),
        (
            &op_e,
            json!({
                "id": "ks_off", "tenant_id": "ten_a", "name": "keyset-off-h",
                "status": "enabled", "revision": 2,
            }),
        ),
    ] {
        let echo = http_echo(&router, &op.id).await;
        let uri = format!("{OP_A}/{}/approve", op.id);
        let (status, body) = send(&router, KEY_SEC, Method::POST, &uri, &echo.to_string()).await;
        assert_eq!(status, StatusCode::OK, "{body:?}");
        assert_eq!(
            body,
            json!({"result": "applied", "operation_id": op.id, "object": expected})
        );
    }
    assert_eq!(
        stored(&pool, "ks_off").await,
        stored_as("ten_a", "keyset-off-h", "enabled", 2)
    );

    // The other re-enable of `ks_off`, requested at revision 1.
    let before = snapshot(&pool).await;
    let echo = http_echo(&router, &op_s.id).await;
    let uri = format!("{OP_A}/{}/approve", op_s.id);
    let (status, body) = send(&router, KEY_SEC, Method::POST, &uri, &echo.to_string()).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body:?}");
    assert_eq!(body, json!({"error": "not_approvable"}));
    assert_eq!(snapshot(&pool).await, before);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// A pending re-enable's plan records the stored name it replaces
/// (`prior_name`); a row at the operation's revision whose name is not that
/// one (written by hand with the revision trigger lifted: every writer
/// advances the revision, which the approve's revision check refuses first)
/// is `PlanIntegrity` at the approve, and nothing is written.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_approval_refuses_a_re_enable_whose_prior_name_moved_at_its_revision() {
    let (db, pool) = seeded().await;
    let op = pending(
        update(
            &pool,
            KEY_TRUST,
            "op_pn",
            true,
            ("ten_a", "ks_off", 1),
            "keyset-off-new",
            Status::Enabled,
        )
        .await,
    );
    assert_eq!(
        operation(&pool, "op_pn").await.4["prior_name"],
        json!("keyset-off")
    );
    // The `0004` revision trigger makes this state unreachable to any
    // writer; it is lifted here only to show the approve's own check.
    sqlx::raw_sql(
        "ALTER TABLE trust_keyset DISABLE TRIGGER trust_keyset_revision; \
         UPDATE trust_keyset SET name = 'keyset-off-by-hand' WHERE id = 'ks_off'; \
         ALTER TABLE trust_keyset ENABLE TRIGGER trust_keyset_revision",
    )
    .execute(&pool)
    .await
    .unwrap();
    let before = snapshot(&pool).await;
    refused(approve(&pool, KEY_SEC, &op, 1).await, "PlanIntegrity");
    assert_eq!(snapshot(&pool).await, before);
    assert_eq!(
        stored(&pool, "ks_off").await,
        stored_as("ten_a", "keyset-off-by-hand", "disabled", 1)
    );
    db.drop([pool]).await;
}

/// [`submit_create_keyset`] or [`submit_update_keyset`] (`write`) in a
/// transaction at `level`, committed either way.
async fn at_level(pool: &PgPool, level: &str, write: &str) -> Written {
    let mut transaction = pool.begin().await.unwrap();
    sqlx::query(AssertSqlSafe(format!(
        "SET TRANSACTION ISOLATION LEVEL {level}"
    )))
    .execute(&mut *transaction)
    .await
    .unwrap();
    let event_id = format!("evt_iso_{write}");
    let submission = submission(KEY_TRUST, "op_iso", &event_id, true);
    let result = if write == "create" {
        let new = new_keyset("ten_a", "ks_iso", "keyset-iso", Status::Enabled);
        submit_create_keyset(&mut transaction, &submission, &new).await
    } else {
        let changes = TrustKeysetChanges {
            name: "keyset-on".into(),
            status: Status::Disabled,
        };
        submit_update_keyset(&mut transaction, &submission, "ten_a", "ks_on", 1, &changes).await
    };
    transaction.commit().await.unwrap();
    result
}

/// Both writes run only at `READ COMMITTED`: a create and an update (a
/// disable, which nothing gates) in a `REPEATABLE READ` or `SERIALIZABLE`
/// transaction are `UnsupportedIsolation`, with the gate off so that each
/// would otherwise apply, and write nothing.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_keyset_write_runs_only_at_read_committed() {
    let (db, pool) = seeded().await;
    set_policy(&pool, false, false).await;
    let before = snapshot(&pool).await;
    for level in ["REPEATABLE READ", "SERIALIZABLE"] {
        for write in ["create", "update"] {
            refused(at_level(&pool, level, write).await, "UnsupportedIsolation");
        }
    }
    assert_eq!(snapshot(&pool).await, before);
    // At `READ COMMITTED` both apply.
    for write in ["create", "update"] {
        applied(at_level(&pool, "READ COMMITTED", write).await);
    }
    db.drop([pool]).await;
}

/// With no policy row (a state bootstrap never leaves; written by hand), a
/// create, enabled or disabled, and a re-enable, renamed or not, are
/// `PolicyUnavailable` and write nothing; the updates that never read the
/// gate, a rename, a disable and a rename of a disabled keyset, still apply
/// with the outcome `success`.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn without_a_policy_row_only_the_updates_that_do_not_widen_apply() {
    let (db, pool) = seeded().await;
    sqlx::raw_sql(
        "ALTER TABLE instance_security_policy \
           DISABLE TRIGGER instance_security_policy_no_delete; \
         DELETE FROM instance_security_policy",
    )
    .execute(&pool)
    .await
    .unwrap();
    let before = snapshot(&pool).await;
    for status in [Status::Enabled, Status::Disabled] {
        let new = new_keyset("ten_a", "ks_np", "keyset-np", status);
        refused(
            create(&pool, KEY_TRUST, "op_np", true, &new).await,
            "PolicyUnavailable",
        );
    }
    for name in ["keyset-off", "keyset-off-renamed"] {
        refused(
            update(
                &pool,
                KEY_TRUST,
                "op_np",
                true,
                ("ten_a", "ks_off", 1),
                name,
                Status::Enabled,
            )
            .await,
            "PolicyUnavailable",
        );
    }
    assert_eq!(snapshot(&pool).await, before);
    for (n, (id, revision, name, status, action)) in [
        (
            "ks_on",
            1,
            "keyset-on-renamed",
            Status::Enabled,
            "trust_keyset.update",
        ),
        (
            "ks_on",
            2,
            "keyset-on-renamed",
            Status::Disabled,
            "trust_keyset.disable",
        ),
        (
            "ks_off",
            1,
            "keyset-off-renamed",
            Status::Disabled,
            "trust_keyset.update",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let op = format!("op_np_d{n}");
        let keyset = applied(
            update(
                &pool,
                KEY_TRUST,
                &op,
                false,
                ("ten_a", id, revision),
                name,
                status,
            )
            .await,
        );
        assert_eq!(row(&keyset), ("ten_a", name, status, revision + 1), "{op}");
        assert_eq!(
            last_event(&pool).await,
            event(
                &format!("evt_{op}"),
                "adm_trust",
                action,
                id,
                (Some(revision), Some(revision + 1)),
                "success"
            ),
            "{op}"
        );
    }
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// In a disabled tenant an unacknowledged re-enable, renamed or not, is
/// `WideningNotAcknowledged`, not `TenantDisabled`: the acknowledgement is
/// checked before the tenant's status, as a create's is, so the refusal
/// says what the request lacks whatever the tenant. Acknowledged, it is
/// `TenantDisabled`. Gate on or off; nothing is written.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_unacknowledged_re_enable_in_a_disabled_tenant_is_not_acknowledged() {
    let (db, pool) = seeded().await;
    set_tenant(&pool, "ten_a", "disabled").await;
    for gate in [true, false] {
        set_policy(&pool, gate, false).await;
        let before = snapshot(&pool).await;
        for name in ["keyset-off", "keyset-off-renamed"] {
            for (ack, expected) in [(false, "WideningNotAcknowledged"), (true, "TenantDisabled")] {
                refused(
                    update(
                        &pool,
                        KEY_TRUST,
                        "op_ue",
                        ack,
                        ("ten_a", "ks_off", 1),
                        name,
                        Status::Enabled,
                    )
                    .await,
                    expected,
                );
            }
        }
        assert_eq!(snapshot(&pool).await, before);
    }
    db.drop([pool]).await;
}

async fn backend_pid(transaction: &mut Transaction<'_, Postgres>) -> i32 {
    sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut **transaction)
        .await
        .unwrap()
}

/// Waits, up to ten seconds, until the backend `blocked` waits for a lock
/// that the backend `holder` holds. A local copy of the helper of
/// `admin_principal_binding.rs` (`common/mod.rs` does not share one).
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
    .expect("the update never waited for the holder");
}

/// The statement the backend `pid` runs.
async fn running(pool: &PgPool, pid: i32) -> String {
    sqlx::query_scalar("SELECT query FROM pg_stat_activity WHERE pid = $1")
        .bind(pid)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// [`submit_update_keyset`] of `ks_on` at `revision` to `name`, enabled, in
/// `transaction` (whose backend the caller knows), committed either way; a
/// task, so the caller can watch it wait.
fn spawn_rename(
    mut transaction: Transaction<'static, Postgres>,
    op: &'static str,
    event_id: &'static str,
    revision: i64,
    name: &'static str,
) -> tokio::task::JoinHandle<Written> {
    tokio::spawn(async move {
        let changes = TrustKeysetChanges {
            name: name.into(),
            status: Status::Enabled,
        };
        let result = submit_update_keyset(
            &mut transaction,
            &submission(KEY_TRUST, op, event_id, false),
            "ten_a",
            "ks_on",
            revision,
            &changes,
        )
        .await;
        transaction.commit().await.unwrap();
        result
    })
}

/// An update takes the tenant row before the keyset row. With a tenant
/// status write uncommitted, a rename waits in the tenant's `FOR SHARE`
/// read (`pg_blocking_pids`), and meanwhile another connection takes the
/// keyset `FOR UPDATE NOWAIT`: the keyset is not locked yet. With the keyset
/// row held instead, the rename waits on it, and meanwhile the tenant row
/// is already held: another connection's `FOR UPDATE NOWAIT` of the tenant
/// fails (`55P03`). Once each holder rolls back, the rename applies.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_keyset_update_takes_the_tenant_before_the_keyset() {
    let (db, pool) = seeded().await;

    // The tenant held: the update waits there, the keyset still free.
    let mut tenant_tx = pool.begin().await.unwrap();
    let tenant_pid = backend_pid(&mut tenant_tx).await;
    sqlx::query(
        "UPDATE tenant SET status = 'disabled', revision = revision + 1 WHERE id = 'ten_a'",
    )
    .execute(&mut *tenant_tx)
    .await
    .unwrap();
    let mut update_tx = pool.begin().await.unwrap();
    let update_pid = backend_pid(&mut update_tx).await;
    let waiting = spawn_rename(update_tx, "op_l1", "evt_op_l1", 1, "keyset-on-l1");
    wait_until_blocked(&pool, update_pid, tenant_pid).await;
    let statement = running(&pool, update_pid).await;
    assert!(
        statement.contains("FROM tenant") && statement.contains("FOR SHARE"),
        "{statement}"
    );
    let mut other = pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM trust_keyset WHERE id = 'ks_on' FOR UPDATE NOWAIT")
        .execute(&mut *other)
        .await
        .unwrap_or_else(|err| panic!("the keyset is locked already: {err:?}"));
    other.rollback().await.unwrap();
    assert!(!waiting.is_finished());
    tenant_tx.rollback().await.unwrap();
    let keyset = applied(waiting.await.unwrap());
    assert_eq!(row(&keyset), ("ten_a", "keyset-on-l1", Status::Enabled, 2));

    // The keyset held: the update waits there, the tenant already held.
    let mut keyset_tx = pool.begin().await.unwrap();
    let keyset_pid = backend_pid(&mut keyset_tx).await;
    sqlx::query("SELECT 1 FROM trust_keyset WHERE id = 'ks_on' FOR UPDATE")
        .execute(&mut *keyset_tx)
        .await
        .unwrap();
    let mut update_tx = pool.begin().await.unwrap();
    let update_pid = backend_pid(&mut update_tx).await;
    let waiting = spawn_rename(update_tx, "op_l2", "evt_op_l2", 2, "keyset-on-l2");
    wait_until_blocked(&pool, update_pid, keyset_pid).await;
    let statement = running(&pool, update_pid).await;
    assert!(
        statement.contains("FROM trust_keyset") && statement.contains("FOR NO KEY UPDATE"),
        "{statement}"
    );
    let mut other = pool.begin().await.unwrap();
    let err = sqlx::query("SELECT 1 FROM tenant WHERE id = 'ten_a' FOR UPDATE NOWAIT")
        .execute(&mut *other)
        .await
        .expect_err("the tenant is not held yet");
    assert_eq!(
        err.as_database_error().and_then(|db| db.code()).as_deref(),
        Some("55P03"),
        "{err:?}"
    );
    other.rollback().await.unwrap();
    assert!(!waiting.is_finished());
    keyset_tx.rollback().await.unwrap();
    let keyset = applied(waiting.await.unwrap());
    assert_eq!(row(&keyset), ("ten_a", "keyset-on-l2", Status::Enabled, 3));
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The members of a pending answer's operation, its kind and its plan.
#[track_caller]
fn pending_answer(status: StatusCode, body: &Value, kind: &str) -> Value {
    assert_eq!(status, StatusCode::ACCEPTED, "{body:?}");
    assert_eq!(body["result"], "pending", "{body:?}");
    let operation = &body["operation"];
    assert_eq!(operation["tenant_id"], "ten_a");
    assert_eq!(operation["actor_id"], "adm_trust");
    assert_eq!(operation["kind"], kind);
    assert_eq!(operation["outcome"], "pending");
    serde_json::from_str(operation["plan"].as_str().unwrap()).unwrap()
}

#[track_caller]
fn error_answer(answer: (StatusCode, Value), status: StatusCode, error: &str) {
    assert_eq!(answer.0, status, "{:?}", answer.1);
    assert_eq!(answer.1, json!({"error": error}));
}

/// The keyset routes on the router: a create (`POST .../keysets`, 202
/// pending under the gate, 201 applied without it, its ID generated), an
/// update (`PATCH .../keysets/{keyset}`, 200 applied for a rename, 202 for
/// a gated re-enable), the page and the single read, each keyset as the
/// writes answer it; the refusals of the request layer (an `id` member, a
/// status-only body: 400) and of the library (422, 403, 404, 409); and a
/// disabled tenant, whose keysets stay readable and which takes only a
/// disable-only update.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_keyset_routes_write_and_read_a_tenants_keysets() {
    let (db, pool) = seeded().await;
    let router = router(&pool);
    let keysets = "/admin/v1/tenants/ten_a/keysets";
    let post = |key: &'static str, body: Value| {
        let router = router.clone();
        async move { send(&router, key, Method::POST, keysets, &body.to_string()).await }
    };
    let patch = |key: &'static str, id: &'static str, body: Value| {
        let router = router.clone();
        let uri = format!("{keysets}/{id}");
        async move { send(&router, key, Method::PATCH, &uri, &body.to_string()).await }
    };
    let get = |key: &'static str, uri: String| {
        let router = router.clone();
        async move { send(&router, key, Method::GET, &uri, "").await }
    };

    // The request layer and the library's refusals: nothing written.
    let before = snapshot(&pool).await;
    let create = json!({"name": "keyset-h", "status": "enabled", "acknowledge_widening": true});
    for body in [
        json!({"id": "kset_mine", "name": "keyset-h", "status": "enabled"}),
        json!({"tenant_id": "ten_a", "name": "keyset-h", "status": "enabled"}),
        json!({"name": "keyset-h"}),
    ] {
        error_answer(
            post(KEY_TRUST, body).await,
            StatusCode::BAD_REQUEST,
            "invalid_request",
        );
    }
    error_answer(
        post(KEY_TRUST, json!({"name": "keyset-h", "status": "disabled"})).await,
        StatusCode::UNPROCESSABLE_ENTITY,
        "widening_not_acknowledged",
    );
    for key in [KEY_TRUST_B, KEY_SEC] {
        error_answer(
            post(key, create.clone()).await,
            StatusCode::FORBIDDEN,
            "forbidden",
        );
    }
    error_answer(
        patch(
            KEY_TRUST,
            "ks_on",
            json!({"status": "disabled", "expected_revision": 1}),
        )
        .await,
        StatusCode::BAD_REQUEST,
        "invalid_request",
    );
    for (id, revision, status, error) in [
        ("ks_on", 2, StatusCode::CONFLICT, "stale_revision"),
        ("ks_b", 1, StatusCode::NOT_FOUND, "not_found"),
        ("ks_none", 1, StatusCode::NOT_FOUND, "not_found"),
    ] {
        error_answer(
            patch(
                KEY_TRUST,
                id,
                json!({"name": "keyset-z", "status": "enabled", "expected_revision": revision}),
            )
            .await,
            status,
            error,
        );
    }
    error_answer(
        patch(
            KEY_TRUST,
            "ks_on",
            json!({"name": "keyset-x", "status": "enabled", "expected_revision": 1}),
        )
        .await,
        StatusCode::CONFLICT,
        "conflict",
    );
    error_answer(
        patch(
            KEY_TRUST,
            "ks_off",
            json!({"name": "keyset-off", "status": "enabled", "expected_revision": 1}),
        )
        .await,
        StatusCode::UNPROCESSABLE_ENTITY,
        "widening_not_acknowledged",
    );
    assert_eq!(snapshot(&pool).await, before);

    // Under the gate: a create and a re-enable are pending.
    let (status, body) = post(KEY_TRUST, create.clone()).await;
    let plan = pending_answer(status, &body, "trust_keyset_create");
    assert_eq!(plan["name"], "keyset-h");
    assert!(plan["keyset_id"].as_str().unwrap().starts_with("kset_"));
    let (status, body) = patch(
        KEY_TRUST,
        "ks_off",
        json!({"name": "keyset-off-h", "status": "enabled", "expected_revision": 1,
               "acknowledge_widening": true}),
    )
    .await;
    let plan = pending_answer(status, &body, "trust_keyset_enable");
    assert_eq!(
        (&plan["keyset_id"], &plan["name"], &plan["prior_name"]),
        (
            &json!("ks_off"),
            &json!("keyset-off-h"),
            &json!("keyset-off")
        )
    );
    assert_eq!(
        stored(&pool, "ks_off").await,
        stored_as("ten_a", "keyset-off", "disabled", 1)
    );

    // Without the gate: a create applies, 201; a rename applies, 200.
    set_policy(&pool, false, false).await;
    let (status, body) = post(KEY_TRUST, create.clone()).await;
    assert_eq!(status, StatusCode::CREATED, "{body:?}");
    assert_eq!(body["result"], "applied");
    let created = body["object"].clone();
    let created_id = created["id"].as_str().unwrap().to_owned();
    assert!(created_id.starts_with("kset_"), "{created_id}");
    assert_eq!(
        created,
        json!({"id": created_id, "tenant_id": "ten_a", "name": "keyset-h",
               "status": "enabled", "revision": 1})
    );
    error_answer(
        post(KEY_TRUST, create.clone()).await,
        StatusCode::CONFLICT,
        "conflict",
    );
    let (status, body) = patch(
        KEY_TRUST,
        "ks_on",
        json!({"name": "keyset-on-h", "status": "enabled", "expected_revision": 1}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    let renamed = json!({"id": "ks_on", "tenant_id": "ten_a", "name": "keyset-on-h",
                         "status": "enabled", "revision": 2});
    assert_eq!(body, json!({"result": "applied", "object": renamed}));

    // The reads: by ID byte-wise (`ks_…` before `kset_…`), each keyset as a
    // write answers it.
    let off = json!({"id": "ks_off", "tenant_id": "ten_a", "name": "keyset-off",
                     "status": "disabled", "revision": 1});
    let x = json!({"id": "ks_x", "tenant_id": "ten_a", "name": "keyset-x",
                   "status": "enabled", "revision": 1});
    let (status, body) = get(KEY_TRUST, format!("{keysets}?limit=2")).await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    assert_eq!(
        body,
        json!({"keysets": [off.clone(), renamed.clone()], "next": "ks_on"})
    );
    let (status, body) = get(KEY_OTHER, format!("{keysets}?limit=2&after=ks_on")).await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    assert_eq!(
        body,
        json!({"keysets": [x.clone(), created.clone()], "next": null})
    );
    for (id, expected) in [("ks_on", &renamed), (created_id.as_str(), &created)] {
        let (status, body) = get(KEY_TRUST, format!("{keysets}/{id}")).await;
        assert_eq!(status, StatusCode::OK, "{body:?}");
        assert_eq!(&body, expected);
    }
    error_answer(
        get(KEY_TRUST, format!("{keysets}/ks_b")).await,
        StatusCode::NOT_FOUND,
        "not_found",
    );
    for key in [KEY_TRUST_B, KEY_SEC] {
        for uri in [keysets.to_owned(), format!("{keysets}/ks_on")] {
            error_answer(get(key, uri).await, StatusCode::FORBIDDEN, "forbidden");
        }
    }

    // A disabled tenant: its keysets stay readable; only a disable-only
    // update applies.
    set_tenant(&pool, "ten_a", "disabled").await;
    let (status, body) = get(KEY_TRUST, format!("{keysets}/ks_x")).await;
    assert_eq!((status, body), (StatusCode::OK, x.clone()));
    let (status, body) = get(KEY_TRUST, format!("{keysets}?limit=1")).await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    assert_eq!(body, json!({"keysets": [off], "next": "ks_off"}));
    let before = snapshot(&pool).await;
    error_answer(
        post(KEY_TRUST, create.clone()).await,
        StatusCode::CONFLICT,
        "tenant_disabled",
    );
    error_answer(
        patch(
            KEY_TRUST,
            "ks_x",
            json!({"name": "keyset-x-h", "status": "disabled", "expected_revision": 1}),
        )
        .await,
        StatusCode::CONFLICT,
        "tenant_disabled",
    );
    assert_eq!(snapshot(&pool).await, before);
    let (status, body) = patch(
        KEY_TRUST,
        "ks_x",
        json!({"name": "keyset-x", "status": "disabled", "expected_revision": 1}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    assert_eq!(body["object"]["status"], "disabled");
    assert_eq!(body["object"]["revision"], 2);
    assert_chain_intact(&pool).await;
    db.drop([pool]).await;
}

/// The keyset routes' statements as the runtime role. The writes on a
/// router over the runtime pool: a create pending under the gate (202) and
/// applied without it (201), an update applied at once (200) and a gated
/// re-enable (202). Then the reads write nothing and need no write
/// privilege: with every `INSERT`, `UPDATE`, `DELETE` and `TRUNCATE` of the
/// runtime role revoked (so that the database refuses any write as that
/// role, as the control shows), each read as that role answers exactly what
/// it answers as the owner: the pages, the single reads, a 404, a 403 and a
/// 401.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_keyset_routes_run_as_the_runtime_role() {
    let (mut db, pool) = seeded().await;
    let runtime = db.runtime_pool().await;
    let as_runtime = router(&runtime);
    let keysets = "/admin/v1/tenants/ten_a/keysets";
    let create =
        json!({"name": "keyset-rt", "status": "enabled", "acknowledge_widening": true}).to_string();

    // The writes as the runtime role.
    let (status, body) = send(&as_runtime, KEY_TRUST, Method::POST, keysets, &create).await;
    let plan = pending_answer(status, &body, "trust_keyset_create");
    assert_eq!(plan["name"], "keyset-rt");
    let (status, body) = send(
        &as_runtime,
        KEY_TRUST,
        Method::PATCH,
        &format!("{keysets}/ks_off"),
        &json!({"name": "keyset-off-rt", "status": "enabled", "expected_revision": 1,
                "acknowledge_widening": true})
        .to_string(),
    )
    .await;
    let plan = pending_answer(status, &body, "trust_keyset_enable");
    assert_eq!(plan["prior_name"], "keyset-off");
    set_policy(&pool, false, false).await;
    let (status, body) = send(&as_runtime, KEY_TRUST, Method::POST, keysets, &create).await;
    assert_eq!(status, StatusCode::CREATED, "{body:?}");
    let created_id = body["object"]["id"].as_str().unwrap().to_owned();
    assert_eq!(
        body,
        json!({"result": "applied", "object": {"id": created_id, "tenant_id": "ten_a",
               "name": "keyset-rt", "status": "enabled", "revision": 1}})
    );
    let (status, body) = send(
        &as_runtime,
        KEY_TRUST,
        Method::PATCH,
        &format!("{keysets}/ks_on"),
        &json!({"name": "keyset-on-rt", "status": "disabled", "expected_revision": 1}).to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body:?}");
    assert_eq!(
        body,
        json!({"result": "applied", "object": {"id": "ks_on", "tenant_id": "ten_a",
               "name": "keyset-on-rt", "status": "disabled", "revision": 2}})
    );
    assert_chain_intact(&pool).await;

    // The reads with the runtime role's writes revoked.
    let role = db.runtime_role_name();
    // The name is the test database's: digits, letters and underscores.
    sqlx::raw_sql(AssertSqlSafe(format!(
        "REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON ALL TABLES IN SCHEMA public FROM {role};"
    )))
    .execute(&pool)
    .await
    .unwrap();
    // The control: a write as the runtime role is refused.
    let refused = sqlx::query("UPDATE trust_keyset SET name = name")
        .execute(&runtime)
        .await
        .unwrap_err();
    let code = refused.as_database_error().and_then(|err| err.code());
    assert_eq!(code.as_deref(), Some("42501"), "{refused}");

    let before = snapshot(&pool).await;
    let as_owner = router(&pool);
    let mut reads: Vec<(&str, String)> = vec![
        (KEY_TRUST, keysets.to_owned()),
        (KEY_TRUST, format!("{keysets}?limit=1")),
        (KEY_OTHER, format!("{keysets}?limit=2&after=ks_off")),
        (KEY_TRUST, format!("{keysets}/ks_b")),
        (KEY_TRUST, format!("{keysets}/ks_none")),
        (KEY_SEC, keysets.to_owned()),
        (KEY_TRUST_B, format!("{keysets}/ks_on")),
        ("spki-sha256:unknown", format!("{keysets}/ks_on")),
        ("spki-sha256:unknown", keysets.to_owned()),
    ];
    for id in ["ks_on", "ks_x", "ks_off", created_id.as_str()] {
        reads.push((KEY_TRUST, format!("{keysets}/{id}")));
    }
    let mut statuses = Vec::new();
    for (key, uri) in &reads {
        let owner = send(&as_owner, key, Method::GET, uri, "").await;
        let answer = send(&as_runtime, key, Method::GET, uri, "").await;
        assert_eq!(answer, owner, "{key} {uri}");
        statuses.push(answer.0.as_u16());
    }
    assert_eq!(
        statuses,
        [
            200, 200, 200, 404, 404, 403, 403, 401, 401, 200, 200, 200, 200
        ]
    );
    let (_, page) = send(&as_runtime, KEY_TRUST, Method::GET, keysets, "").await;
    assert_eq!(page["keysets"].as_array().unwrap().len(), 4, "{page:?}");
    assert_eq!(snapshot(&pool).await, before);
    db.drop([runtime, pool]).await;
}
