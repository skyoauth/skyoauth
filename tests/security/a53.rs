//! A53: unsupported impersonation create/import, then capability upgrade
//! and activation attempts. Expected: a disabled/reapproval record
//! round-trips normally; enabled unsupported input rejects;
//! upgrade/PATCH/import cannot activate (tasks §8; T10.11, T12.10).
//!
//! **Evidence for A53's M1a stage ("disabled record: create and PATCH
//! refusal, restart, database refusal of an active record"), which is
//! `implemented`.** The export/import round-trip and the startup and import
//! rejection are A53's M2 stage.
//! They run through the typed registry API
//! (`skyoauth_service::persistence::registry`) against a real PostgreSQL,
//! one fresh database per test; the record is the dormant impersonation
//! grant (disabled, `requires_reapproval`).
//!
//! - **Positive.** `a53_pos_dormant_record_stored_and_read_back`: the
//!   disabled, `requires_reapproval` record is created, read and listed
//!   unchanged. This is a round trip through the registry API only, **not**
//!   the export/import round trip of the row, and nothing restarts (the
//!   served round trip is `security::a53_wire`'s, and the restart of the
//!   built server `security::a53_server_start`'s).
//! - **Negative.** An impersonation grant created enabled
//!   (`a53_neg_enabled_create_refused`), with its reapproval marker cleared
//!   (`activation_state = not_required`;
//!   `a53_neg_reapproval_cleared_create_refused`) or both
//!   (`a53_neg_enabled_reapproval_cleared_create_refused`) is refused by its
//!   `0004` check and not stored; an update that enables the stored record
//!   (`a53_neg_enabling_patch_refused`) is refused, by the `0009` guard
//!   that freezes a stored impersonation grant (`Guard`), and changes
//!   nothing.
//!   "PATCH" here is `update_service_grant`, the library call; the served
//!   `PATCH` and the list additions of the grant routes, over mutual TLS
//!   and with each refusal's control, are `security::a53_wire`'s. The tests
//!   are named after the values they write: they do not claim to settle what
//!   the row's "approved" means for this record, which the spec does not
//!   define.
//!
//! The same storage rules are A38's M1a evidence (`security::a38`); both
//! modules take the cases and assertions from `security::grant_fixture`, so
//! each refusal is stated once.
//!
//! - **Restore state.**
//!   `a53_neg_the_database_refuses_to_store_an_active_record`: a restore
//!   writes rows, not API calls, so this one test sends SQL. It copies the
//!   stored dormant record and its list rows under a new ID and name, with
//!   the `status` or `activation_state` of an active record, as an ordinary
//!   insert and again with `session_replication_role = replica`, as a data
//!   restore that skips triggers runs: the `0004` check refuses each and no
//!   row is stored. The control is the same copy left dormant, which
//!   commits.
//!
//! Not covered here: export and import, startup with an active unsupported
//! record and rewriting nothing on that refusal (A53's M2 stage; no such
//! record can be stored to seed it,
//! docs/testing/conformance-layout.md, "Restore-state cases"). The M1b
//! forward-migration stage is `security::a53_migration`.

use skyoauth_service::persistence::{
    PgPool,
    registry::{self, ActivationState, GrantMode, RegistryError, Status},
};
use sqlx::AssertSqlSafe;

use super::grant_fixture::{
    CREATE_REFUSALS, UPDATE_REFUSALS, assert_create_refused, assert_stored, assert_update_refused,
    dormant, grant, tenant,
};

/// Creates the impersonation grant of one [`CREATE_REFUSALS`] case and
/// checks its refusal.
async fn create_refused(case: (Status, ActivationState, &str)) {
    let (db, pool) = tenant().await;
    let (status, activation_state, constraint) = case;
    let new = grant(
        "grt_imp",
        GrantMode::Impersonation,
        status,
        activation_state,
    );
    assert_create_refused(&pool, &new, constraint).await;
    db.drop([pool]).await;
}

#[tokio::test]
async fn a53_pos_dormant_record_stored_and_read_back() {
    let (db, pool) = tenant().await;
    assert_stored(&pool, &dormant("grt_imp")).await;
    db.drop([pool]).await;
}

#[tokio::test]
async fn a53_neg_enabled_create_refused() {
    let [enabled, _, _] = CREATE_REFUSALS;
    assert_eq!(
        (enabled.0, enabled.1),
        (Status::Enabled, ActivationState::RequiresReapproval)
    );
    create_refused(enabled).await;
}

#[tokio::test]
async fn a53_neg_reapproval_cleared_create_refused() {
    let [_, cleared, _] = CREATE_REFUSALS;
    assert_eq!(
        (cleared.0, cleared.1),
        (Status::Disabled, ActivationState::NotRequired)
    );
    create_refused(cleared).await;
}

#[tokio::test]
async fn a53_neg_enabled_reapproval_cleared_create_refused() {
    let [_, _, both] = CREATE_REFUSALS;
    assert_eq!(
        (both.0, both.1),
        (Status::Enabled, ActivationState::NotRequired)
    );
    create_refused(both).await;
}

/// Both enabling updates, with the reapproval marker kept and cleared, are
/// refused by the `0009` guard (`Guard`) before any `0004` check.
#[tokio::test]
async fn a53_neg_enabling_patch_refused() {
    let (db, pool) = tenant().await;
    let stored = assert_stored(&pool, &dormant("grt_imp")).await;
    let [enabling, _, enabling_and_clearing] = UPDATE_REFUSALS;
    for (status, activation_state) in [enabling, enabling_and_clearing] {
        assert_eq!(status, Status::Enabled);
        assert_update_refused(&pool, &stored, status, activation_state).await;
    }
    db.drop([pool]).await;
}

/// Copies the stored grant `grt_imp` and its list rows to `id` with
/// `status` and `activation_state`, in one transaction, by SQL.
async fn restore_copy(
    pool: &PgPool,
    id: &str,
    status: Status,
    activation_state: ActivationState,
    replica: bool,
) -> Result<(), sqlx::Error> {
    let status = match status {
        Status::Enabled => "enabled",
        Status::Disabled => "disabled",
    };
    let activation_state = match activation_state {
        ActivationState::NotRequired => "not_required",
        ActivationState::RequiresReapproval => "requires_reapproval",
    };
    let mut transaction = pool.begin().await?;
    if replica {
        sqlx::query("SET LOCAL session_replication_role = replica")
            .execute(&mut *transaction)
            .await?;
    }
    sqlx::query(
        "INSERT INTO service_grant \
         SELECT (jsonb_populate_record(g, jsonb_build_object(\
             'id', $1::text, 'name', $1::text, 'status', $2::text, \
             'activation_state', $3::text))).* \
         FROM service_grant g WHERE g.id = 'grt_imp'",
    )
    .bind(id)
    .bind(status)
    .bind(activation_state)
    .execute(&mut *transaction)
    .await?;
    for table in ["service_grant_binding", "service_grant_resource_server"] {
        let copied = sqlx::query(AssertSqlSafe(format!(
            "INSERT INTO {table} \
             SELECT (jsonb_populate_record(r, jsonb_build_object('grant_id', $1::text))).* \
             FROM {table} r WHERE r.grant_id = 'grt_imp'"
        )))
        .bind(id)
        .execute(&mut *transaction)
        .await?;
        assert_eq!(copied.rows_affected(), 1, "{table}");
    }
    transaction.commit().await
}

/// Copies of `grt_imp` restored into `pool`'s database, with and without
/// `session_replication_role = replica`: every active one is refused by its
/// constraint and reads as absent, and the dormant control is stored.
pub(super) async fn assert_restore_refuses_active_copies(pool: &PgPool, tenant_id: &str) {
    for (index, (status, activation_state, constraint)) in CREATE_REFUSALS.into_iter().enumerate() {
        for replica in [false, true] {
            let id = format!("grt_restored_{index}_{replica}");
            let error = restore_copy(pool, &id, status, activation_state, replica)
                .await
                .expect_err("an active record was stored");
            let refused = error.as_database_error().expect("a database error");
            assert_eq!(refused.constraint(), Some(constraint), "{id}: {error}");
            let read = registry::get_service_grant(pool, tenant_id, &id).await;
            assert!(matches!(read, Err(RegistryError::NotFound)), "{read:?}");
        }
    }
    // The control: the same copy, left dormant.
    for replica in [false, true] {
        let id = format!("grt_dormant_{replica}");
        restore_copy(
            pool,
            &id,
            Status::Disabled,
            ActivationState::RequiresReapproval,
            replica,
        )
        .await
        .unwrap();
        let read = registry::get_service_grant(pool, tenant_id, &id).await;
        assert_eq!(read.unwrap().status, Status::Disabled);
    }
}

#[tokio::test]
async fn a53_neg_the_database_refuses_to_store_an_active_record() {
    let (db, pool) = tenant().await;
    let stored = assert_stored(&pool, &dormant("grt_imp")).await;
    assert_restore_refuses_active_copies(&pool, &stored.tenant_id).await;
    db.drop([pool]).await;
}
