//! Removing delivered issuance records past their retention (M2 WP19, part
//! 5d; `docs/proposals/issuance-log.md`, "Grants and retention"):
//! [`prune_issuance_records`] deletes one batch.
//! `crate::audit_sink::SealTask` calls it, on every replica and whatever the
//! state of the sink.
//!
//! A record goes 30 days of 24 hours after its `delivered_at`, by the
//! transaction's `now()`, as the delete trigger of `0022` requires; an
//! undelivered record never does. The batch is locked `FOR UPDATE SKIP
//! LOCKED`, so replicas pruning at once take different rows. The
//! transaction appends no event, so it may take records while the sealer
//! holds others (see [`issuance_seal`](super::issuance_seal)).

use sqlx::PgPool;

use super::{RegistryError, authority::BOUNDS};

/// The most records one prune deletes.
pub(crate) const PRUNE_BATCH: u64 = 1000;

/// The records past their retention, the longest delivered first, at most
/// `$1`. The ids are gathered into an array, so that the delete reads them
/// by the primary key whatever the planner expects of the subquery.
pub(crate) const PRUNE: &str = "DELETE FROM issuance_record WHERE id = ANY(ARRAY( \
         SELECT id FROM issuance_record \
         WHERE delivered_at < now() - interval '720 hours' \
         ORDER BY delivered_at LIMIT $1 FOR UPDATE SKIP LOCKED))";

/// Deletes up to [`PRUNE_BATCH`] records delivered more than 30 days ago and
/// returns how many.
///
/// # Errors
///
/// [`RegistryError`] for a failed statement. A commit that fails leaves its
/// outcome unknown; the next call takes what is left either way.
pub(crate) async fn prune_issuance_records(pool: &PgPool) -> Result<u64, RegistryError> {
    let mut transaction = pool
        .begin_with("BEGIN ISOLATION LEVEL READ COMMITTED")
        .await?;
    sqlx::query(BOUNDS).execute(&mut *transaction).await?;
    let deleted = sqlx::query(PRUNE)
        .bind(i64::try_from(PRUNE_BATCH).unwrap_or(i64::MAX))
        .execute(&mut *transaction)
        .await?
        .rows_affected();
    transaction.commit().await?;
    Ok(deleted)
}
