//! The store side of delivering issuance records to the external sink (M2
//! WP19, part 5c; `docs/proposals/issuance-log.md`, "Delivery and tamper
//! detection"): the records of one seal event, their `delivered_at` once
//! the sink confirmed them, and what is still undelivered. The audit sink
//! forwarder and `crate::audit_sink::SealTask` call them under the runtime
//! role; none locks a record before it marks it.

use std::time::{Duration, SystemTime};

use sqlx::{PgConnection, PgPool, Row};

use super::{
    RegistryError,
    authority::BOUNDS,
    issuance_record::{SEAL_BATCH, time_of},
    issuance_seal::{record_columns, record_json},
};

/// The records of one seal event, at most `$2`, in `id` order, delivered or
/// not: a receiver checks the event's digest over all of them.
const SEALED: &str = concat!(
    "SELECT ",
    record_columns!(),
    " FROM issuance_record WHERE seal_sequence = $1 ORDER BY id LIMIT $2"
);

/// Marks records delivered; the database stamps its own clock. A record
/// sealed again since it was read keeps no mark.
const DELIVERED: &str = "UPDATE issuance_record SET delivered_at = now() \
     WHERE seal_sequence = $1 AND id = ANY($2) AND delivered_at IS NULL";

/// The number of undelivered records, as the backlog bound counts them
/// (gaps included), and the age in microseconds of the oldest: the half-bound
/// alert compares it whole, and only the log rounds it.
const UNDELIVERED: &str = "SELECT max(id) - min(id) + 1, \
     floor(extract(epoch FROM statement_timestamp() - min(issued_at)) * 1000000)::bigint \
     FROM issuance_record WHERE delivered_at IS NULL";

/// A sealed record as read for delivery.
pub(crate) struct SealedRecord {
    pub(crate) id: i64,
    pub(crate) issued_at: SystemTime,
    /// Its canonical JSON; `None` for a row that has none, which the
    /// `CHECK`s of `0022` rule out.
    pub(crate) json: Option<String>,
}

/// The records of one seal event that the sink confirmed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Delivered {
    pub(crate) seal_sequence: i64,
    pub(crate) ids: Vec<i64>,
}

/// The undelivered records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Undelivered {
    pub(crate) records: i64,
    /// The age of the oldest, by the database's clock.
    pub(crate) oldest: Duration,
}

/// The records sealed by the event at `seal_sequence`: one more than a
/// seal's [`SEAL_BATCH`] at most, so that a larger group, which no sealer
/// writes, is seen as one.
///
/// # Errors
///
/// [`RegistryError`] for a failed statement.
pub(crate) async fn read_sealed_records(
    connection: &mut PgConnection,
    seal_sequence: i64,
) -> Result<Vec<SealedRecord>, RegistryError> {
    let rows = sqlx::query(SEALED)
        .bind(seal_sequence)
        .bind(SEAL_BATCH + 1)
        .fetch_all(&mut *connection)
        .await?;
    let mut records = Vec::with_capacity(rows.len());
    for row in &rows {
        let (id, json) = record_json(row)?;
        records.push(SealedRecord {
            id,
            issued_at: time_of(row.try_get("issued_at")?),
            json,
        });
    }
    Ok(records)
}

/// Sets `delivered_at` on the records of `delivered` that are still sealed
/// by its event and have none.
///
/// # Errors
///
/// [`RegistryError`] for a failed statement.
pub(crate) async fn mark_delivered(
    connection: &mut PgConnection,
    delivered: &Delivered,
) -> Result<(), RegistryError> {
    sqlx::query(DELIVERED)
        .bind(delivered.seal_sequence)
        .bind(&delivered.ids)
        .execute(&mut *connection)
        .await?;
    Ok(())
}

/// Whether a forwarder's lease on the sink's cursor is live.
const LEASE_LIVE: &str = "SELECT EXISTS (SELECT FROM audit_sink_cursor \
     WHERE lease_owner IS NOT NULL AND lease_expires_at > now())";

/// The undelivered records while no forwarder holds the sink's lease; `None`
/// while one does, or when there is none.
///
/// # Errors
///
/// [`RegistryError`] for a failed statement.
pub(crate) async fn unheld_undelivered_records(
    pool: &PgPool,
) -> Result<Option<Undelivered>, RegistryError> {
    let mut transaction = pool
        .begin_with("BEGIN ISOLATION LEVEL READ COMMITTED")
        .await?;
    sqlx::query(BOUNDS).execute(&mut *transaction).await?;
    let held: bool = sqlx::query_scalar(LEASE_LIVE)
        .fetch_one(&mut *transaction)
        .await?;
    let undelivered = if held {
        None
    } else {
        undelivered_records(&mut transaction).await?
    };
    transaction.commit().await?;
    Ok(undelivered)
}

/// The undelivered records, or `None` when there is none.
///
/// # Errors
///
/// [`RegistryError`] for a failed statement.
pub(crate) async fn undelivered_records(
    connection: &mut PgConnection,
) -> Result<Option<Undelivered>, RegistryError> {
    let (records, oldest): (Option<i64>, Option<i64>) = sqlx::query_as(UNDELIVERED)
        .fetch_one(&mut *connection)
        .await?;
    Ok(records.zip(oldest).map(|(records, oldest)| Undelivered {
        records,
        oldest: Duration::from_micros(u64::try_from(oldest).unwrap_or(0)),
    }))
}
