//! Sealing issuance records into the audit chain (M2 WP19, part 5b;
//! `docs/proposals/issuance-log.md`, "Delivery and tamper detection"):
//! [`seal_issuance_records`] takes one batch, appends its
//! `issuance_record.seal` event and writes that event's `sequence` on the
//! batch, in one transaction. `crate::audit_sink::SealTask` calls it.
//!
//! # The batch
//!
//! Up to [`SEAL_BATCH`] committed records, locked `FOR UPDATE SKIP LOCKED`:
//! replicas sealing at once take different rows. Two kinds wait:
//!
//! - records the sink's cursor passed without delivering them
//!   (`delivered_at IS NULL` and `seal_sequence` at or below
//!   `audit_sink_cursor.acked_sequence`), taken first and sealed again. The
//!   forwarder marks what it sends delivered with the cursor's advance, so
//!   such a record exists only where a sink change skipped its seal event,
//!   a forwarder older than part 5c sent that event without its records, or
//!   a seal named more records than one group carries;
//! - records without a `seal_sequence`, the smallest `id`s first.
//!
//! The transaction is `READ COMMITTED` whatever the database's default, and
//! takes the record rows `FOR UPDATE` before the audit chain's head, which
//! the append takes. So no transaction that holds the head may lock an
//! issuance record.
//!
//! The order of the seal events is not the order of the `id`s: sealers at
//! once take batches side by side and append in either order, and a record
//! whose transaction commits late is sealed after records of larger `id`s.
//! Only the records of one batch are in `id` order.
//!
//! In a `UTF8` database, which the schema requires (migrations README), no
//! stored record can hold up the oldest batch by not encoding: the
//! `CHECK`s of `0022` keep both times in the years the canonical JSON
//! writes and every integer within `2^53 - 1`, and every other column is
//! text or a 32-byte digest.
//!
//! # The event
//!
//! Actor `system`, no tenant, no revisions, outcome `success`, and as
//! `object_id` the lowercase hex of
//! `SHA-256("skyoauth.issuance.v1" 0x00 h1 h2 ... hn)`, where `hi` is the
//! SHA-256 of a record's canonical JSON and the records are in `id` order.

use std::{fmt, time::SystemTime};

use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row, postgres::PgRow};

use super::{
    NewAuditEvent, RegistryError, append_audit_event,
    authority::{BOUNDS, retried},
    events::AuditActor,
    issuance_record::{GithubRun, RecordColumns, SEAL_BATCH, canonical_json},
};
use crate::ids::{IdError, IdGenerator, IdKind};

/// The domain of a batch's digest, its NUL included.
const DIGEST_PREFIX: &[u8] = b"skyoauth.issuance.v1\0";

/// A record's columns as [`record_json`] reads them, times as microseconds
/// since the Unix epoch.
macro_rules! record_columns {
    () => {
        "id, (extract(epoch FROM issued_at) * 1000000)::bigint AS issued_at, \
         (extract(epoch FROM expires_at) * 1000000)::bigint AS expires_at, \
         kid, jti, tenant_id, grant_id, mode, sub, act_sub, audience, policy_revision_id, \
         signing_input_sha256, github_run_id, github_run_attempt"
    };
}
pub(super) use record_columns;

/// A sealed record the sink's cursor passed and that is not delivered.
macro_rules! passed {
    () => {
        "delivered_at IS NULL \
         AND seal_sequence <= (SELECT acked_sequence FROM audit_sink_cursor)"
    };
}

/// How many records wait, each kind counted up to `$1`, without locking
/// them. The records passed are ordered as [`PASSED`] takes them: unordered,
/// the planner, which does not know the cursor's value, reads another index
/// of the undelivered rows and filters the whole backlog.
///
/// `0023`'s partial index holds `seal_sequence` alone, and both order by
/// it. With `id` as a second column of that index, the planner takes
/// `0022`'s index of every record's `seal_sequence` and filters the whole
/// delivered history. This assumes custom plans: a generic plan does not
/// know the limit either.
pub(crate) const WAITING: &str = concat!(
    "SELECT count(*) FROM ( \
         (SELECT FROM issuance_record WHERE seal_sequence IS NULL LIMIT $1) \
         UNION ALL (SELECT FROM issuance_record WHERE ",
    passed!(),
    " ORDER BY seal_sequence LIMIT $1)) AS waiting"
);

/// The records to seal again, at most `$1`.
pub(crate) const PASSED: &str = concat!(
    "SELECT ",
    record_columns!(),
    " FROM issuance_record WHERE ",
    passed!(),
    " ORDER BY seal_sequence LIMIT $1 FOR UPDATE SKIP LOCKED"
);

/// The next records never sealed, at most `$1`.
const UNSEALED: &str = concat!(
    "SELECT ",
    record_columns!(),
    " FROM issuance_record WHERE seal_sequence IS NULL \
     ORDER BY id LIMIT $1 FOR UPDATE SKIP LOCKED"
);

const SEAL: &str = "UPDATE issuance_record SET seal_sequence = $1 WHERE id = ANY($2)";

/// Why a batch was not sealed, or may not have been. Nothing of it was
/// written, unless the commit failed, which leaves its outcome unknown.
#[derive(Debug)]
pub enum SealError {
    /// No ID for the seal event.
    Id(IdError),
    /// A statement failed, or a stored record cannot be encoded.
    Store(RegistryError),
}

impl SealError {
    /// Whether to try the batch again soon: a serialization failure, a
    /// deadlock, `lock_not_available` (`55P03`, the chain's head held by
    /// another write) or `query_canceled` (`57014`).
    pub fn is_retry(&self) -> bool {
        matches!(self, Self::Store(err) if retried(err))
    }
}

impl fmt::Display for SealError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Id(err) => write!(f, "no ID for the seal event: {err}"),
            Self::Store(err) => write!(f, "the records could not be sealed: {err}"),
        }
    }
}

impl std::error::Error for SealError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Id(err) => Some(err),
            Self::Store(err) => Some(err),
        }
    }
}

impl From<RegistryError> for SealError {
    fn from(err: RegistryError) -> Self {
        Self::Store(err)
    }
}

impl From<sqlx::Error> for SealError {
    fn from(err: sqlx::Error) -> Self {
        Self::Store(err.into())
    }
}

/// Seals the next batch of records if at least `at_least` wait, and returns
/// how many it sealed: `None`, with nothing written, when fewer wait (rows
/// another transaction holds do not count). The transaction takes the
/// finalize transaction's time bounds.
///
/// # Errors
///
/// [`SealError`]. An error before the commit rolls the transaction back. A
/// commit that fails leaves its outcome unknown (the server may have
/// committed before the connection broke): the batch is then sealed whole or
/// not at all, and the next call does not take a sealed batch again before
/// the sink's cursor has passed its event.
pub(crate) async fn seal_issuance_records(
    pool: &PgPool,
    ids: &dyn IdGenerator,
    at_least: i64,
) -> Result<Option<i64>, SealError> {
    let mut transaction = pool
        .begin_with("BEGIN ISOLATION LEVEL READ COMMITTED")
        .await?;
    sqlx::query(BOUNDS).execute(&mut *transaction).await?;
    // A row lock writes to its row, so a batch still too small is counted,
    // not locked.
    if at_least > 1 {
        let waiting: i64 = sqlx::query_scalar(WAITING)
            .bind(at_least)
            .fetch_one(&mut *transaction)
            .await?;
        if waiting < at_least {
            transaction.rollback().await?;
            return Ok(None);
        }
    }
    let mut rows = sqlx::query(PASSED)
        .bind(SEAL_BATCH)
        .fetch_all(&mut *transaction)
        .await?;
    let room = SEAL_BATCH - i64::try_from(rows.len()).unwrap_or(SEAL_BATCH);
    rows.extend(
        sqlx::query(UNSEALED)
            .bind(room)
            .fetch_all(&mut *transaction)
            .await?,
    );
    let count = i64::try_from(rows.len()).unwrap_or(SEAL_BATCH);
    if count == 0 || count < at_least {
        transaction.rollback().await?;
        return Ok(None);
    }
    let mut records = Vec::with_capacity(rows.len());
    for row in &rows {
        let (id, json) = record_json(row)?;
        records.push((id, json.ok_or_else(unreadable)?));
    }
    // The digest takes the records in `id` order.
    records.sort_unstable_by_key(|(id, _)| *id);
    let (sealed, hashes): (Vec<i64>, Vec<[u8; 32]>) = records
        .iter()
        .map(|(id, json)| (*id, record_hash(json)))
        .unzip();
    let event = NewAuditEvent {
        id: ids.new_id(IdKind::AuditEvent).map_err(SealError::Id)?,
        tenant_id: None,
        timestamp: SystemTime::now(),
        actor: AuditActor::System,
        action: "issuance_record.seal".into(),
        object_id: batch_digest(&hashes),
        previous_revision: None,
        new_revision: None,
        outcome: "success".into(),
    };
    let event = append_audit_event(&mut transaction, &event).await?;
    sqlx::query(SEAL)
        .bind(event.sequence)
        .bind(&sealed)
        .execute(&mut *transaction)
        .await?;
    transaction.commit().await?;
    Ok(Some(count))
}

/// A record's hash: the SHA-256 of its canonical JSON.
pub(crate) fn record_hash(json: &str) -> [u8; 32] {
    Sha256::digest(json.as_bytes()).into()
}

/// A batch's digest, the seal event's `object_id`, over its records' hashes
/// in `id` order.
pub(crate) fn batch_digest(hashes: &[[u8; 32]]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(DIGEST_PREFIX);
    for hash in hashes {
        hasher.update(hash);
    }
    crate::audit_sink::hex(&hasher.finalize())
}

/// The `id` of a row of [`record_columns`] and its canonical JSON, `None`
/// for a row that has none.
pub(super) fn record_json(row: &PgRow) -> Result<(i64, Option<String>), sqlx::Error> {
    let id: i64 = row.try_get("id")?;
    let signing_input: Vec<u8> = row.try_get("signing_input_sha256")?;
    let signing_input = <[u8; 32]>::try_from(signing_input).map_err(|_| unreadable())?;
    let github_run = match (
        row.try_get("github_run_id")?,
        row.try_get("github_run_attempt")?,
    ) {
        (Some(id), Some(attempt)) => Some(GithubRun { id, attempt }),
        _ => None,
    };
    let act_sub: Option<String> = row.try_get("act_sub")?;
    let json = canonical_json(&RecordColumns {
        id,
        issued_at: row.try_get("issued_at")?,
        expires_at: row.try_get("expires_at")?,
        kid: row.try_get("kid")?,
        jti: row.try_get("jti")?,
        tenant_id: row.try_get("tenant_id")?,
        grant_id: row.try_get("grant_id")?,
        mode: row.try_get("mode")?,
        sub: row.try_get("sub")?,
        act_sub: act_sub.as_deref(),
        audience: row.try_get("audience")?,
        policy_revision_id: row.try_get("policy_revision_id")?,
        signing_input_sha256: &signing_input,
        github_run,
    });
    Ok((id, json))
}

/// A stored record that cannot be encoded, which the checks of `0022` rule
/// out.
fn unreadable() -> sqlx::Error {
    sqlx::Error::Decode("an issuance record cannot be encoded".into())
}
