//! The stored cursor and the lease of the forwarder (migration `0012`; D6
//! proposal, "The cursor, the lease and replicas").
//!
//! Each step is one short `READ COMMITTED` transaction that sets its own
//! `statement_timeout`, `lock_timeout` and
//! `idle_in_transaction_session_timeout`, so no database lock is held while
//! the forwarder talks to the network. Every statement compares the
//! forwarder's own configuration digest with the policy row's
//! `audit_sink_config_digest`: while that column is `NULL` (no row yet, or
//! the server's start mirrored no sink; S8), `$own = NULL` is never true,
//! and nothing is acquired or advanced.
//!
//! The handover (D6d): a cursor under another digest than the policy
//! row's, which is the forwarder's, is taken by [`acquire_handover`] with
//! its anchor, the earliest mirror digest change (`change_sink`, outcome
//! `success`) after the cursor, and moved by [`reset`] to the anchor's
//! predecessor under the forwarder's digest, a compare and set on the
//! old position and digest under the holder's live lease. No anchor: the
//! handover is refused, as before D6d.
//!
//! A cursor under another digest whose sink identity is the forwarder's is
//! no handover: the sink is the same one with other TLS material (IR-053,
//! lead decision, #583). [`rekey`] moves it to the forwarder's digest and
//! keeps its position, so nothing is skipped.

use std::time::Duration;

use sqlx::{PgPool, Postgres, Row, Transaction};

use crate::persistence::registry::{
    Delivered, RegistryError, mark_delivered,
    mirror::{CHANGE_SINK, OUTCOME},
};

/// Every transaction of the forwarder.
const BEGIN: &str = "BEGIN ISOLATION LEVEL READ COMMITTED";

/// The transaction's `lock_timeout` and `statement_timeout`, both `$1`, and
/// its `idle_in_transaction_session_timeout`, `$2`, as
/// `local_transport::ops` sets them.
const SET_TIMEOUTS: &str = "SELECT set_config('lock_timeout', $1, true), \
     set_config('statement_timeout', $1, true), \
     set_config('idle_in_transaction_session_timeout', $2, true)";

/// Acquire or renew: `$1` the owner, `$2` the TTL in milliseconds, `$3` the
/// forwarder's digest, `$4` its sink identity, which is stored beside the
/// digest the `WHERE` allows (none, or `$3`). The digest predicates are in the `WHERE`, so a
/// replica whose digest differs from the policy row's, or from the one the
/// cursor was advanced under, never takes or renews the lease. It also
/// returns the audit chain head as this statement sees it (one snapshot
/// with the digest check, no row lock): the bound of the cycle's read. The
/// first acquire stamps the forwarder's digest on a cursor that has none
/// (D6d), so a sink that took the lease and then changed before anything
/// was acknowledged is still a sink change, handed over.
const ACQUIRE: &str = "UPDATE audit_sink_cursor \
     SET lease_owner = $1, lease_expires_at = now() + $2::bigint * interval '1 millisecond', \
         config_digest = coalesce(config_digest, $3), sink_identity = $4 \
     WHERE (lease_owner IS NULL OR lease_owner = $1 OR lease_expires_at < now()) \
       AND (config_digest IS NULL OR config_digest = $3) \
       AND $3 = (SELECT audit_sink_config_digest FROM instance_security_policy) \
     RETURNING acked_sequence, acked_hash, \
       (SELECT h.sequence FROM audit_chain_head h) AS bound_sequence, \
       (SELECT h.head_hash FROM audit_chain_head h) AS bound_hash";

/// Why an acquire returned no row: the cursor's digest and the policy
/// row's (`NULL` when there is no policy row).
const DIAGNOSE: &str = "SELECT c.config_digest, \
     (SELECT p.audit_sink_config_digest FROM instance_security_policy p) AS policy_digest \
     FROM audit_sink_cursor c";

/// Advance (compare and set): `$1` the owner, `$2` the TTL in
/// milliseconds, `$3` the digest, `$4` the old `acked_sequence`, `$5` the
/// new one, `$6` its hash. It also renews the lease.
const ADVANCE: &str = "UPDATE audit_sink_cursor \
     SET acked_sequence = $5, acked_hash = $6, config_digest = $3, updated_at = now(), \
         lease_expires_at = now() + $2::bigint * interval '1 millisecond' \
     WHERE lease_owner = $1 AND lease_expires_at > now() AND acked_sequence = $4 \
       AND (config_digest IS NULL OR config_digest = $3) \
       AND $3 = (SELECT audit_sink_config_digest FROM instance_security_policy)";

/// Locks the holder's live lease while the policy row holds its digest:
/// `$1` the owner, `$2` the digest. It does not renew: a handover that can
/// no longer reset must not keep the next sink waiting longer.
const HOLD: &str = "SELECT FROM audit_sink_cursor \
     WHERE lease_owner = $1 AND lease_expires_at > now() \
       AND $2 = (SELECT audit_sink_config_digest FROM instance_security_policy) \
     FOR UPDATE";

/// Release: only the holder's own lease.
const RELEASE: &str = "UPDATE audit_sink_cursor \
     SET lease_owner = NULL, lease_expires_at = NULL WHERE lease_owner = $1";

/// The anchor of a handover (D6d): the earliest event after the cursor
/// that is the mirror's digest change, the sink-changed record of IR-053
/// (an instance event, the parameter `$action` the action `change_sink`
/// and `$outcome` the mirror's outcome on the policy row's `instance_id`;
/// `record_validation`'s `change_sink` events have outcomes of their own).
/// The filter is the `0002` partial index
/// `audit_event_instance_action_object_id_sequence_idx`
/// (`(action, object_id, sequence DESC) WHERE tenant_id IS NULL`), read
/// from the cursor's position.
macro_rules! anchor {
    ($action:literal, $outcome:literal) => {
        concat!(
            "SELECT e.sequence, e.prev_hash FROM audit_event e \
             WHERE e.tenant_id IS NULL AND e.action = ",
            $action,
            " AND e.object_id = (SELECT p.instance_id FROM instance_security_policy p) \
             AND e.outcome = ",
            $outcome,
            " AND e.sequence > (SELECT k.acked_sequence FROM audit_sink_cursor k) \
             ORDER BY e.sequence LIMIT 1"
        )
    };
}

/// The re-key of a cursor whose sink identity is the forwarder's and whose
/// digest is not: `$1` the owner, `$2` the TTL in milliseconds, `$3` the
/// forwarder's digest, `$4` its identity. It moves no position. The policy
/// row must hold `$3`, so a replica still running the old configuration
/// cannot move the cursor back (until it restarts, and its start writes its
/// digest to the policy row again), and a live lease of another holder is
/// respected. A cursor with no identity matches nothing. It returns the
/// position.
const REKEY: &str = "UPDATE audit_sink_cursor \
     SET lease_owner = $1, lease_expires_at = now() + $2::bigint * interval '1 millisecond', \
         config_digest = $3, updated_at = now() \
     WHERE (lease_owner IS NULL OR lease_owner = $1 OR lease_expires_at < now()) \
       AND config_digest <> $3 AND sink_identity = $4 \
       AND $3 = (SELECT audit_sink_config_digest FROM instance_security_policy) \
     RETURNING acked_sequence";

/// The handover's acquire: `$1` the owner, `$2` the TTL in milliseconds,
/// `$3` the forwarder's digest, `$4` and `$5` the anchor's action and
/// outcome, `$6` the forwarder's sink identity, under which a cursor is
/// re-keyed ([`REKEY`]) and never handed over. Takes the lease of a cursor advanced (or stamped) under another
/// digest, while the policy row holds this forwarder's and an anchor
/// follows the cursor; a live lease of another holder is respected. It
/// moves no position: [`RESET`] does, after the drain.
const HANDOVER: &str = concat!(
    "UPDATE audit_sink_cursor c \
     SET lease_owner = $1, lease_expires_at = now() + $2::bigint * interval '1 millisecond' \
     FROM (",
    anchor!("$4", "$5"),
    ") anchor \
     WHERE (c.lease_owner IS NULL OR c.lease_owner = $1 OR c.lease_expires_at < now()) \
       AND c.config_digest <> $3 AND c.sink_identity IS DISTINCT FROM $6 \
       AND $3 = (SELECT audit_sink_config_digest FROM instance_security_policy) \
     RETURNING c.acked_sequence, c.acked_hash, c.config_digest, \
       anchor.sequence AS anchor_sequence, anchor.prev_hash AS anchor_prev_hash"
);

/// Whether an anchor follows the cursor, when [`HANDOVER`] took nothing:
/// `$1` and `$2` the anchor's action and outcome.
const ANCHOR: &str = anchor!("$1", "$2");

/// The reset of a handover (compare and set): `$1` the owner, `$2` the TTL
/// in milliseconds, `$3` the new digest, `$4` the old digest, `$5` the old
/// `acked_sequence`, `$6` the new one (the anchor's predecessor), `$7` its
/// hash (the anchor's `prev_hash`), `$8` the new sink identity. Only under the holder's live lease,
/// from the cursor the handover's acquire returned, while the policy row
/// holds the new digest. It also renews the lease.
const RESET: &str = "UPDATE audit_sink_cursor \
     SET acked_sequence = $6, acked_hash = $7, config_digest = $3, sink_identity = $8, \
         updated_at = now(), \
         lease_expires_at = now() + $2::bigint * interval '1 millisecond' \
     WHERE lease_owner = $1 AND lease_expires_at > now() \
       AND acked_sequence = $5 AND config_digest = $4 \
       AND $3 = (SELECT audit_sink_config_digest FROM instance_security_policy)";

/// The timeouts of the forwarder's transactions.
#[derive(Debug, Clone, Copy)]
pub(super) struct Timeouts {
    /// `statement_timeout` and `lock_timeout`.
    pub(super) statement: Duration,
    /// `idle_in_transaction_session_timeout`.
    pub(super) idle: Duration,
}

/// The cursor as an acquire returned it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Acked {
    pub(super) sequence: i64,
    /// `None` at sequence 0.
    pub(super) hash: Option<[u8; 32]>,
}

/// The audit chain head an acquire saw: the cycle reads no event past
/// it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Bound {
    pub(super) sequence: i64,
    /// `None` at sequence 0.
    pub(super) hash: Option<[u8; 32]>,
}

/// The outcome of an acquire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Lease {
    /// This forwarder holds the lease; the cursor and the chain head.
    Held(Acked, Bound),
    /// Another forwarder with a matching digest holds the lease.
    Busy,
    /// The policy row has no sink digest (the last start mirrored no sink),
    /// or there is no policy row.
    PolicyUnset,
    /// The policy row's digest is not this forwarder's.
    PolicyMismatch,
    /// The cursor was advanced under another digest: the sink changed.
    CursorMismatch,
}

/// A failure of the store, by SQLSTATE when the database gave one; never
/// the database's message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct StoreError {
    pub(super) sqlstate: Option<String>,
}

impl From<sqlx::Error> for StoreError {
    fn from(error: sqlx::Error) -> Self {
        Self {
            sqlstate: error
                .as_database_error()
                .and_then(|error| error.code())
                .map(|code| code.into_owned()),
        }
    }
}

impl From<RegistryError> for StoreError {
    fn from(error: RegistryError) -> Self {
        Self {
            sqlstate: error.sqlstate().map(|code| code.into_owned()),
        }
    }
}

fn milliseconds(duration: Duration) -> i64 {
    i64::try_from(duration.as_millis()).unwrap_or(i64::MAX)
}

/// Begins a `READ COMMITTED` transaction with the timeouts set.
pub(super) async fn begin(
    pool: &PgPool,
    timeouts: Timeouts,
) -> Result<Transaction<'static, Postgres>, StoreError> {
    let mut transaction = pool.begin_with(BEGIN).await?;
    sqlx::query(SET_TIMEOUTS)
        .bind(format!("{}ms", milliseconds(timeouts.statement)))
        .bind(format!("{}ms", milliseconds(timeouts.idle)))
        .execute(&mut *transaction)
        .await?;
    Ok(transaction)
}

fn hash_of(bytes: Option<Vec<u8>>) -> Result<Option<[u8; 32]>, StoreError> {
    // The 0012 check keeps the column at 32 bytes.
    bytes
        .map(|bytes| <[u8; 32]>::try_from(bytes).map_err(|_| StoreError { sqlstate: None }))
        .transpose()
}

/// A forwarder's claim on the cursor: its lease owner, its configuration
/// digest, the lease TTL and the timeouts of its transactions.
#[derive(Debug, Clone)]
pub(super) struct Holder {
    pub(super) owner: String,
    pub(super) digest: [u8; 32],
    /// The sink identity of that configuration (no TLS material).
    pub(super) identity: [u8; 32],
    pub(super) ttl: Duration,
    pub(super) timeouts: Timeouts,
}

/// Acquires or renews the lease for `holder`.
pub(super) async fn acquire(pool: &PgPool, holder: &Holder) -> Result<Lease, StoreError> {
    let mut transaction = begin(pool, holder.timeouts).await?;
    let row = sqlx::query(ACQUIRE)
        .bind(&holder.owner)
        .bind(milliseconds(holder.ttl))
        .bind(&holder.digest[..])
        .bind(&holder.identity[..])
        .fetch_optional(&mut *transaction)
        .await?;
    let lease = match row {
        Some(row) => Lease::Held(
            Acked {
                sequence: row.try_get("acked_sequence")?,
                hash: hash_of(row.try_get("acked_hash")?)?,
            },
            Bound {
                sequence: row.try_get("bound_sequence")?,
                hash: hash_of(row.try_get("bound_hash")?)?,
            },
        ),
        None => {
            let row = sqlx::query(DIAGNOSE).fetch_one(&mut *transaction).await?;
            let cursor: Option<Vec<u8>> = row.try_get("config_digest")?;
            let policy: Option<Vec<u8>> = row.try_get("policy_digest")?;
            match policy {
                None => Lease::PolicyUnset,
                Some(policy) if policy != holder.digest => Lease::PolicyMismatch,
                Some(_) => match cursor {
                    Some(cursor) if cursor != holder.digest => Lease::CursorMismatch,
                    _ => Lease::Busy,
                },
            }
        }
    };
    transaction.commit().await?;
    Ok(lease)
}

/// Advances the cursor from `old` to `new` with `hash`, under the holder's
/// digest, renews the lease and, in the same transaction, marks `delivered`,
/// the issuance records the sink confirmed with that batch. `false`, with
/// nothing marked, when no row matched: the lease was lost, the cursor
/// moved, or a digest changed.
pub(super) async fn advance(
    pool: &PgPool,
    holder: &Holder,
    old: i64,
    new: i64,
    hash: &[u8; 32],
    delivered: &[Delivered],
) -> Result<bool, StoreError> {
    let mut transaction = begin(pool, holder.timeouts).await?;
    let updated = sqlx::query(ADVANCE)
        .bind(&holder.owner)
        .bind(milliseconds(holder.ttl))
        .bind(&holder.digest[..])
        .bind(old)
        .bind(new)
        .bind(&hash[..])
        .execute(&mut *transaction)
        .await?
        .rows_affected();
    if updated == 1 {
        mark(&mut transaction, delivered).await?;
    }
    transaction.commit().await?;
    Ok(updated == 1)
}

async fn mark(
    transaction: &mut Transaction<'static, Postgres>,
    delivered: &[Delivered],
) -> Result<(), StoreError> {
    for group in delivered {
        mark_delivered(transaction, group)
            .await
            .map_err(StoreError::from)?;
    }
    Ok(())
}

/// Marks `delivered`, which a handover's drain confirmed to the previous
/// sink, under the holder's live lease. `false`, with nothing marked, when
/// the lease was lost or the policy row holds another digest.
pub(super) async fn confirm_drained(
    pool: &PgPool,
    holder: &Holder,
    delivered: &[Delivered],
) -> Result<bool, StoreError> {
    let mut transaction = begin(pool, holder.timeouts).await?;
    let held = sqlx::query(HOLD)
        .bind(&holder.owner)
        .bind(&holder.digest[..])
        .fetch_optional(&mut *transaction)
        .await?
        .is_some();
    if held {
        mark(&mut transaction, delivered).await?;
    }
    transaction.commit().await?;
    Ok(held)
}

/// The anchor of a handover: the earliest mirror digest change after the
/// cursor (see the `anchor!` statement).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Anchor {
    pub(super) sequence: i64,
    /// `None` for the chain's first event.
    pub(super) prev_hash: Option<[u8; 32]>,
}

/// A handover's lease, as [`acquire_handover`] took it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Handover {
    /// The cursor as it stood, under `digest`.
    pub(super) from: Acked,
    /// The digest the cursor was advanced or stamped under: the old sink's.
    pub(super) digest: [u8; 32],
    /// The new sink's stream starts with this event.
    pub(super) anchor: Anchor,
}

/// The outcome of a handover's acquire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum HandoverLease {
    /// This forwarder holds the lease for the handover.
    Held(Handover),
    /// An anchor follows the cursor, but the lease was not taken: another
    /// holder's live lease, or the cursor or the policy row moved
    /// meanwhile. The next cycle sees.
    Busy,
    /// No mirror digest change follows the cursor: nothing to anchor the
    /// new sink's stream at, so the handover is refused (fail closed).
    NoAnchor,
}

/// Moves a cursor of the holder's own sink identity to the holder's digest
/// at its position, and takes the lease (see the `REKEY` statement). The
/// position, or `None` when no row matched.
pub(super) async fn rekey(pool: &PgPool, holder: &Holder) -> Result<Option<i64>, StoreError> {
    let mut transaction = begin(pool, holder.timeouts).await?;
    let acked = sqlx::query_scalar(REKEY)
        .bind(&holder.owner)
        .bind(milliseconds(holder.ttl))
        .bind(&holder.digest[..])
        .bind(&holder.identity[..])
        .fetch_optional(&mut *transaction)
        .await?;
    transaction.commit().await?;
    Ok(acked)
}

/// Takes the lease for the handover of a cursor advanced or stamped under
/// another digest than the holder's, which the policy row holds (D6d), and
/// returns the cursor and the anchor; moves no position.
pub(super) async fn acquire_handover(
    pool: &PgPool,
    holder: &Holder,
) -> Result<HandoverLease, StoreError> {
    let mut transaction = begin(pool, holder.timeouts).await?;
    let row = sqlx::query(HANDOVER)
        .bind(&holder.owner)
        .bind(milliseconds(holder.ttl))
        .bind(&holder.digest[..])
        .bind(CHANGE_SINK)
        .bind(OUTCOME)
        .bind(&holder.identity[..])
        .fetch_optional(&mut *transaction)
        .await?;
    let lease = match row {
        Some(row) => {
            let digest: Vec<u8> = row.try_get("config_digest")?;
            HandoverLease::Held(Handover {
                from: Acked {
                    sequence: row.try_get("acked_sequence")?,
                    hash: hash_of(row.try_get("acked_hash")?)?,
                },
                digest: hash_of(Some(digest))?.ok_or(StoreError { sqlstate: None })?,
                anchor: Anchor {
                    sequence: row.try_get("anchor_sequence")?,
                    prev_hash: hash_of(row.try_get("anchor_prev_hash")?)?,
                },
            })
        }
        None => {
            let anchor = sqlx::query(ANCHOR)
                .bind(CHANGE_SINK)
                .bind(OUTCOME)
                .fetch_optional(&mut *transaction)
                .await?;
            match anchor {
                Some(_) => HandoverLease::Busy,
                None => HandoverLease::NoAnchor,
            }
        }
    };
    transaction.commit().await?;
    Ok(lease)
}

/// Resets the cursor for the new sink (compare and set; D6d): from
/// `handover.from` under `handover.digest` to the anchor's predecessor
/// under the holder's digest, and renews the lease. `false` when no row
/// matched: the lease was lost, or the cursor or the policy row moved.
pub(super) async fn reset(
    pool: &PgPool,
    holder: &Holder,
    handover: &Handover,
) -> Result<bool, StoreError> {
    let mut transaction = begin(pool, holder.timeouts).await?;
    let updated = sqlx::query(RESET)
        .bind(&holder.owner)
        .bind(milliseconds(holder.ttl))
        .bind(&holder.digest[..])
        .bind(&handover.digest[..])
        .bind(handover.from.sequence)
        .bind(handover.anchor.sequence - 1)
        .bind(handover.anchor.prev_hash.as_ref().map(|hash| &hash[..]))
        .bind(&holder.identity[..])
        .execute(&mut *transaction)
        .await?
        .rows_affected();
    transaction.commit().await?;
    Ok(updated == 1)
}

/// Releases the holder's lease, if it holds it. `false` when it did not.
pub(super) async fn release(pool: &PgPool, holder: &Holder) -> Result<bool, StoreError> {
    let mut transaction = begin(pool, holder.timeouts).await?;
    let updated = sqlx::query(RELEASE)
        .bind(&holder.owner)
        .execute(&mut *transaction)
        .await?
        .rows_affected();
    transaction.commit().await?;
    Ok(updated == 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_statement_checks_the_policy_digest_but_release() {
        for sql in [ACQUIRE, ADVANCE] {
            assert!(
                sql.contains(
                    "$3 = (SELECT audit_sink_config_digest FROM instance_security_policy)"
                ),
                "{sql}"
            );
            assert!(
                sql.contains("(config_digest IS NULL OR config_digest = $3)"),
                "{sql}"
            );
        }
        assert!(
            ACQUIRE.contains("lease_owner IS NULL OR lease_owner = $1 OR lease_expires_at < now()")
        );
        assert!(
            ADVANCE
                .contains("lease_owner = $1 AND lease_expires_at > now() AND acked_sequence = $4")
        );
        assert!(RELEASE.ends_with("WHERE lease_owner = $1"));
        assert!(!ACQUIRE.contains("FOR UPDATE") && !ADVANCE.contains("FOR UPDATE"));
        // The bound comes from the acquire's own statement.
        assert!(ACQUIRE.contains("(SELECT h.sequence FROM audit_chain_head h) AS bound_sequence"));
        // The first acquire stamps its digest, never over another one.
        assert!(ACQUIRE.contains("config_digest = coalesce(config_digest, $3)"));
    }

    /// The handover's statements (D6d): the acquire takes only a cursor
    /// under another digest, while the policy row holds the forwarder's,
    /// respecting another live lease, with the earliest anchor after the
    /// cursor; the reset is a compare and set on all of it under the
    /// holder's live lease.
    #[test]
    fn the_handover_statements_carry_their_guards() {
        for sql in [HANDOVER, RESET] {
            assert!(
                sql.contains(
                    "$3 = (SELECT audit_sink_config_digest FROM instance_security_policy)"
                ),
                "{sql}"
            );
            assert!(!sql.contains("FOR UPDATE"), "{sql}");
        }
        assert!(HANDOVER.contains(
            "(c.lease_owner IS NULL OR c.lease_owner = $1 OR c.lease_expires_at < now())"
        ));
        assert!(HANDOVER.contains("AND c.config_digest <> $3 "));
        assert!(HANDOVER.contains("AND c.sink_identity IS DISTINCT FROM $6 "));
        assert!(REKEY.contains("AND config_digest <> $3 AND sink_identity = $4 "));
        assert!(
            REKEY.contains("lease_owner IS NULL OR lease_owner = $1 OR lease_expires_at < now()")
        );
        assert!(
            REKEY.contains("$3 = (SELECT audit_sink_config_digest FROM instance_security_policy)")
        );
        // It moves no position, and only returns it.
        assert!(!REKEY.contains("acked_sequence ="), "{REKEY}");
        assert!(!REKEY.contains("acked_hash"), "{REKEY}");
        assert!(REKEY.ends_with("RETURNING acked_sequence"), "{REKEY}");
        assert!(!HANDOVER.contains("acked_sequence ="), "{HANDOVER}");
        assert!(RESET.contains(
            "WHERE lease_owner = $1 AND lease_expires_at > now() \
             AND acked_sequence = $5 AND config_digest = $4 "
        ));
        assert!(RESET.contains("SET acked_sequence = $6, acked_hash = $7, config_digest = $3,"));
        for (sql, action, outcome) in [(HANDOVER, "$4", "$5"), (ANCHOR, "$1", "$2")] {
            assert!(
                sql.contains(&format!(
                    "WHERE e.tenant_id IS NULL AND e.action = {action} \
                     AND e.object_id = (SELECT p.instance_id FROM instance_security_policy p) \
                     AND e.outcome = {outcome} \
                     AND e.sequence > (SELECT k.acked_sequence FROM audit_sink_cursor k) \
                     ORDER BY e.sequence LIMIT 1"
                )),
                "{sql}"
            );
        }
        assert_eq!(
            (CHANGE_SINK, OUTCOME),
            ("instance_security_policy.change_sink", "success")
        );
    }

    #[test]
    fn transactions_are_read_committed_with_local_timeouts() {
        assert_eq!(BEGIN, "BEGIN ISOLATION LEVEL READ COMMITTED");
        assert!(SET_TIMEOUTS.contains("set_config('lock_timeout', $1, true)"));
        assert!(SET_TIMEOUTS.contains("set_config('statement_timeout', $1, true)"));
        assert!(
            SET_TIMEOUTS.contains("set_config('idle_in_transaction_session_timeout', $2, true)")
        );
        assert_eq!(milliseconds(Duration::from_secs(120)), 120_000);
        assert_eq!(milliseconds(Duration::MAX), i64::MAX);
    }
}
