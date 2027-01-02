//! The sealing loop (M2 WP19, part 5b; `docs/proposals/issuance-log.md`,
//! "Delivery and tamper detection"): a task of its own, apart from the
//! forwarder and whatever the state of the sink, that seals issuance
//! records into the audit chain
//! (the registry's crate-private `seal_issuance_records`).
//!
//! It looks for waiting records every [`SealTask::POLL`]. A full batch
//! ([`SEAL_BATCH`]) is sealed at once, and the next right after it; a
//! smaller one no sooner than [`SealTask::SMALL_BATCH_INTERVAL`] after this
//! task's last seal. A failure worth retrying (another write holding the
//! chain's head, for one) is a WARN and is tried again after
//! [`SealTask::POLL`]. Any other, and the [`SealTask::RETRIES`]th of those
//! in a row, raises `issuance_record.seal_failed`, and the task tries again
//! after [`SealTask::SMALL_BATCH_INTERVAL`].
//!
//! Beside that loop the task removes delivered records past their retention
//! (part 5d): the registry's crate-private `prune_issuance_records`, one
//! batch every [`SealTask::PRUNE_INTERVAL`] and, after a full one, the next
//! after [`SealTask::PRUNE_PAUSE`]. A failure raises
//! `issuance_record.prune_failed` and is tried again after the interval.
//!
//! The task also raises `issuance_record.backlog_half_bound` while no
//! forwarder holds the sink's lease (none passed validation, a handover was
//! refused, or the digest differs), at once and every
//! [`SealTask::HALF_BOUND_INTERVAL`], when the undelivered records are at
//! half the issuance bound. While a lease is live its holder raises it. A
//! failed look raises `issuance_record.backlog_check_failed`.

use std::{future::Future, time::Duration};

use sqlx::PgPool;
use tokio::{
    sync::watch,
    task::JoinHandle,
    time::{Instant, sleep, timeout},
};

use crate::{
    ids::RandomIds,
    persistence::registry::{
        IssuanceBound, PRUNE_BATCH, SEAL_BATCH, Undelivered, prune_issuance_records,
        seal_issuance_records, unheld_undelivered_records,
    },
};

tokio::task_local! {
    /// Closes once the task's shutdown future has completed.
    static STOPPING: watch::Receiver<()>;
}

/// Waits `wait`, the pause of a loop between two of its transactions; `false`
/// once the task is stopping, and the loop then ends.
async fn pause(wait: Duration) -> bool {
    let mut stopping = STOPPING.with(Clone::clone);
    tokio::select! {
        biased;
        // Only the sender's drop ends this: nothing is ever sent.
        _ = stopping.changed() => false,
        () = sleep(wait) => true,
    }
}

/// The task of the sealing, pruning and backlog loops. Once its shutdown
/// future completes, each loop ends as its transaction in progress does. A
/// transaction still in progress after [`SealTask::STOP_GRACE`] is dropped,
/// and is then rolled back or complete.
#[derive(Debug)]
pub struct SealTask {
    task: JoinHandle<()>,
}

impl SealTask {
    /// How often the task looks for waiting records.
    pub const POLL: Duration = Duration::from_secs(1);

    /// The least time between a seal and a following smaller batch.
    pub const SMALL_BATCH_INTERVAL: Duration = Duration::from_secs(10);

    /// How many retryable failures in a row raise the alert.
    pub const RETRIES: u32 = 5;

    /// How often the task looks for records past their retention.
    pub const PRUNE_INTERVAL: Duration = Duration::from_secs(60);

    /// The pause after a full prune batch, before the next.
    pub const PRUNE_PAUSE: Duration = Duration::from_millis(100);

    /// How often the task looks for a backlog no lease holder alerts.
    pub const HALF_BOUND_INTERVAL: Duration = Duration::from_secs(60);

    /// How long a stopping task waits for its transactions in progress. A
    /// `COMMIT` or `ROLLBACK` dropped before its reply leaves the
    /// connection to send a second one, which PostgreSQL warns about.
    pub const STOP_GRACE: Duration = Duration::from_secs(2);

    /// Spawns the task on `pool` (a handle of the server's runtime pool),
    /// alerting at half of `bound`, the server's configured one, and
    /// returns at once.
    ///
    /// # Panics
    ///
    /// Outside a `tokio` runtime.
    pub fn spawn(
        pool: PgPool,
        bound: IssuanceBound,
        shutdown: impl Future<Output = ()> + Send + 'static,
    ) -> Self {
        let task = tokio::spawn(async move {
            let (stop, stopping) = watch::channel(());
            let loops = STOPPING.scope(stopping, async {
                // Stopped before the first poll: nothing is started.
                if STOPPING.with(|stopping| stopping.has_changed().is_err()) {
                    return;
                }
                tokio::join!(
                    seal_until_dropped(pool.clone()),
                    prune_until_dropped(pool.clone()),
                    alert_unheld_until_dropped(pool, bound),
                );
            });
            let mut loops = std::pin::pin!(loops);
            tokio::select! {
                biased;
                () = shutdown => {}
                () = &mut loops => return,
            }
            drop(stop);
            // Past the grace the transactions are dropped with the loops.
            let _ = timeout(Self::STOP_GRACE, loops).await;
        });
        Self { task }
    }

    /// Waits for the task, once its shutdown future completed.
    pub async fn wait(self) {
        if let Err(err) = self.task.await {
            tracing::error!(
                alert = "issuance_record.seal_task_failed",
                "the sealing task failed: {err}"
            );
        }
    }
}

/// Raises `issuance_record.backlog_half_bound` if `undelivered` is at half
/// of `bound`, and says whether it did.
pub(super) fn alert_half_bound(undelivered: &Undelivered, bound: &IssuanceBound) -> bool {
    if !bound.half_reached(undelivered.records, undelivered.oldest) {
        return false;
    }
    let (max_records, max_age) = bound.limits();
    tracing::error!(
        alert = "issuance_record.backlog_half_bound",
        undelivered_records = undelivered.records,
        undelivered_seconds = undelivered.oldest.as_secs(),
        max_records,
        max_seconds = max_age.as_secs(),
        "the undelivered issuance records are at half the bound past which issuance is refused"
    );
    true
}

/// [`alert_half_bound`] for a backlog no forwarder's lease covers.
pub(super) async fn alert_unheld_backlog(pool: &PgPool, bound: &IssuanceBound) {
    match unheld_undelivered_records(pool).await {
        Ok(Some(undelivered)) => {
            alert_half_bound(&undelivered, bound);
        }
        Ok(None) => {}
        Err(err) => tracing::error!(
            alert = "issuance_record.backlog_check_failed",
            "the undelivered issuance records could not be read: {err}"
        ),
    }
}

async fn alert_unheld_until_dropped(pool: PgPool, bound: IssuanceBound) {
    loop {
        alert_unheld_backlog(&pool, &bound).await;
        if !pause(SealTask::HALF_BOUND_INTERVAL).await {
            return;
        }
    }
}

async fn prune_until_dropped(pool: PgPool) {
    loop {
        let wait = match prune_issuance_records(&pool).await {
            Ok(PRUNE_BATCH) => SealTask::PRUNE_PAUSE,
            Ok(_) => SealTask::PRUNE_INTERVAL,
            Err(err) => {
                tracing::error!(
                    alert = "issuance_record.prune_failed",
                    "delivered issuance records could not be removed: {err}"
                );
                SealTask::PRUNE_INTERVAL
            }
        };
        if !pause(wait).await {
            return;
        }
    }
}

async fn seal_until_dropped(pool: PgPool) {
    let ids = RandomIds::new();
    let mut last: Option<Instant> = None;
    // Retryable failures in a row.
    let mut retries = 0;
    loop {
        let due = last.is_none_or(|at| at.elapsed() >= SealTask::SMALL_BATCH_INTERVAL);
        let at_least = if due { 1 } else { SEAL_BATCH };
        let outcome = seal_issuance_records(&pool, &ids, at_least).await;
        if outcome.is_ok() {
            retries = 0;
        }
        let wait = match outcome {
            Ok(Some(sealed)) => {
                last = Some(Instant::now());
                if sealed == SEAL_BATCH {
                    Duration::ZERO
                } else {
                    SealTask::POLL
                }
            }
            Ok(None) => SealTask::POLL,
            Err(err) if err.is_retry() && retries + 1 < SealTask::RETRIES => {
                retries += 1;
                tracing::warn!("{err}; trying again");
                SealTask::POLL
            }
            Err(err) => {
                retries = 0;
                tracing::error!(alert = "issuance_record.seal_failed", "{err}");
                SealTask::SMALL_BATCH_INTERVAL
            }
        };
        if !pause(wait).await {
            return;
        }
    }
}
