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

use std::{future::Future, time::Duration};

use sqlx::PgPool;
use tokio::{
    task::JoinHandle,
    time::{Instant, sleep},
};

use crate::{
    ids::RandomIds,
    persistence::registry::{
        PRUNE_BATCH, SEAL_BATCH, prune_issuance_records, seal_issuance_records,
    },
};

/// The sealing and pruning loops' task. It ends when its shutdown future
/// completes, dropping a seal or a prune in progress, which is then rolled
/// back or complete.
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

    /// Spawns the task on `pool` (a handle of the server's runtime pool)
    /// and returns at once.
    ///
    /// # Panics
    ///
    /// Outside a `tokio` runtime.
    pub fn spawn(pool: PgPool, shutdown: impl Future<Output = ()> + Send + 'static) -> Self {
        let task = tokio::spawn(async move {
            tokio::select! {
                biased;
                () = shutdown => {}
                () = async {
                    tokio::join!(
                        seal_until_dropped(pool.clone()),
                        prune_until_dropped(pool),
                    );
                } => {}
            }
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
        sleep(wait).await;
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
        sleep(wait).await;
    }
}
