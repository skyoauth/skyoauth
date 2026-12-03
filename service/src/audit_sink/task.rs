//! The forwarder's background task in the server (slice D6c of
//! `docs/proposals/audit-sink-forwarder.md`).
//!
//! `serve()` reads the sink configuration after the start checks and, when
//! one is set, starts a [`SinkTask`] on the runtime pool before it binds
//! the listener: the task validates the sink and then forwards, off the
//! startup critical path (a validation can take about 20 seconds). It
//! ends when its shutdown future completes, the server's stop signal, and
//! the server waits for it, within [`SinkTask::STOP_BOUND`], before it
//! closes the pool, so the forwarder's lease release still has its
//! connection.

use std::{future::Future, time::Duration};

use sqlx::PgPool;
use tokio::{sync::watch, task::JoinHandle};

use super::{
    config::SinkConfig,
    forward::{Forwarder, ForwarderInitError, SinkStatus},
};

/// The audit sink's background task: validation, then forwarding (see the
/// module docs).
#[derive(Debug)]
pub struct SinkTask {
    task: JoinHandle<()>,
    status: watch::Receiver<SinkStatus>,
}

impl SinkTask {
    /// How long [`SinkTask::wait`] waits for the task once its shutdown
    /// future completed: the forwarder's lease release takes at most 10
    /// seconds, and a validation in progress is dropped at once.
    pub const STOP_BOUND: Duration = Duration::from_secs(15);

    /// Spawns the task for `sink` on `pool` (a handle of the server's
    /// runtime pool) and returns at once, before any validation: the task
    /// validates the sink, retrying with backoff while it fails (each
    /// failure raises `audit_sink.validate_failed`; nothing is forwarded
    /// until a validation passes), then forwards until `shutdown`
    /// completes, and then releases the lease. A failed validation never
    /// stops the server (IR-053; A19).
    ///
    /// # Errors
    ///
    /// When the operating system's random source cannot give the lease
    /// owner; nothing is spawned.
    ///
    /// # Panics
    ///
    /// Outside a `tokio` runtime.
    pub fn spawn(
        pool: PgPool,
        sink: SinkConfig,
        shutdown: impl Future<Output = ()> + Send + 'static,
    ) -> Result<Self, ForwarderInitError> {
        Ok(Self::start(Forwarder::new(pool, sink, false)?, shutdown))
    }

    /// Spawns the task of `forwarder` (tests pass one with their own
    /// client clock and deadlines).
    pub(super) fn start(
        forwarder: Forwarder,
        shutdown: impl Future<Output = ()> + Send + 'static,
    ) -> Self {
        let status = forwarder.subscribe();
        let task = tokio::spawn(forwarder.validate_then_run(shutdown));
        Self { task, status }
    }

    /// A receiver of the sink's [`SinkStatus`]: `validated` is false until
    /// a validation passes. Not wired into `/healthz` (no application
    /// state exists yet).
    pub fn status(&self) -> watch::Receiver<SinkStatus> {
        self.status.clone()
    }

    /// Waits for the task to end after its shutdown future completed, for
    /// at most [`SinkTask::STOP_BOUND`]; past it the task is aborted and
    /// `audit_sink.stop_timeout` is logged (the lease then expires on its
    /// own).
    pub async fn wait(self) {
        self.wait_within(Self::STOP_BOUND).await;
    }

    /// [`SinkTask::wait`] with the bound passed in (tests shorten it).
    pub(super) async fn wait_within(mut self, bound: Duration) {
        match tokio::time::timeout(bound, &mut self.task).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => tracing::error!(
                alert = "audit_sink.task_failed",
                "audit sink: the forwarder's task ended abnormally"
            ),
            Err(_) => {
                self.task.abort();
                tracing::warn!(
                    alert = "audit_sink.stop_timeout",
                    "audit sink: the forwarder did not stop in time at shutdown; \
                     its lease expires on its own"
                );
            }
        }
    }
}
