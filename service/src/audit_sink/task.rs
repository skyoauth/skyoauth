//! The forwarder's background task in the server (slice D6c of
//! `docs/proposals/audit-sink-forwarder.md`).
//!
//! `serve()` reads the sink configuration after the start checks and, when
//! one is set, starts a [`SinkTask`] on the runtime pool before the
//! listener serves: the task validates the sink and then forwards, off the
//! startup critical path (a validation can take about 20 seconds). It
//! ends when its shutdown future completes, the server's stop signal, and
//! the server waits for it, within [`SinkTask::STOP_BOUND`], before it
//! closes the pool, so the forwarder's lease release still has its
//! connection.
//!
//! A partial or invalid configuration never stops the server (IR-053;
//! A19): `serve()` starts a [`SinkTask::config_error`] task instead, which
//! forwards nothing, reports the error in its [`SinkStatus`] and raises
//! `audit_sink.config_invalid`, naming the variable, at once and then
//! every [`SinkTask::CONFIG_ALERT_REPEAT`] until the stop signal. It does
//! not read the environment again: it cannot change while the server
//! runs, so the fix is a corrected configuration and a restart.

use std::{future::Future, time::Duration};

use sqlx::PgPool;
use tokio::{sync::watch, task::JoinHandle, time::sleep};

use super::{
    config::{SinkConfig, SinkConfigError},
    forward::{ALERT_REPEAT, Forwarder, ForwarderInitError, SinkStatus},
};
use crate::persistence::registry::IssuanceBound;

/// What the server's startup mirror did with the sink's configuration
/// digest (S8; `docs/proposals/mirror-revision-rule.md`, O4), which decides
/// what a [`SinkTask`] records of a failed validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MirroredDigest {
    /// The mirror wrote the digest at this start (a new row, or a changed
    /// configuration): the row's validation time is `NULL` already, so a
    /// failure writes nothing.
    Changed,
    /// The row held the digest already: the first failed validation clears
    /// a stored validation time, so a sink that failed validation reads as
    /// not configured (IR-053).
    Unchanged,
}

/// The audit sink's background task: validation, then forwarding; or, for
/// a configuration error, its periodic alert (see the module docs).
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

    /// How often a [`SinkTask::config_error`] task raises its alert again:
    /// the forwarder's cadence for a standing condition, 60 seconds.
    pub const CONFIG_ALERT_REPEAT: Duration = ALERT_REPEAT;

    /// Spawns the task of a partial or invalid sink configuration,
    /// `error`, and returns at once. It forwards nothing (no forwarder, no
    /// connection, no database statement); its [`SinkStatus`] holds
    /// `error` ([`SinkStatus::config_error`]). It raises
    /// `audit_sink.config_invalid` (error) with the variable's name, never
    /// its value, at once and then every
    /// [`SinkTask::CONFIG_ALERT_REPEAT`], until `shutdown` completes, which
    /// ends it at once. The server keeps serving (IR-053; A19).
    ///
    /// # Panics
    ///
    /// Outside a `tokio` runtime.
    pub fn config_error(
        error: SinkConfigError,
        shutdown: impl Future<Output = ()> + Send + 'static,
    ) -> Self {
        Self::config_error_every(error, shutdown, Self::CONFIG_ALERT_REPEAT)
    }

    /// [`SinkTask::config_error`] with the repeat passed in (tests shorten
    /// it).
    pub(super) fn config_error_every(
        error: SinkConfigError,
        shutdown: impl Future<Output = ()> + Send + 'static,
        repeat: Duration,
    ) -> Self {
        let (sender, status) = watch::channel(SinkStatus::config_error(error.clone()));
        let task = tokio::spawn(async move {
            // Held for the task's life, as a forwarder holds its own.
            let _sender = sender;
            let mut shutdown = std::pin::pin!(shutdown);
            loop {
                tracing::error!(
                    alert = "audit_sink.config_invalid",
                    variable = error.variable(),
                    "audit sink: {error}; nothing is forwarded until the configuration \
                     is corrected and the server restarted"
                );
                tokio::select! {
                    () = &mut shutdown => return,
                    () = sleep(repeat) => {}
                }
            }
        });
        Self { task, status }
    }

    /// Spawns the task for `sink` on `pool` (a handle of the server's
    /// runtime pool) and returns at once, before any validation: the task
    /// validates the sink, retrying with backoff while it fails (each
    /// failure raises `audit_sink.validate_failed`; nothing is forwarded
    /// until a validation passes), then forwards until `shutdown`
    /// completes, and then releases the lease. A failed validation never
    /// stops the server (IR-053; A19).
    ///
    /// The task records the validation in the policy row, which the
    /// startup mirror has written first (`mirrored`, what it did with the
    /// digest): a pass writes the validation time where none is stored;
    /// the first failure clears a stored time when the digest was
    /// [`MirroredDigest::Unchanged`]. A result whose write fails is kept
    /// and written again after a backoff until the write ends.
    ///
    /// `previous`, the sink configured before this one
    /// (`SKYOAUTH_AUDIT_SINK_PREVIOUS_*`), is drained in a handover of the
    /// cursor from its digest (D6d), best effort.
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
        previous: Option<SinkConfig>,
        mirrored: MirroredDigest,
        bound: IssuanceBound,
        shutdown: impl Future<Output = ()> + Send + 'static,
    ) -> Result<Self, ForwarderInitError> {
        let forwarder = Self::forwarder(pool, sink, previous, mirrored, bound)?;
        Ok(Self::start(forwarder, shutdown))
    }

    /// The forwarder [`SinkTask::spawn`] starts.
    pub(super) fn forwarder(
        pool: PgPool,
        sink: SinkConfig,
        previous: Option<SinkConfig>,
        mirrored: MirroredDigest,
        bound: IssuanceBound,
    ) -> Result<Forwarder, ForwarderInitError> {
        let forwarder = Forwarder::new(pool, sink, false)?
            .recording(mirrored)
            .issuance_bound(bound);
        Ok(match previous {
            Some(previous) => forwarder.previous(previous),
            None => forwarder,
        })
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
    /// a validation passes; `config_error` holds the error of a
    /// [`SinkTask::config_error`] task. Not wired into `/healthz` (no
    /// application state exists yet).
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

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use tokio::sync::oneshot;

    use super::*;
    use crate::audit_sink::{
        CA_FILE_VAR, CLIENT_CERT_FILE_VAR, CLIENT_KEY_FILE_VAR, ENDPOINT_VAR, SERVER_NAME_VAR,
        SinkConfigError, test_logs::Capture,
    };

    /// A stop signal and its future, for a task's `shutdown`.
    fn stop_signal() -> (
        oneshot::Sender<()>,
        impl Future<Output = ()> + Send + 'static,
    ) {
        let (stop, stopped) = oneshot::channel::<()>();
        (stop, async move {
            let _ = stopped.await;
        })
    }

    /// A partial or invalid configuration: the task forwards nothing, its
    /// status says why (the variable, never a value), and it alerts at
    /// once, naming the variable, then once per repeat until its stop
    /// signal, which ends it at once.
    #[tokio::test(flavor = "current_thread")]
    async fn a_configuration_error_alerts_at_start_and_at_each_repeat_until_the_stop() {
        let capture = Capture::start();
        let error = SinkConfigError::Missing(CA_FILE_VAR);
        let (stop, shutdown) = stop_signal();
        let task =
            SinkTask::config_error_every(error.clone(), shutdown, Duration::from_millis(200));
        let status = task.status();
        assert_eq!(*status.borrow(), SinkStatus::config_error(error.clone()));
        let current = status.borrow().clone();
        assert!(!current.configured && !current.validated, "{current:?}");
        assert_eq!(current.config_error, Some(error));
        tokio::time::sleep(Duration::from_millis(50)).await;
        let logs = capture.logs();
        assert_eq!(
            logs.matches("audit_sink.config_invalid").count(),
            1,
            "{logs}"
        );
        let line = logs.lines().next().unwrap();
        assert!(line.contains("ERROR"), "{line}");
        assert!(
            line.contains(&format!("variable=\"{CA_FILE_VAR}\"")),
            "{line}"
        );
        assert!(line.contains("nothing is forwarded"), "{line}");
        // The repeat, not a busy loop.
        tokio::time::sleep(Duration::from_millis(500)).await;
        let count = capture.logs().matches("audit_sink.config_invalid").count();
        assert!((3..=4).contains(&count), "{count}: {}", capture.logs());
        stop.send(()).unwrap();
        let started = Instant::now();
        task.wait_within(Duration::from_secs(2)).await;
        assert!(started.elapsed() < Duration::from_millis(500));
        let logs = capture.logs();
        assert!(!logs.contains("audit_sink.stop_timeout"), "{logs}");
        assert!(!logs.contains("audit_sink.task_failed"), "{logs}");
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(
            capture.logs().matches("audit_sink.config_invalid").count(),
            count
        );
    }

    /// The server's task repeats the alert at the forwarder's cadence of
    /// standing conditions, every 60 seconds: one line at start.
    #[tokio::test(flavor = "current_thread")]
    async fn the_server_repeats_the_configuration_alert_every_minute() {
        assert_eq!(SinkTask::CONFIG_ALERT_REPEAT, Duration::from_secs(60));
        let capture = Capture::start();
        let (stop, shutdown) = stop_signal();
        let task = SinkTask::config_error(SinkConfigError::InvalidEndpoint, shutdown);
        tokio::time::sleep(Duration::from_millis(300)).await;
        let logs = capture.logs();
        assert_eq!(
            logs.matches("audit_sink.config_invalid").count(),
            1,
            "{logs}"
        );
        assert!(
            logs.contains(&format!("variable=\"{ENDPOINT_VAR}\"")),
            "{logs}"
        );
        stop.send(()).unwrap();
        task.wait_within(Duration::from_secs(2)).await;
    }

    /// The variable each error names, as the alert's `variable` field.
    #[test]
    fn each_configuration_error_names_its_variable() {
        use SinkConfigError::*;
        let cases = [
            (Missing(CLIENT_KEY_FILE_VAR), CLIENT_KEY_FILE_VAR),
            (InvalidEndpoint, ENDPOINT_VAR),
            (InvalidServerName, SERVER_NAME_VAR),
            (Unreadable(CA_FILE_VAR), CA_FILE_VAR),
            (EmptyFile(CLIENT_CERT_FILE_VAR), CLIENT_CERT_FILE_VAR),
            (TooLarge(CA_FILE_VAR), CA_FILE_VAR),
            (InvalidPem(CLIENT_KEY_FILE_VAR), CLIENT_KEY_FILE_VAR),
            (NoCertificate(CA_FILE_VAR), CA_FILE_VAR),
            (
                InvalidCertificate(CLIENT_CERT_FILE_VAR),
                CLIENT_CERT_FILE_VAR,
            ),
            (InvalidClientKey, CLIENT_KEY_FILE_VAR),
            (ClientKeyMismatch, CLIENT_KEY_FILE_VAR),
        ];
        for (error, variable) in cases {
            assert_eq!(error.variable(), variable, "{error:?}");
            assert!(error.to_string().contains(variable), "{error}");
        }
    }
}
