//! The forwarding loop (slice D6b of `docs/proposals/audit-sink-forwarder.md`,
//! "Reading and forwarding" and "The cursor, the lease and replicas").
//!
//! A [`Forwarder`] reads the committed audit events after the stored
//! cursor, frames them ([RFC 5425/5424](super::frame)), sends one batch per
//! TLS connection and advances the cursor only after the closing exchange
//! confirmed the batch. One cycle ([`Forwarder::run_once`], the test entry
//! point) is three short database transactions around the network steps:
//!
//! 1. **acquire** (or renew) the lease, gated on the configuration digest;
//! 2. **read** the chain head and up to a batch of events after the
//!    cursor, with plain reads (no row lock), then send them with no
//!    transaction open;
//! 3. **advance** the cursor by compare and set, which also renews the
//!    lease.
//!
//! [`Forwarder::run`] repeats cycles until its shutdown future completes,
//! then releases the lease. The server runs it through a
//! [`SinkTask`](super::SinkTask), after a passing validation (D6c).
//!
//! # Digest gating
//!
//! The forwarder forwards nothing unless the policy row's
//! `audit_sink_config_digest`, which the server's start writes (S8), is its
//! own, and the cursor was never advanced under another one: the acquire's
//! `WHERE` holds both predicates, so a replica with another digest never
//! takes the lease and cannot starve one that matches. A cursor under
//! another digest but the forwarder's own sink identity (the same endpoint
//! and server name, other TLS material) is re-keyed at its position
//! ([`Cycle::Rekeyed`], IR-053). A cursor advanced (or stamped by the first
//! acquire) under another digest and identity, or none, means the sink
//! changed: the forwarder hands the cursor over to its own digest, after a
//! best-effort drain to the previous sink, or, when no mirror digest change
//! follows the cursor, refuses and alerts (D6d, option (ii) of
//! `docs/proposals/audit-sink-forwarder.md`, ruled 2026-12-04; see
//! `handover`).
//!
//! # Heartbeats
//!
//! The lease holder sends a heartbeat frame every 60 seconds, the first a
//! full interval after [`Forwarder::run`] starts (D6d): MSGID `heartbeat`,
//! the chain head its acquire saw ([`frame`](super::frame)), after the
//! batch's frames on the same connection, or alone when no event is sent.
//! A heartbeat that is not confirmed is a failed delivery, alerted and
//! backed off as one; a heartbeat never moves the cursor.
//!
//! # Confirmed delivery
//!
//! Per batch (at most 500 messages and 1 MiB of frames), the forwarder
//! connects, writes the frames while it watches the read side (anything the
//! sink sends before our `close_notify` leaves the batch unconfirmed),
//! flushes, then runs the closing exchange of [`validate()`](fn@super::validate):
//! our `close_notify`, flushed; the sink's `close_notify`; only then our
//! TCP half-close; then the sink's FIN, with no byte after its
//! `close_notify`. The connection and its reads are `validate`'s own,
//! through its record-bounded stream, and the watch before each frame is
//! its non-blocking one-read poll. Only that clean sequence advances the cursor; any error, timeout,
//! early close or reset leaves it, and the batch is sent again. Delivery is
//! at least once, in order within one connection.
//!
//! # Issuance records
//!
//! An `issuance_record.seal` event goes with the records it sealed
//! (`docs/proposals/issuance-log.md`, "Delivery and tamper detection"):
//! their `issuance` frames in `id` order, then the event, on one
//! connection. Records count toward the batch's limits, and a group that
//! does not fit ends the batch before it; a batch with nothing yet takes it
//! whole. The records are marked delivered in the transaction that advances
//! the cursor past their event. A record without an `issuance` frame goes as
//! a stub of its `id` and hash (`issuance_record.unframeable`), and a group
//! whose digest is not its event's, or with more records than a seal's, is
//! sent as read (`issuance_record.seal_mismatch`): neither stalls.
//!
//! # Stalls
//!
//! A stored event the envelope cannot encode, or whose frame would exceed
//! 8 KiB, is never skipped or truncated: the forwarder sends the events
//! before it, then stalls before it and alerts with its `sequence` only.
//!
//! # Alerts
//!
//! Alerts are `tracing` events with an `alert` field, never an endpoint, a
//! name or event content: `audit_sink.delivery_failed` (error, every failed
//! batch: the step, the lag and the failure count),
//! `audit_sink.outage_head` (error, the chain head's sequence and hash, at
//! the first failure of an outage and every 60 seconds during it),
//! `audit_sink.stalled`, `audit_sink.digest_mismatch`,
//! `audit_sink.sink_changed`, `audit_sink.not_mirrored` (at the first cycle
//! of the condition and every 60 seconds while it lasts),
//! `audit_sink.cursor_link_mismatch` (each batch whose first event's
//! `prev_hash` is not the cursor's `acked_hash`; the forwarder keeps
//! forwarding), `audit_sink.lease_lost`, `audit_sink.store_failed`,
//! `audit_sink.release_timeout`, `audit_sink.previous_drain_failed` (the
//! handover's drain) and, before forwarding starts,
//! `audit_sink.validate_failed` (error, every failed validation: the step
//! and the failure count). The [`SinkTask`](super::SinkTask) adds
//! `audit_sink.stop_timeout`, `audit_sink.task_failed` and, for a partial
//! or invalid configuration (no forwarder then),
//! `audit_sink.config_invalid`. Of the issuance records:
//! `audit_sink.delivery_failed` carries the number and the age of the
//! undelivered ones, `issuance_record.delivery_stale` (warn, every 60
//! seconds) names them while the cursor advances and the oldest is more than
//! 5 minutes old, and `issuance_record.unframeable` and
//! `issuance_record.seal_mismatch` carry the seal event's `sequence` and
//! counts only. The lease holder also raises
//! `issuance_record.backlog_half_bound` (error, every 60 seconds) while the
//! undelivered records are at half the issuance bound
//! ([`IssuanceBound`], as the server is configured), in number or in the
//! oldest's age; a cycle that holds no lease raises none. While no lease is
//! live, [`SealTask`](super::SealTask) raises it.

use std::{
    fmt,
    future::Future,
    sync::Arc,
    time::{Duration, SystemTime},
};

use sqlx::{PgConnection, PgPool};
use tokio::{
    io::AsyncWriteExt as _,
    sync::watch,
    time::{Instant, sleep, timeout_at},
};
use tokio_rustls::rustls::ClientConfig;

use super::{
    config::{SinkConfig, SinkConfigError},
    cursor::{self, Acked, Bound, Holder, Lease, StoreError, Timeouts},
    frame::{self, FrameError, hex},
    seal::alert_half_bound,
    task::MirroredDigest,
    validate::{self, StepKind},
};
use crate::ids::RandomIds;
use crate::persistence::registry::{
    AuditEvent, Delivered, IssuanceBound, SEAL_BATCH, SealedRecord, Undelivered, batch_digest,
    first_oversized_event,
    mirror::{self, MirrorError, Recorded, Validation},
    read_events_after, read_sealed_records, record_hash, undelivered_records,
};

/// The action of the events whose issuance records go with them.
const SEAL_ACTION: &str = "issuance_record.seal";

#[cfg(test)]
mod delivery_tests;
mod handover;

/// How often a standing condition is logged again: the forwarder's
/// standing alerts and the outage head, and the
/// [`SinkTask`](super::SinkTask)'s configuration alert.
pub(super) const ALERT_REPEAT: Duration = Duration::from_secs(60);

/// The forwarder's limits and deadlines (all picks of the proposal).
#[derive(Debug, Clone, Copy)]
struct Settings {
    /// Messages per batch: events, and the issuance records sent with them.
    batch_events: i64,
    /// An undelivered issuance record older than this is alerted while the
    /// cursor advances.
    stale_after: Duration,
    /// The issuance bound, half of which is alerted.
    bound: IssuanceBound,
    /// Frame bytes per batch.
    batch_bytes: usize,
    /// The whole cycle, started before the lease acquire is sent.
    batch_total: Duration,
    /// Resolve, connect and handshake together.
    connect: Duration,
    /// Each write, and the flush.
    write: Duration,
    /// The closing exchange.
    close: Duration,
    /// The lease's time to live; outlives `batch_total`.
    lease_ttl: Duration,
    /// The sleep of an idle forwarder between polls.
    poll: Duration,
    /// The first backoff after a failure.
    backoff_min: Duration,
    /// The longest backoff.
    backoff_max: Duration,
    /// How often a standing condition is logged again.
    repeat: Duration,
    /// The database transactions' timeouts.
    timeouts: Timeouts,
    /// The whole lease release at shutdown, the pool's connection
    /// included; past it the lease expires on its own.
    release: Duration,
    /// The interval between heartbeats (D6d); the first one is due a full
    /// interval after [`Forwarder::run`] starts.
    heartbeat: Duration,
    /// The whole drain to the previous sink in a handover (D6d), within
    /// the cycle's `batch_total`.
    drain_total: Duration,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            batch_events: 500,
            stale_after: Duration::from_secs(300),
            bound: IssuanceBound::default(),
            batch_bytes: 1024 * 1024,
            batch_total: Duration::from_secs(60),
            connect: validate::CONNECT_DEADLINE,
            write: Duration::from_secs(10),
            close: validate::CLOSE_DEADLINE,
            lease_ttl: Duration::from_secs(120),
            poll: Duration::from_secs(2),
            backoff_min: Duration::from_secs(1),
            backoff_max: Duration::from_secs(60),
            repeat: ALERT_REPEAT,
            timeouts: Timeouts {
                statement: Duration::from_secs(5),
                idle: Duration::from_secs(10),
            },
            release: Duration::from_secs(10),
            heartbeat: Duration::from_secs(60),
            drain_total: Duration::from_secs(30),
        }
    }
}

/// The observed health of the sink, the "metric and health signal" of tasks
/// section 3: not stored, not revisioned. It holds no endpoint, name or
/// event content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SinkStatus {
    /// A sink configuration parsed.
    pub configured: bool,
    /// The audit sink variables are set but do not form a valid
    /// configuration: why, naming the variable, never its value. Nothing
    /// is forwarded, and `configured` is false. The environment does not
    /// change while the server runs, so this holds until a restart.
    pub config_error: Option<SinkConfigError>,
    /// Its startup validation passed.
    pub validated: bool,
    /// The cursor's `acked_sequence` as last seen: the highest sequence the
    /// sink confirmed, by this forwarder or another replica. `None` until
    /// the forwarder first held the lease.
    pub last_ok_sequence: Option<i64>,
    /// Events committed and not yet confirmed, as of the last read.
    pub lag_events: Option<i64>,
    /// The age in seconds of the oldest event not yet confirmed, as of the
    /// last read; 0 once caught up.
    pub lag_seconds: Option<u64>,
    /// Failed cycles in a row: a failed batch, a stall, a digest refusal or
    /// a store failure. A confirmed batch, or nothing left to send, resets
    /// it.
    pub consecutive_failures: u32,
}

impl SinkStatus {
    /// The status of a sink that is not configured: nothing is forwarded.
    pub fn not_configured() -> Self {
        Self {
            configured: false,
            config_error: None,
            validated: false,
            last_ok_sequence: None,
            lag_events: None,
            lag_seconds: None,
            consecutive_failures: 0,
        }
    }

    /// The status of a partial or invalid configuration, `error`: nothing
    /// is forwarded ([`SinkStatus::config_error`]).
    pub fn config_error(error: SinkConfigError) -> Self {
        Self {
            config_error: Some(error),
            ..Self::not_configured()
        }
    }

    fn configured(validated: bool) -> Self {
        Self {
            configured: true,
            validated,
            ..Self::not_configured()
        }
    }

    /// The lease is held and the cursor stands at `acked`.
    fn held(&mut self, acked: i64) {
        self.last_ok_sequence = Some(acked);
    }

    /// The read found the head at `head` and, if any event follows the
    /// cursor, the oldest one written at `oldest`.
    fn behind(&mut self, acked: i64, head: i64, oldest: Option<SystemTime>, now: SystemTime) {
        self.lag_events = Some((head - acked).max(0));
        self.lag_seconds = Some(oldest.map_or(0, |oldest| {
            now.duration_since(oldest).map_or(0, |age| age.as_secs())
        }));
    }

    /// Nothing is left to send.
    fn caught_up(&mut self) {
        self.lag_events = Some(0);
        self.lag_seconds = Some(0);
        self.consecutive_failures = 0;
    }

    /// The sink confirmed every event through `through`; the head read
    /// before the batch was `head`. When events remain, the lag in seconds
    /// stays the read's, an upper bound until the next read.
    fn confirmed(&mut self, through: i64, head: i64) {
        self.last_ok_sequence = Some(through);
        self.consecutive_failures = 0;
        let remaining = (head - through).max(0);
        self.lag_events = Some(remaining);
        if remaining == 0 {
            self.lag_seconds = Some(0);
        }
    }

    fn failed(&mut self) {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
    }
}

/// The outcome of one cycle ([`Forwarder::run_once`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cycle {
    /// The sink confirmed a batch of `events` events and the cursor
    /// advanced through `through`; `caught_up` when it reached the head
    /// read before the batch.
    Forwarded {
        through: i64,
        events: usize,
        caught_up: bool,
    },
    /// The lease is held and no event follows the cursor.
    CaughtUp,
    /// Another forwarder with this digest holds the lease.
    Busy,
    /// The policy row holds no sink digest: the last start mirrored no
    /// sink. Nothing is forwarded.
    NotMirrored,
    /// The policy row's digest is not this forwarder's: refused.
    DigestMismatch,
    /// The cursor was advanced under another digest: the sink changed, and
    /// no mirror digest change follows the cursor to anchor the handover
    /// at (D6d), so forwarding is refused.
    SinkChanged,
    /// The sink changed and the cursor was handed over (D6d): it now stands
    /// before `anchor`, the mirror digest change the new sink's stream
    /// starts with, under this forwarder's digest.
    HandedOver { anchor: i64 },
    /// The same sink with other TLS material (IR-053): the cursor moved to
    /// this forwarder's digest and kept its position.
    Rekeyed,
    /// The event at `sequence` cannot be framed: the forwarder stalls
    /// before it.
    Stalled { sequence: i64, reason: FrameError },
    /// The batch was not confirmed, at this step; the cursor did not move.
    Failed(StepKind),
    /// The batch was confirmed but the cursor's compare and set matched no
    /// row: the lease was lost or a digest changed. The batch may be sent
    /// again by the next holder (at least once).
    LeaseLost,
    /// A database statement failed.
    Store,
}

/// The forwarder could not draw its lease owner from the operating
/// system's random source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ForwarderInitError;

impl fmt::Display for ForwarderInitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("audit sink forwarder: the operating system's random source failed")
    }
}

impl std::error::Error for ForwarderInitError {}

/// A condition logged at its start and then every `repeat`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Standing {
    NotMirrored,
    DigestMismatch,
    SinkChanged,
    Stalled(i64, FrameError),
}

/// A validation result kept for the policy row: its failed writes in a
/// row, and when it is next written.
#[derive(Debug, Clone, Copy)]
struct Kept {
    validation: Validation,
    failures: u32,
    due: Instant,
}

/// The audit sink forwarder (see the module docs).
pub struct Forwarder {
    pool: PgPool,
    sink: SinkConfig,
    client: Arc<ClientConfig>,
    holder: Holder,
    settings: Settings,
    status: watch::Sender<SinkStatus>,
    /// The standing condition last logged, and when.
    standing: Option<(Standing, Instant)>,
    /// When the outage's head line was last logged; `None` outside an
    /// outage.
    outage_logged: Option<Instant>,
    /// The cycle's failed delivery, reported once the cycle is over.
    failed: Option<(StepKind, Option<Bound>)>,
    /// When the stale issuance records were last logged.
    stale_logged: Option<Instant>,
    /// When the backlog at half the bound was last logged.
    half_bound_logged: Option<Instant>,
    /// Whether this cycle holds the lease.
    leading: bool,
    /// Whether, and how, [`validate_then_run`](Self::validate_then_run)
    /// records its validations in the policy row (S8): what the startup
    /// mirror did with this sink's digest. `None` records nothing.
    recording: Option<MirroredDigest>,
    /// The validation result not yet written to the policy row, kept until
    /// its write ends (see [`validate_then_run`](Self::validate_then_run)).
    kept: Option<Kept>,
    /// The sink configured before this one, drained in a handover (D6d).
    previous: Option<Previous>,
    /// When the next heartbeat is due (D6d).
    next_heartbeat: Instant,
    /// Test only: fails record writes on demand and counts them.
    #[cfg(test)]
    record_faults: tests::RecordFaults,
}

/// The previous sink of a handover (`SKYOAUTH_AUDIT_SINK_PREVIOUS_*`; D6d):
/// its configuration, its TLS client and its digest.
struct Previous {
    sink: SinkConfig,
    client: Arc<ClientConfig>,
    digest: [u8; 32],
}

impl fmt::Debug for Forwarder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Forwarder")
            .field("sink", &self.sink)
            .field("status", &*self.status.borrow())
            .finish_non_exhaustive()
    }
}

/// A random lease owner: 16 bytes of the operating system's CSPRNG, as
/// lowercase hex.
fn lease_owner() -> Result<String, ForwarderInitError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| ForwarderInitError)?;
    Ok(hex(&bytes))
}

/// The backoff after `failures` failures in a row: `min` doubled per
/// failure up to `max`, then jittered down by up to half with `random`,
/// never below `min`.
fn backoff(failures: u32, min: Duration, max: Duration, random: u64) -> Duration {
    let doublings = failures.saturating_sub(1).min(31);
    let base = min.saturating_mul(1 << doublings).min(max);
    let half = base / 2;
    let span = u64::try_from(half.as_nanos()).unwrap_or(u64::MAX);
    let jitter = Duration::from_nanos(random % span.saturating_add(1));
    (half + jitter).max(min)
}

impl Forwarder {
    /// A forwarder for `sink` on `pool` (the runtime role's), with a fresh
    /// random lease owner. `validated` is whether [`validate()`](fn@super::validate)
    /// passed, for [`SinkStatus::validated`]; the server's
    /// [`SinkTask`](super::SinkTask) starts one unvalidated and runs it only
    /// once a validation passes (D6c).
    pub fn new(
        pool: PgPool,
        sink: SinkConfig,
        validated: bool,
    ) -> Result<Self, ForwarderInitError> {
        let client = Arc::clone(sink.client_config());
        Self::with_settings(pool, sink, client, Settings::default(), validated)
    }

    fn with_settings(
        pool: PgPool,
        sink: SinkConfig,
        client: Arc<ClientConfig>,
        settings: Settings,
        validated: bool,
    ) -> Result<Self, ForwarderInitError> {
        let holder = Holder {
            owner: lease_owner()?,
            digest: sink.digest(),
            identity: sink.identity(),
            ttl: settings.lease_ttl,
            timeouts: settings.timeouts,
        };
        Ok(Self {
            pool,
            sink,
            client,
            holder,
            settings,
            status: watch::Sender::new(SinkStatus::configured(validated)),
            standing: None,
            outage_logged: None,
            failed: None,
            stale_logged: None,
            half_bound_logged: None,
            leading: false,
            recording: None,
            kept: None,
            previous: None,
            next_heartbeat: Instant::now() + settings.heartbeat,
            #[cfg(test)]
            record_faults: tests::RecordFaults::default(),
        })
    }

    /// This forwarder, alerting at half of `bound` instead of the default
    /// one.
    pub(super) fn issuance_bound(mut self, bound: IssuanceBound) -> Self {
        self.settings.bound = bound;
        self
    }

    /// This forwarder, draining to `previous`, the sink configured before
    /// its own, in a handover whose old digest is `previous`'s (D6d). The
    /// server's [`SinkTask`](super::SinkTask) sets it from
    /// `SKYOAUTH_AUDIT_SINK_PREVIOUS_*`.
    pub(super) fn previous(self, previous: SinkConfig) -> Self {
        let client = Arc::clone(previous.client_config());
        self.previous_with(previous, client)
    }

    fn previous_with(mut self, sink: SinkConfig, client: Arc<ClientConfig>) -> Self {
        let digest = sink.digest();
        self.previous = Some(Previous {
            sink,
            client,
            digest,
        });
        self
    }

    /// This forwarder, recording its validations in the policy row's
    /// `audit_sink_validated_at` under its digest (O4 of
    /// `docs/proposals/mirror-revision-rule.md`): a pass writes the
    /// validation time where none is stored; the first failure clears a
    /// stored time when `mirrored` is [`MirroredDigest::Unchanged`] (a
    /// changed digest went in with no time). The server's
    /// [`SinkTask`](super::SinkTask) sets it.
    pub(super) fn recording(mut self, mirrored: MirroredDigest) -> Self {
        self.recording = Some(mirrored);
        self
    }

    /// A receiver of the forwarder's [`SinkStatus`], updated after every
    /// cycle.
    pub fn subscribe(&self) -> watch::Receiver<SinkStatus> {
        self.status.subscribe()
    }

    /// The current [`SinkStatus`].
    pub fn status(&self) -> SinkStatus {
        self.status.borrow().clone()
    }

    /// Runs cycles until `shutdown` completes, then releases the lease,
    /// giving up after 10 seconds (the lease then expires on its own). An
    /// idle forwarder sleeps 2 seconds between cycles; one that has more to
    /// send starts the next cycle at once; after a failure it backs off
    /// exponentially, 1 to 60 seconds, jittered. A cycle in progress when
    /// `shutdown` completes is dropped: its connection closes and, unless
    /// the cursor's advance had already committed, the cursor does not
    /// move and the next holder sends the batch again. Before each cycle it
    /// writes a kept validation result that is due: one whose record failed
    /// after the startup validation, written again after a backoff until it
    /// is written or the row holds another digest. While it holds the lease
    /// it sends a heartbeat every 60 seconds (see [`Forwarder::run_once`]).
    pub async fn run(mut self, shutdown: impl Future<Output = ()>) {
        let mut shutdown = std::pin::pin!(shutdown);
        // Never a heartbeat at start: the first one a full interval on.
        self.next_heartbeat = Instant::now() + self.settings.heartbeat;
        loop {
            // A validation result whose write failed, when due.
            tokio::select! {
                () = &mut shutdown => break,
                () = self.record_kept() => {}
            }
            let cycle = tokio::select! {
                () = &mut shutdown => break,
                cycle = self.run_once() => cycle,
            };
            let pause = self.pause_after(cycle);
            tokio::select! {
                () = &mut shutdown => break,
                () = sleep(pause) => {}
            }
        }
        let bound = self.settings.release;
        if tokio::time::timeout(bound, self.release()).await.is_err() {
            tracing::warn!(
                alert = "audit_sink.release_timeout",
                "audit sink: the lease was not released in time at shutdown; it expires on its own"
            );
        }
    }

    /// Releases the lease if this forwarder holds it. A failure is logged;
    /// the lease then expires on its own. Only [`run`](Self::run) calls it,
    /// within its bound, at shutdown.
    async fn release(&mut self) {
        if let Err(error) = cursor::release(&self.pool, &self.holder).await {
            store_failed(&error, "release");
        }
    }

    /// Validates the sink ([`validate()`](fn@super::validate), with this
    /// forwarder's TLS client and its connect and close deadlines), then
    /// [`run`](Self::run)s; both end when `shutdown` completes (D6c).
    ///
    /// A failed validation forwards nothing: it raises
    /// `audit_sink.validate_failed` with the step kind and the failure
    /// count, counts a failure in the [`SinkStatus`] and tries again after
    /// the forwarder's backoff (1 second doubled per failure up to 60,
    /// jittered), until it passes. A pass sets
    /// [`SinkStatus::validated`], resets the failure count and starts
    /// forwarding. A shutdown during a validation drops it; no lease is
    /// held then.
    ///
    /// A forwarder set [`recording`](Self::recording) also writes the
    /// result to the policy row: the time of a pass, and the first failure
    /// of a digest the mirror found unchanged as a cleared time (see
    /// `mirror::record_validation`). The result is kept until its write
    /// commits or finds another digest (or none) in the row: a failed
    /// write is logged (`audit_sink.store_failed`, step
    /// `record_validation`), does not stop the forwarder, and is tried
    /// again after the forwarder's backoff for that many failed writes in
    /// a row, between the validations that follow and then between the
    /// forwarding cycles. A later result replaces a kept one (a pass after
    /// an unwritten clear writes nothing over the stored time, which is
    /// then right again). A shutdown drops a kept result.
    pub(super) async fn validate_then_run(mut self, shutdown: impl Future<Output = ()>) {
        let mut shutdown = std::pin::pin!(shutdown);
        loop {
            let validated = tokio::select! {
                () = &mut shutdown => return,
                validated = self.validate() => validated,
            };
            match validated {
                Ok(at) => {
                    if self.recording.is_some() {
                        self.keep(Validation::Passed(at));
                        tokio::select! {
                            () = &mut shutdown => return,
                            () = self.record_kept() => {}
                        }
                    }
                    break;
                }
                Err(error) => {
                    self.status.send_modify(SinkStatus::failed);
                    let failures = self.status.borrow().consecutive_failures;
                    tracing::error!(
                        alert = "audit_sink.validate_failed",
                        step = error.step().as_str(),
                        consecutive_failures = failures,
                        "audit sink validation failed; nothing is forwarded until it passes"
                    );
                    if failures == 1 && self.recording == Some(MirroredDigest::Unchanged) {
                        self.keep(Validation::Failed);
                    }
                    tokio::select! {
                        () = &mut shutdown => return,
                        () = self.record_kept() => {}
                    }
                    let pause = self.backoff();
                    tokio::select! {
                        () = &mut shutdown => return,
                        () = sleep(pause) => {}
                    }
                }
            }
        }
        self.status.send_modify(|status| {
            status.validated = true;
            status.consecutive_failures = 0;
        });
        tracing::info!("audit sink validated; forwarding");
        self.run(shutdown).await;
    }

    /// Keeps `validation` for the policy row, due at once, in place of a
    /// result kept before.
    fn keep(&mut self, validation: Validation) {
        self.kept = Some(Kept {
            validation,
            failures: 0,
            due: Instant::now(),
        });
    }

    /// Writes the kept result if it is due ([`record`](Self::record)): once
    /// the write ends, whatever it found, nothing is kept; a failed write
    /// keeps it, due after the backoff for its failed writes in a row.
    async fn record_kept(&mut self) {
        let Some(kept) = self.kept else { return };
        if Instant::now() < kept.due {
            return;
        }
        if self.record(kept.validation).await {
            self.kept = None;
        } else {
            let failures = kept.failures.saturating_add(1);
            self.kept = Some(Kept {
                failures,
                due: Instant::now() + self.backoff_after(failures),
                ..kept
            });
        }
    }

    /// Writes `validation` to the policy row under this forwarder's digest,
    /// within the forwarder's statement timeout, and logs what it did.
    /// False when the write failed, so it is to be tried again; true when
    /// it ended, written or not (the row already says so, or holds another
    /// digest, or none).
    async fn record(&self, validation: Validation) -> bool {
        match self.write_record(validation).await {
            Ok(Recorded::Written) => {
                tracing::info!("audit sink: the validation time is recorded in the policy row");
            }
            Ok(Recorded::Cleared) => tracing::warn!(
                alert = "audit_sink.validation_cleared",
                "audit sink: the validation failed, so the policy row's validation time is \
                 cleared; the sink reads as not configured until a validation passes"
            ),
            Ok(Recorded::Unchanged | Recorded::OtherDigest) => {}
            Err(error) => {
                tracing::error!(
                    alert = "audit_sink.store_failed",
                    step = "record_validation",
                    "audit sink: a database step failed: {error}; the validation result is \
                     written again after a backoff"
                );
                return false;
            }
        }
        true
    }

    /// The write of [`record`](Self::record): `mirror::record_validation`
    /// under this forwarder's digest.
    async fn write_record(&self, validation: Validation) -> Result<Recorded, MirrorError> {
        #[cfg(test)]
        if let Some(injected) = self.record_faults.next() {
            return Err(injected);
        }
        mirror::record_validation(
            &self.pool,
            &self.holder.digest,
            validation,
            &RandomIds::new(),
            SystemTime::now(),
            self.settings.timeouts.statement,
        )
        .await
    }

    /// One validation of the sink with this forwarder's client and
    /// deadlines.
    async fn validate(&self) -> Result<SystemTime, validate::ValidateError> {
        let deadlines = validate::Deadlines {
            connect: self.settings.connect,
            close: self.settings.close,
        };
        validate::validate_with(&self.sink, Arc::clone(&self.client), deadlines).await
    }

    /// The pause after `cycle`.
    fn pause_after(&self, cycle: Cycle) -> Duration {
        match cycle {
            Cycle::Forwarded {
                caught_up: false, ..
            }
            | Cycle::HandedOver { .. }
            | Cycle::Rekeyed => Duration::ZERO,
            Cycle::Failed(_) | Cycle::Store => self.backoff(),
            _ => self.settings.poll,
        }
    }

    /// The backoff after the failures in a row the status counts.
    fn backoff(&self) -> Duration {
        self.backoff_after(self.status.borrow().consecutive_failures)
    }

    /// The backoff after `failures` failures in a row.
    fn backoff_after(&self, failures: u32) -> Duration {
        let mut random = [0u8; 8];
        // Without the random source, no jitter.
        let random = getrandom::fill(&mut random)
            .map(|()| u64::from_le_bytes(random))
            .unwrap_or(u64::MAX);
        backoff(
            failures,
            self.settings.backoff_min,
            self.settings.backoff_max,
            random,
        )
    }

    /// One cycle: acquire, read, send, advance (see the module docs). The
    /// test entry point; [`run`](Self::run) loops over it. A cycle that
    /// holds the lease when a heartbeat is due sends it after the batch's
    /// frames, on the same connection, or alone when no event is sent.
    pub async fn run_once(&mut self) -> Cycle {
        // Started before the acquire is sent, so the lease outlives it.
        let deadline = Instant::now() + self.settings.batch_total;
        self.failed = None;
        self.leading = false;
        let cycle = match timeout_at(deadline, self.cycle(deadline)).await {
            Ok(cycle) => cycle,
            Err(_) => {
                self.failed = Some((StepKind::Timeout, None));
                Cycle::Failed(StepKind::Timeout)
            }
        };
        // A cycle that lost the lease holds none; its successor reports.
        if cycle == Cycle::LeaseLost {
            self.leading = false;
        }
        // The reports read the database outside the deadline: it bounds the
        // cycle, and a report must not turn its outcome into a timeout.
        self.report(cycle).await;
        if !matches!(cycle, Cycle::Failed(_)) {
            self.outage_logged = None;
        }
        cycle
    }

    async fn cycle(&mut self, deadline: Instant) -> Cycle {
        let (acked, head) = match cursor::acquire(&self.pool, &self.holder).await {
            Ok(Lease::Held(acked, head)) => (acked, head),
            Ok(Lease::Busy) => {
                self.standing = None;
                return Cycle::Busy;
            }
            Ok(Lease::PolicyUnset) => {
                self.stand(Standing::NotMirrored);
                return Cycle::NotMirrored;
            }
            Ok(Lease::PolicyMismatch) => {
                self.status.send_modify(SinkStatus::failed);
                self.stand(Standing::DigestMismatch);
                return Cycle::DigestMismatch;
            }
            Ok(Lease::CursorMismatch) => return self.hand_over(deadline).await,
            Err(error) => return self.store(&error, "acquire"),
        };
        self.leading = true;
        self.status
            .send_modify(|status| status.held(acked.sequence));
        let heartbeat = (Instant::now() >= self.next_heartbeat)
            .then(|| frame::heartbeat(head.sequence, head.hash.as_ref(), SystemTime::now()));

        let Page {
            events,
            oversized,
            batch,
        } = match self.read(acked, head.sequence).await {
            Ok(page) => page,
            Err(error) => return self.store(&error, "read"),
        };
        let oldest = events.iter().find_map(|event| event.as_ref().ok());
        self.status.send_modify(|status| {
            status.behind(
                acked.sequence,
                head.sequence,
                oldest.map(|event| event.timestamp),
                SystemTime::now(),
            );
        });
        if events.is_empty() && oversized.is_none() {
            self.standing = None;
            self.status.send_modify(SinkStatus::caught_up);
            return self.beat(heartbeat, head, deadline, Cycle::CaughtUp).await;
        }
        if let Some(Ok(first)) = events.first()
            && first.prev_hash != acked.hash
        {
            // The cursor's hash does not link to the next event: the
            // cursor or the chain was edited. Only the receiver's gap and
            // link checks can tell; keep forwarding.
            tracing::error!(
                alert = "audit_sink.cursor_link_mismatch",
                sequence = first.sequence,
                "audit sink: the first event of the batch does not link to the cursor"
            );
        }

        let Batch {
            mut frames,
            events: sent,
            last,
            stall,
            delivered,
        } = batch;
        let Some((last_sequence, last_hash)) = last else {
            let (sequence, reason) = stall.expect("a batch without a frame stalled");
            let stalled = Cycle::Stalled { sequence, reason };
            // Recorded before the heartbeat: a sink that is down must not
            // hide the stall.
            self.stand(Standing::Stalled(sequence, reason));
            if let failed @ Cycle::Failed(_) = self.beat(heartbeat, head, deadline, stalled).await {
                return failed;
            }
            self.status.send_modify(SinkStatus::failed);
            return stalled;
        };
        self.standing = None;

        let beats = heartbeat.is_some();
        frames.extend(heartbeat);
        if let Err(step) = deliver(
            &self.sink,
            Arc::clone(&self.client),
            &frames,
            &self.settings,
            deadline,
        )
        .await
        {
            self.failed = Some((step, Some(head)));
            return Cycle::Failed(step);
        }
        if beats {
            self.next_heartbeat = Instant::now() + self.settings.heartbeat;
        }

        match cursor::advance(
            &self.pool,
            &self.holder,
            acked.sequence,
            last_sequence,
            &last_hash,
            &delivered,
        )
        .await
        {
            Ok(true) => {
                self.status
                    .send_modify(|status| status.confirmed(last_sequence, head.sequence));
                Cycle::Forwarded {
                    through: last_sequence,
                    events: sent,
                    caught_up: last_sequence >= head.sequence,
                }
            }
            Ok(false) => {
                tracing::warn!(
                    alert = "audit_sink.lease_lost",
                    sequence = last_sequence,
                    "audit sink: the batch was confirmed but the cursor did not advance"
                );
                Cycle::LeaseLost
            }
            Err(error) => self.store(&error, "advance"),
        }
    }

    /// Sends `heartbeat`, when one is due, alone on a connection of its
    /// own; `cycle` when it was confirmed or none was due. A failure is a
    /// failed delivery ([`Cycle::Failed`]); either way the cursor does not
    /// move.
    async fn beat(
        &mut self,
        heartbeat: Option<Vec<u8>>,
        head: Bound,
        deadline: Instant,
        cycle: Cycle,
    ) -> Cycle {
        let Some(heartbeat) = heartbeat else {
            return cycle;
        };
        let client = Arc::clone(&self.client);
        let frames = std::slice::from_ref(&heartbeat);
        match deliver(&self.sink, client, frames, &self.settings, deadline).await {
            Ok(()) => {
                self.next_heartbeat = Instant::now() + self.settings.heartbeat;
                cycle
            }
            Err(step) => {
                self.failed = Some((step, Some(head)));
                Cycle::Failed(step)
            }
        }
    }

    /// The batch after `acked`: up to a batch of events at most `bound` (the
    /// chain head the acquire returned) and the issuance records of the seal
    /// events among them, in one short transaction, with plain reads. Each
    /// row of the page is first sized in SQL ([`first_oversized_event`]):
    /// the read stops before the first row whose stored content alone
    /// exceeds the frame limit, which is not fetched, and reports its
    /// `sequence`.
    async fn read(&self, acked: Acked, bound: i64) -> Result<Page, StoreError> {
        let mut transaction = cursor::begin(&self.pool, self.settings.timeouts).await?;
        let oversized = first_oversized_event(
            &mut transaction,
            acked.sequence,
            bound,
            self.settings.batch_events,
            MAX_ROW_BYTES,
        )
        .await?;
        let events = read_events_after(
            &mut transaction,
            acked.sequence,
            oversized.map_or(bound, |sequence| sequence - 1),
            self.settings.batch_events,
        )
        .await?;
        let batch = self.batch(&mut transaction, &events, oversized).await?;
        transaction.commit().await?;
        Ok(Page {
            events,
            oversized,
            batch,
        })
    }

    /// The frames of the batch, in order: up to the first event that
    /// cannot be framed (or, after the events read, the `oversized` one
    /// the read did not fetch) and within the batch's limits, at least one
    /// event when the first one can be framed (see [`Batch`]). A seal
    /// event comes after its records' frames, all of them in this batch or
    /// none.
    async fn batch(
        &self,
        connection: &mut PgConnection,
        events: &[Result<AuditEvent, i64>],
        oversized: Option<i64>,
    ) -> Result<Batch, StoreError> {
        let limit = usize::try_from(self.settings.batch_events).unwrap_or(usize::MAX);
        let mut batch = Batch {
            frames: Vec::new(),
            events: 0,
            last: None,
            stall: None,
            delivered: Vec::new(),
        };
        let mut bytes = 0;
        for event in events {
            let event = match event {
                Ok(event) => event,
                Err(sequence) => {
                    batch.stall = Some((*sequence, FrameError::Unencodable));
                    return Ok(batch);
                }
            };
            let frame = match frame::frame(event) {
                Ok(frame) => frame,
                Err(reason) => {
                    batch.stall = Some((event.sequence, reason));
                    return Ok(batch);
                }
            };
            // A group past a full batch is not read.
            if !batch.frames.is_empty() && batch.frames.len() >= limit {
                return Ok(batch);
            }
            let group = if event.action == SEAL_ACTION {
                let records = read_sealed_records(connection, event.sequence).await?;
                Some(seal_group(event, records))
            } else {
                None
            };
            let (records, delivered) = group.unwrap_or_default();
            let size = frame.len() + records.iter().map(Vec::len).sum::<usize>();
            if !batch.frames.is_empty()
                && (batch.frames.len() + records.len() >= limit
                    || bytes + size > self.settings.batch_bytes)
            {
                return Ok(batch);
            }
            bytes += size;
            batch.frames.extend(records);
            batch.frames.push(frame);
            batch.events += 1;
            batch.last = Some((event.sequence, event.hash));
            batch.delivered.extend(delivered);
        }
        batch.stall = oversized.map(|sequence| (sequence, FrameError::TooLarge));
        Ok(batch)
    }

    /// Logs a standing condition at its start and every `repeat` after.
    fn stand(&mut self, condition: Standing) {
        let now = Instant::now();
        if let Some((logged, at)) = self.standing
            && logged == condition
            && now.duration_since(at) < self.settings.repeat
        {
            return;
        }
        self.standing = Some((condition, now));
        match condition {
            Standing::NotMirrored => tracing::warn!(
                alert = "audit_sink.not_mirrored",
                "audit sink: the policy row holds no sink digest yet; nothing is forwarded"
            ),
            Standing::DigestMismatch => tracing::error!(
                alert = "audit_sink.digest_mismatch",
                "audit sink: the policy row's sink digest is not this configuration's; nothing is forwarded"
            ),
            Standing::SinkChanged => tracing::error!(
                alert = "audit_sink.sink_changed",
                "audit sink: the cursor was advanced under another sink configuration; nothing is forwarded"
            ),
            Standing::Stalled(sequence, reason) => tracing::error!(
                alert = "audit_sink.stalled",
                sequence,
                reason = reason.as_str(),
                "audit sink: forwarding stalls before an event that cannot be framed"
            ),
        }
    }

    /// A failed batch: counts it, logs it, and logs the chain head at the
    /// first failure of an outage and every `repeat` during it.
    fn delivery_failed(
        &mut self,
        step: StepKind,
        head: Option<Bound>,
        undelivered: Option<Undelivered>,
    ) {
        self.status.send_modify(SinkStatus::failed);
        let status = self.status();
        tracing::error!(
            alert = "audit_sink.delivery_failed",
            step = step.as_str(),
            lag_events = status.lag_events,
            lag_seconds = status.lag_seconds,
            undelivered_records = undelivered.map(|records| records.records),
            undelivered_seconds = undelivered.map(|records| records.oldest.as_secs()),
            consecutive_failures = status.consecutive_failures,
            "audit sink delivery failed"
        );
        let now = Instant::now();
        let due = self
            .outage_logged
            .is_none_or(|at| now.duration_since(at) >= self.settings.repeat);
        if let (true, Some(head)) = (due, head) {
            self.outage_logged = Some(now);
            tracing::error!(
                alert = "audit_sink.outage_head",
                head_sequence = head.sequence,
                head_hash = head.hash.map(|hash| hex(&hash)),
                "audit sink outage: the database audit chain head"
            );
        }
    }

    /// The undelivered issuance records; `None` when there is none, or the
    /// read failed or took longer than a statement may, the pool's
    /// connection included (the failure being reported is then the news).
    async fn undelivered(&self) -> Option<Undelivered> {
        let read = async {
            let mut transaction = cursor::begin(&self.pool, self.settings.timeouts)
                .await
                .ok()?;
            let undelivered = undelivered_records(&mut transaction).await.ok()?;
            transaction.commit().await.ok()?;
            undelivered
        };
        tokio::time::timeout(self.settings.timeouts.statement, read)
            .await
            .ok()?
    }

    /// After a cycle: its delivery failure, if any, and the alerts on
    /// undelivered issuance records, each at its first sight and every
    /// `repeat`. While the cycle holds the lease, a backlog at half the
    /// issuance bound; after the cursor advanced, records that stay
    /// undelivered behind it. The records are read once for all of them.
    async fn report(&mut self, cycle: Cycle) {
        let now = Instant::now();
        let repeat = self.settings.repeat;
        let due =
            |logged: Option<Instant>| logged.is_none_or(|at| now.duration_since(at) >= repeat);
        let half_due = self.leading && due(self.half_bound_logged);
        let stale_due = matches!(cycle, Cycle::Forwarded { .. }) && due(self.stale_logged);
        let failed = self.failed.take();
        let undelivered = if failed.is_some() || half_due || stale_due {
            self.undelivered().await
        } else {
            None
        };
        if let Some((step, head)) = failed {
            self.delivery_failed(step, head, undelivered);
        }
        let Some(undelivered) = undelivered else {
            return;
        };
        let bound = self.settings.bound;
        if half_due && alert_half_bound(&undelivered, &bound) {
            self.half_bound_logged = Some(now);
        }
        if stale_due && undelivered.oldest > self.settings.stale_after {
            self.stale_logged = Some(now);
            tracing::warn!(
                alert = "issuance_record.delivery_stale",
                undelivered_records = undelivered.records,
                undelivered_seconds = undelivered.oldest.as_secs(),
                "audit sink: the cursor advances and issuance records stay undelivered"
            );
        }
    }

    fn store(&mut self, error: &StoreError, step: &'static str) -> Cycle {
        self.status.send_modify(SinkStatus::failed);
        store_failed(error, step);
        Cycle::Store
    }
}

fn store_failed(error: &StoreError, step: &'static str) {
    tracing::error!(
        alert = "audit_sink.store_failed",
        step,
        sqlstate = error.sqlstate.as_deref(),
        "audit sink: a database step failed"
    );
}

/// The bound of [`Forwarder::read`]'s SQL sizing of a row: the frame
/// limit, since every byte of a row's text and hash columns appears at
/// least once in its frame.
const MAX_ROW_BYTES: i64 = frame::MAX_FRAME as i64;

/// The frames of a seal's records, in `id` order, and what to mark once
/// they are delivered. A record without an `issuance` frame goes as a stub
/// of its `id` and hash and counts as delivered: left undelivered it would
/// be sealed again for ever, and its age would stop issuance. The events'
/// digest is checked over the records read; neither check stalls.
fn seal_group(event: &AuditEvent, records: Vec<SealedRecord>) -> (Vec<Vec<u8>>, Option<Delivered>) {
    let sequence = event.sequence;
    let more = i64::try_from(records.len()).is_ok_and(|count| count > SEAL_BATCH);
    let records = &records[..records.len() - usize::from(more)];
    let count = i64::try_from(records.len()).unwrap_or(SEAL_BATCH);
    let mut frames = Vec::with_capacity(records.len() + 1);
    let mut hashes = Vec::with_capacity(records.len());
    let mut stubbed = 0;
    for record in records {
        let hash = record.json.as_deref().map(record_hash);
        let framed = record
            .json
            .as_deref()
            .and_then(|json| frame::issuance_frame(json, record.issued_at, sequence, count).ok());
        frames.push(framed.unwrap_or_else(|| {
            stubbed += 1;
            frame::issuance_stub_frame(record.id, hash.as_ref(), event.timestamp, sequence, count)
        }));
        hashes.extend(hash);
    }
    if stubbed > 0 {
        tracing::error!(
            alert = "issuance_record.unframeable",
            sequence,
            stubbed,
            "audit sink: issuance records without a frame are sent as their hashes only"
        );
    }
    let matches =
        !more && hashes.len() == records.len() && batch_digest(&hashes) == event.object_id;
    if !matches {
        tracing::error!(
            alert = "issuance_record.seal_mismatch",
            sequence,
            records = count,
            stubbed,
            more_than_a_seal = more,
            "audit sink: the records of a seal event are not the ones it sealed"
        );
    }
    let delivered = (!records.is_empty()).then(|| Delivered {
        seal_sequence: sequence,
        ids: records.iter().map(|record| record.id).collect(),
    });
    (frames, delivered)
}

/// What one read returned.
struct Page {
    /// The events read, in order: each one, or the `sequence` of a row the
    /// envelope cannot encode.
    events: Vec<Result<AuditEvent, i64>>,
    /// The `sequence` of the row after the last one read whose stored
    /// content exceeds the frame limit; not fetched.
    oversized: Option<i64>,
    /// The frames built from them.
    batch: Batch,
}

/// The frames of one batch.
struct Batch {
    /// Events, each seal event after its records' frames.
    frames: Vec<Vec<u8>>,
    /// The number of events framed.
    events: usize,
    /// The last event framed, by `sequence` and `hash`; `None` when the
    /// first event cannot be.
    last: Option<(i64, [u8; 32])>,
    /// The first event that cannot be framed, by `sequence`, and why.
    stall: Option<(i64, FrameError)>,
    /// The issuance records the batch carries.
    delivered: Vec<Delivered>,
}

/// Sends one batch on a connection of its own and confirms it (see the
/// module docs, "Confirmed delivery"), each step within its own deadline
/// and all of them within `deadline`.
async fn deliver(
    sink: &SinkConfig,
    client: Arc<ClientConfig>,
    frames: &[Vec<u8>],
    settings: &Settings,
    deadline: Instant,
) -> Result<(), StepKind> {
    let limit = |step: Duration| step.min(deadline.saturating_duration_since(Instant::now()));
    let mut tls = validate::connect(sink, client, limit(settings.connect)).await?;
    for frame in frames {
        // Anything from the sink before our close_notify: it is closing or
        // misbehaving, and the batch is unconfirmed. The poll reads through
        // validate's `RecordStream`, at most one record, so nothing past it
        // is buffered by rustls.
        if let Some(early) = validate::poll_read_once(&mut tls).await {
            return Err(match early {
                Ok(_) => StepKind::Drain,
                Err(error) => validate::read_step(&error),
            });
        }
        match timeout_at(Instant::now() + limit(settings.write), tls.write_all(frame)).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => return Err(StepKind::Write),
            Err(_) => return Err(StepKind::Timeout),
        }
    }
    match timeout_at(Instant::now() + limit(settings.write), tls.flush()).await {
        Ok(Ok(())) => {}
        Ok(Err(_)) => return Err(StepKind::Write),
        Err(_) => return Err(StepKind::Timeout),
    }
    validate::close(tls, limit(settings.close)).await
}

#[cfg(test)]
mod tests {
    use std::{
        collections::HashMap,
        str::FromStr,
        sync::{
            Arc,
            atomic::{AtomicU32, Ordering},
        },
    };

    use sqlx::{
        AssertSqlSafe, Connection, PgConnection,
        postgres::{PgConnectOptions, PgPoolOptions},
    };

    use super::*;
    use crate::{
        audit_sink::{
            CA_FILE_VAR, ENDPOINT_VAR, SinkTask,
            test_acceptor::{Acceptor, Acceptors, Behaviour, Fixture},
            test_logs::Capture,
        },
        persistence::{
            self, DatabaseConfig,
            registry::{AuditActor, NewAuditEvent, test_support},
        },
    };

    const SHORT: Duration = Duration::from_millis(500);

    /// The test hook of a forwarder's record writes: while `fail` counts
    /// down, a write fails as a pool timeout would, without touching the
    /// database; `attempts` counts every write tried, and `times` holds
    /// when. Its clones share the counters, so a test keeps one after the
    /// forwarder moved into its task.
    #[derive(Debug, Clone, Default)]
    pub(super) struct RecordFaults {
        fail: Arc<AtomicU32>,
        attempts: Arc<AtomicU32>,
        times: Arc<std::sync::Mutex<Vec<Instant>>>,
    }

    impl RecordFaults {
        /// Counts a write; the injected error while `fail` counts down.
        pub(super) fn next(&self) -> Option<MirrorError> {
            self.attempts.fetch_add(1, Ordering::SeqCst);
            self.times.lock().unwrap().push(Instant::now());
            self.fail
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .ok()
                .map(|_| MirrorError::from(sqlx::Error::PoolTimedOut))
        }

        fn fail_next(&self, writes: u32) {
            self.fail.store(writes, Ordering::SeqCst);
        }

        fn attempts(&self) -> u32 {
            self.attempts.load(Ordering::SeqCst)
        }

        /// The time between each write tried and the next.
        fn gaps(&self) -> Vec<Duration> {
            let times = self.times.lock().unwrap();
            times.windows(2).map(|pair| pair[1] - pair[0]).collect()
        }
    }

    /// A sink configuration for `address`, trusting the fixture's
    /// `server_ca`, the server name defaulting to the IP literal.
    pub(super) fn sink(fixture: &Fixture, address: std::net::SocketAddr) -> SinkConfig {
        sink_trusting(fixture, address, &["server_ca"])
    }

    /// As [`sink`], trusting every CA of `cas`: the same sink identity, and
    /// another configuration digest for another set of CAs.
    pub(super) fn sink_trusting(
        fixture: &Fixture,
        address: std::net::SocketAddr,
        cas: &[&str],
    ) -> SinkConfig {
        let bundle: String = cas.iter().map(|ca| fixture.certificate(ca)).collect();
        let files = HashMap::from([("ca.pem".to_owned(), bundle)]);
        let vars = [
            (ENDPOINT_VAR, address.to_string()),
            (CA_FILE_VAR, "ca.pem".to_owned()),
        ];
        SinkConfig::from_lookup_with_files(
            |var| {
                vars.iter()
                    .find(|(name, _)| *name == var)
                    .map(|(_, value)| value.into())
            },
            |path| {
                files
                    .get(path.to_str().unwrap())
                    .map(|pem| pem.clone().into_bytes())
            },
        )
        .unwrap()
        .unwrap()
    }

    /// Settings with short deadlines for the misbehaving sinks.
    pub(super) fn quick() -> Settings {
        Settings {
            connect: Duration::from_secs(5),
            write: Duration::from_secs(5),
            close: SHORT,
            ..Settings::default()
        }
    }

    /// A forwarder for `address` on `pool`, with the client's clock fixed
    /// at the fixture's.
    pub(super) fn forwarder(
        pool: &PgPool,
        fixture: &Fixture,
        address: std::net::SocketAddr,
        settings: Settings,
    ) -> Forwarder {
        forwarder_to(pool, fixture, sink(fixture, address), settings)
    }

    /// As [`forwarder`], for `sink`.
    pub(super) fn forwarder_to(
        pool: &PgPool,
        fixture: &Fixture,
        sink: SinkConfig,
        settings: Settings,
    ) -> Forwarder {
        let mut client = ClientConfig::clone(sink.client_config());
        client.time_provider = fixture.clock();
        Forwarder::with_settings(pool.clone(), sink, Arc::new(client), settings, true).unwrap()
    }

    /// As [`forwarder`], not validated yet: what [`SinkTask::spawn`]
    /// starts.
    fn unvalidated(
        pool: &PgPool,
        fixture: &Fixture,
        address: std::net::SocketAddr,
        settings: Settings,
    ) -> Forwarder {
        let sink = sink(fixture, address);
        let mut client = ClientConfig::clone(sink.client_config());
        client.time_provider = fixture.clock();
        Forwarder::with_settings(pool.clone(), sink, Arc::new(client), settings, false).unwrap()
    }

    /// A database of its own, migrated, dropped by [`Db::drop`] or, after a
    /// failure, by `Drop`. A failure to drop is never silent: [`Db::drop`]
    /// (a test that got that far) panics with it, failing the test, and
    /// `Drop` (which also runs while a failed test unwinds, where a second
    /// panic would abort the process) prints it to standard error.
    pub(super) struct Db {
        admin_url: String,
        name: String,
        pool: Option<PgPool>,
        /// The roles this test created ([`Db::create_role`]), dropped
        /// with the database; none is dropped when none was created, so a
        /// login that may create databases but not roles can run the
        /// tests that create none.
        roles: Vec<String>,
    }

    impl Db {
        pub(super) async fn create() -> Self {
            let admin_url = std::env::var("SKYOAUTH_IT_DATABASE_URL")
                .ok()
                .filter(|url| !url.is_empty())
                .expect("SKYOAUTH_IT_DATABASE_URL must be set to run this database test");
            let nanos = SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .subsec_nanos();
            let name = format!("skyoauth_test_{}_sink_{nanos}", std::process::id());
            let mut admin = PgConnection::connect(&admin_url).await.unwrap();
            // The name is digits, letters and underscores.
            sqlx::raw_sql(AssertSqlSafe(format!(
                "CREATE DATABASE {name} TEMPLATE template0 ENCODING 'UTF8'"
            )))
            .execute(&mut admin)
            .await
            .unwrap();
            admin.close().await.unwrap();
            let mut db = Self {
                admin_url,
                name,
                pool: None,
                roles: Vec::new(),
            };
            let config =
                DatabaseConfig::new(db.options(None), None, 4, Duration::from_secs(10)).unwrap();
            let pool = persistence::connect(&config).await.unwrap();
            persistence::migrate(&pool).await.unwrap();
            db.pool = Some(pool);
            db
        }

        /// The test database's connect options, as `role` (set at
        /// connection start, as a `SET ROLE`) if given.
        fn options(&self, role: Option<&str>) -> PgConnectOptions {
            let options = PgConnectOptions::from_str(&self.admin_url)
                .unwrap()
                .database(&self.name);
            match role {
                Some(role) => options.options([("role", role)]),
                None => options,
            }
        }

        pub(super) fn pool(&self) -> &PgPool {
            self.pool.as_ref().unwrap()
        }

        /// Creates the `NOLOGIN` role `{name}_fwd`, dropped with the
        /// database, and makes the connecting login a member of it, so
        /// that [`Db::options`] can connect as it (`SET ROLE`). A
        /// superuser may set any role. A login with `CREATEROLE` that is
        /// not one holds only `ADMIN OPTION` on a role it creates (from
        /// PostgreSQL 16 on, with no `SET` option and, by default, no
        /// membership), so `SET ROLE` is refused with "permission denied
        /// to set role" until the membership is granted. The role is
        /// recorded before it is created, so a creation that commits and
        /// then reports an error is still dropped.
        async fn create_role(&mut self) -> String {
            let role = format!("{}_fwd", self.name);
            self.roles.push(role.clone());
            run(self.pool(), &format!("CREATE ROLE {role} NOLOGIN")).await;
            run(self.pool(), &format!("GRANT {role} TO CURRENT_USER")).await;
            role
        }

        pub(super) async fn drop(mut self) {
            if let Some(pool) = self.pool.take() {
                pool.close().await;
            }
            let dropped = drop_database(&self.admin_url, &self.name, &self.roles).await;
            self.name.clear();
            if let Err(error) = dropped {
                panic!("{error}");
            }
        }
    }

    impl Drop for Db {
        fn drop(&mut self) {
            if self.name.is_empty() {
                return;
            }
            let (admin_url, name, roles) = (
                self.admin_url.clone(),
                self.name.clone(),
                self.roles.clone(),
            );
            let cleanup = std::thread::spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .ok()?;
                Some(runtime.block_on(drop_database(&admin_url, &name, &roles)))
            });
            match cleanup.join() {
                Ok(Some(Ok(()))) => {}
                Ok(Some(Err(error))) => eprintln!("{error}"),
                Ok(None) | Err(_) => eprintln!("test database {} was not dropped", self.name),
            }
        }
    }

    /// The statements that drop the database `name` and the `roles` the
    /// test created, one statement each: `DROP DATABASE` cannot run in the
    /// implicit transaction of a multi-statement query. No `DROP ROLE` when
    /// the test created no role.
    fn drop_statements(name: &str, roles: &[String]) -> Vec<String> {
        std::iter::once(format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)"))
            .chain(
                roles
                    .iter()
                    .map(|role| format!("DROP ROLE IF EXISTS {role}")),
            )
            .collect()
    }

    /// Runs [`drop_statements`]. The error names the database and the
    /// step.
    async fn drop_database(admin_url: &str, name: &str, roles: &[String]) -> Result<(), String> {
        let not_dropped = |step: &str, error: sqlx::Error| {
            format!("test database {name} was not dropped ({step}): {error}")
        };
        let mut admin = PgConnection::connect(admin_url)
            .await
            .map_err(|error| not_dropped("connect", error))?;
        for statement in drop_statements(name, roles) {
            sqlx::raw_sql(AssertSqlSafe(statement))
                .execute(&mut admin)
                .await
                .map_err(|error| not_dropped("drop", error))?;
        }
        let _ = admin.close().await;
        Ok(())
    }

    pub(super) async fn run(pool: &PgPool, sql: &str) {
        sqlx::raw_sql(AssertSqlSafe(sql.to_owned()))
            .execute(pool)
            .await
            .unwrap();
    }

    /// The instance policy row with `digest` as its sink digest, as S8's
    /// mirror writes it (seeded by SQL in these unit tests): a changed digest
    /// keeps the revision, and an unchanged one writes nothing
    /// (`docs/proposals/mirror-revision-rule.md`).
    pub(super) async fn policy(pool: &PgPool, digest: Option<[u8; 32]>) {
        sqlx::query(
            "INSERT INTO instance_security_policy (instance_id, audit_sink_config_digest) \
             VALUES ('inst_1', $1) \
             ON CONFLICT (instance_id) DO UPDATE \
             SET audit_sink_config_digest = $1 \
             WHERE instance_security_policy.audit_sink_config_digest IS DISTINCT FROM $1",
        )
        .bind(digest.map(Vec::from))
        .execute(pool)
        .await
        .unwrap();
    }

    /// Appends one event with `outcome` through the chain's own writer (its
    /// `test-support` wrapper).
    pub(super) async fn append(pool: &PgPool, outcome: &str) -> AuditEvent {
        let mut transaction = pool.begin().await.unwrap();
        let next: i64 = sqlx::query_scalar("SELECT sequence + 1 FROM audit_chain_head")
            .fetch_one(&mut *transaction)
            .await
            .unwrap();
        let event = test_support::append_audit_event(
            &mut transaction,
            &NewAuditEvent {
                id: format!("aud_{next}"),
                tenant_id: None,
                timestamp: SystemTime::now(),
                actor: AuditActor::System,
                action: "tenant.create".into(),
                object_id: "ten_a".into(),
                previous_revision: None,
                new_revision: Some(1),
                outcome: outcome.into(),
            },
        )
        .await
        .unwrap();
        transaction.commit().await.unwrap();
        event
    }

    /// The cursor row.
    #[derive(Debug, PartialEq, Eq)]
    pub(super) struct Row {
        pub(super) acked_sequence: i64,
        pub(super) acked_hash: Option<Vec<u8>>,
        pub(super) config_digest: Option<Vec<u8>>,
        pub(super) lease_owner: Option<String>,
    }

    pub(super) async fn cursor_row(pool: &PgPool) -> Row {
        let (acked_sequence, acked_hash, config_digest, lease_owner) = sqlx::query_as(
            "SELECT acked_sequence, acked_hash, config_digest, lease_owner FROM audit_sink_cursor",
        )
        .fetch_one(pool)
        .await
        .unwrap();
        Row {
            acked_sequence,
            acked_hash,
            config_digest,
            lease_owner,
        }
    }

    /// The frames of `data`: each `MSG-LEN SP SYSLOG-MSG`.
    pub(super) fn frames_of(mut data: &[u8]) -> Vec<String> {
        let mut frames = Vec::new();
        while !data.is_empty() {
            let space = data.iter().position(|byte| *byte == b' ').unwrap();
            let count: usize = std::str::from_utf8(&data[..space])
                .unwrap()
                .parse()
                .unwrap();
            let end = space + 1 + count;
            frames.push(String::from_utf8(data[space + 1..end].to_vec()).unwrap());
            data = &data[end..];
        }
        frames
    }

    /// The `sequence` member of each frame's JSON.
    pub(super) fn sequences(data: &[u8]) -> Vec<i64> {
        frames_of(data)
            .iter()
            .map(|frame| {
                let json = frame.split_once(" - audit - ").unwrap().1;
                let value: serde_json::Value = serde_json::from_str(json).unwrap();
                value["sequence"].as_i64().unwrap()
            })
            .collect()
    }

    // Pure: the status, the backoff and the pause.

    #[test]
    fn the_status_follows_the_cycles() {
        let mut status = SinkStatus::configured(true);
        assert_eq!(
            status,
            SinkStatus {
                configured: true,
                config_error: None,
                validated: true,
                last_ok_sequence: None,
                lag_events: None,
                lag_seconds: None,
                consecutive_failures: 0,
            }
        );
        status.held(4);
        let now = SystemTime::now();
        status.behind(4, 10, Some(now - Duration::from_secs(30)), now);
        assert_eq!(status.last_ok_sequence, Some(4));
        assert_eq!(status.lag_events, Some(6));
        assert_eq!(status.lag_seconds, Some(30));
        status.failed();
        status.failed();
        assert_eq!(status.consecutive_failures, 2);
        // A batch that leaves events keeps the lag in seconds of the read.
        status.confirmed(8, 10);
        assert_eq!(
            (
                status.last_ok_sequence,
                status.lag_events,
                status.lag_seconds
            ),
            (Some(8), Some(2), Some(30))
        );
        assert_eq!(status.consecutive_failures, 0);
        status.confirmed(10, 10);
        assert_eq!((status.lag_events, status.lag_seconds), (Some(0), Some(0)));
        status.failed();
        status.caught_up();
        assert_eq!(status.consecutive_failures, 0);
        // A head below the cursor (a rolled-back chain) is no negative lag,
        // and an event dated in the future no negative age.
        status.behind(10, 7, Some(now + Duration::from_secs(5)), now);
        assert_eq!((status.lag_events, status.lag_seconds), (Some(0), Some(0)));
        status.behind(10, 10, None, now);
        assert_eq!(status.lag_seconds, Some(0));
        assert!(!SinkStatus::not_configured().configured);
        assert!(!SinkStatus::configured(false).validated);
        status.consecutive_failures = u32::MAX;
        status.failed();
        assert_eq!(status.consecutive_failures, u32::MAX);
    }

    #[test]
    fn the_backoff_doubles_from_one_second_to_sixty_with_jitter() {
        let (min, max) = (Duration::from_secs(1), Duration::from_secs(60));
        for random in [0, 1, 123_456_789, u64::MAX] {
            assert_eq!(backoff(0, min, max, random), min);
            assert_eq!(backoff(1, min, max, random), min);
            for failures in 2..40 {
                let base = min.saturating_mul(1 << (failures - 1).min(31)).min(max);
                let pause = backoff(failures, min, max, random);
                assert!(
                    pause >= min.max(base / 2) && pause <= base,
                    "{failures}: {pause:?}"
                );
            }
            assert!(backoff(u32::MAX, min, max, random) <= max);
        }
        assert_eq!(backoff(3, min, max, 0), Duration::from_secs(2));
        assert_eq!(backoff(3, min, max, 2_000_000_000), Duration::from_secs(4));
        assert_eq!(backoff(10, min, max, 0), Duration::from_secs(30));
        assert_eq!(backoff(10, min, max, 30_000_000_000), max);
    }

    #[tokio::test]
    async fn the_pause_follows_the_cycle() {
        let fixture = Fixture::load();
        let pool = PgPool::connect_lazy("postgres://localhost/unused").unwrap();
        let forwarder = forwarder(
            &pool,
            &fixture,
            "127.0.0.1:6514".parse().unwrap(),
            Settings::default(),
        );
        let more = Cycle::Forwarded {
            through: 2,
            events: 2,
            caught_up: false,
        };
        assert_eq!(forwarder.pause_after(more), Duration::ZERO);
        // A handover forwards at once to the new sink.
        assert_eq!(
            forwarder.pause_after(Cycle::HandedOver { anchor: 3 }),
            Duration::ZERO
        );
        for cycle in [
            Cycle::Forwarded {
                through: 2,
                events: 2,
                caught_up: true,
            },
            Cycle::CaughtUp,
            Cycle::Busy,
            Cycle::NotMirrored,
            Cycle::DigestMismatch,
            Cycle::SinkChanged,
            Cycle::Stalled {
                sequence: 3,
                reason: FrameError::TooLarge,
            },
            Cycle::LeaseLost,
        ] {
            assert_eq!(
                forwarder.pause_after(cycle),
                Duration::from_secs(2),
                "{cycle:?}"
            );
        }
        forwarder
            .status
            .send_modify(|status| status.consecutive_failures = 3);
        for cycle in [Cycle::Failed(StepKind::Drain), Cycle::Store] {
            let pause = forwarder.pause_after(cycle);
            assert!(
                pause >= Duration::from_secs(2) && pause <= Duration::from_secs(4),
                "{pause:?}"
            );
        }
        // The lease owner is 16 random bytes in hex, and differs per
        // forwarder; neither Debug holds the endpoint.
        let other = super::tests::forwarder(
            &pool,
            &fixture,
            "127.0.0.1:6514".parse().unwrap(),
            Settings::default(),
        );
        assert_eq!(forwarder.holder.owner.len(), 32);
        assert_ne!(forwarder.holder.owner, other.holder.owner);
        let debug = format!("{forwarder:?} {:?}", forwarder.status());
        assert!(
            !debug.contains("127.0.0.1") && !debug.contains("6514"),
            "{debug}"
        );
        assert!(!debug.contains(&forwarder.holder.owner), "{debug}");
    }

    #[test]
    fn the_defaults_are_the_proposals_picks() {
        let settings = Settings::default();
        assert_eq!(settings.batch_events, 500);
        assert_eq!(settings.batch_bytes, 1 << 20);
        assert_eq!(settings.batch_total, Duration::from_secs(60));
        assert_eq!(settings.connect, Duration::from_secs(10));
        assert_eq!(settings.write, Duration::from_secs(10));
        assert_eq!(settings.close, Duration::from_secs(10));
        assert_eq!(settings.lease_ttl, Duration::from_secs(120));
        assert_eq!(settings.release, Duration::from_secs(10));
        assert!(settings.lease_ttl > settings.batch_total);
        assert_eq!(settings.poll, Duration::from_secs(2));
        assert_eq!(
            (settings.backoff_min, settings.backoff_max),
            (Duration::from_secs(1), Duration::from_secs(60))
        );
        assert_eq!(settings.repeat, Duration::from_secs(60));
        // D6d: a heartbeat a minute; the drain leaves the reset time
        // within the cycle, and the cycle within the lease.
        assert_eq!(settings.heartbeat, Duration::from_secs(60));
        assert_eq!(settings.drain_total, Duration::from_secs(30));
        assert!(settings.drain_total < settings.batch_total);
    }

    // Against a database and the in-process acceptor.

    #[tokio::test]
    #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
    async fn nothing_is_forwarded_until_the_policy_row_holds_the_digest() {
        let db = Db::create().await;
        let pool = db.pool();
        let fixture = Fixture::load();
        let acceptor = Acceptor::start(&fixture, "server_localhost", None, Behaviour::Clean).await;
        let mut forwarder = forwarder(pool, &fixture, acceptor.address, quick());
        append(pool, "success").await;
        append(pool, "success").await;
        // No policy row, then a row without a digest: nothing is acquired.
        assert_eq!(forwarder.run_once().await, Cycle::NotMirrored);
        policy(pool, None).await;
        assert_eq!(forwarder.run_once().await, Cycle::NotMirrored);
        let untouched = Row {
            acked_sequence: 0,
            acked_hash: None,
            config_digest: None,
            lease_owner: None,
        };
        assert_eq!(cursor_row(pool).await, untouched);
        assert_eq!(forwarder.status().consecutive_failures, 0);
        assert_eq!(forwarder.status().last_ok_sequence, None);
        // Once the mirror's digest is there, the two events go in one
        // batch, on the acceptor's one connection.
        let digest = forwarder.holder.digest;
        policy(pool, Some(digest)).await;
        assert_eq!(
            forwarder.run_once().await,
            Cycle::Forwarded {
                through: 2,
                events: 2,
                caught_up: true
            }
        );
        let report = acceptor.report().await;
        assert!(report.client_close_notify);
        assert_eq!(sequences(&report.data), [1, 2]);
        db.drop().await;
    }

    #[tokio::test]
    #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
    async fn a_confirmed_batch_advances_the_cursor_to_the_last_frame_sent() {
        let db = Db::create().await;
        let pool = db.pool();
        let fixture = Fixture::load();
        let acceptor = Acceptor::start(&fixture, "server_localhost", None, Behaviour::Clean).await;
        let mut forwarder = forwarder(pool, &fixture, acceptor.address, quick());
        policy(pool, Some(forwarder.holder.digest)).await;
        let mut events = Vec::new();
        for outcome in ["success", "a \"quoted\"\noutcome", "success"] {
            events.push(append(pool, outcome).await);
        }
        assert_eq!(
            forwarder.run_once().await,
            Cycle::Forwarded {
                through: 3,
                events: 3,
                caught_up: true
            }
        );
        let report = acceptor.report().await;
        let frames = frames_of(&report.data);
        let expected: Vec<String> = events
            .iter()
            .map(|event| {
                let frame = frame::frame(event).unwrap();
                let text = String::from_utf8(frame).unwrap();
                text.split_once(' ').unwrap().1.to_owned()
            })
            .collect();
        assert_eq!(frames, expected);
        let head: Vec<u8> = sqlx::query_scalar("SELECT head_hash FROM audit_chain_head")
            .fetch_one(pool)
            .await
            .unwrap();
        assert_eq!(head, events[2].hash);
        assert_eq!(
            cursor_row(pool).await,
            Row {
                acked_sequence: 3,
                acked_hash: Some(head),
                config_digest: Some(forwarder.holder.digest.to_vec()),
                lease_owner: Some(forwarder.holder.owner.clone()),
            }
        );
        let status = forwarder.status();
        assert_eq!(
            (
                status.last_ok_sequence,
                status.lag_events,
                status.lag_seconds,
                status.consecutive_failures
            ),
            (Some(3), Some(0), Some(0), 0)
        );
        // Nothing more: no connection is made.
        assert_eq!(forwarder.run_once().await, Cycle::CaughtUp);
        // The lease is released at a clean shutdown.
        forwarder.release().await;
        assert_eq!(cursor_row(pool).await.lease_owner, None);
        db.drop().await;
    }

    #[tokio::test]
    #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
    async fn another_digest_never_takes_the_lease() {
        let db = Db::create().await;
        let pool = db.pool();
        let fixture = Fixture::load();
        let mut forwarder = forwarder(pool, &fixture, "127.0.0.1:9".parse().unwrap(), quick());
        append(pool, "success").await;
        // The policy row holds another configuration's digest; the lease
        // is free and even expired: still not taken.
        policy(pool, Some([7; 32])).await;
        run(
            pool,
            "UPDATE audit_sink_cursor SET lease_owner = 'gone', \
             lease_expires_at = now() - interval '1 hour'",
        )
        .await;
        assert_eq!(forwarder.run_once().await, Cycle::DigestMismatch);
        assert_eq!(forwarder.run_once().await, Cycle::DigestMismatch);
        assert_eq!(cursor_row(pool).await.lease_owner.as_deref(), Some("gone"));
        assert_eq!(forwarder.status().consecutive_failures, 2);
        // The policy row matches, the cursor was advanced under another
        // digest: the sink changed, and with no mirror digest change after
        // the cursor to anchor a handover at, refused; no lease is taken.
        policy(pool, Some(forwarder.holder.digest)).await;
        let other = format!("\\x{}", "07".repeat(32));
        run(
            pool,
            &format!(
                "UPDATE audit_sink_cursor SET config_digest = '{other}', lease_owner = NULL, \
                 lease_expires_at = NULL"
            ),
        )
        .await;
        assert_eq!(forwarder.run_once().await, Cycle::SinkChanged);
        let row = cursor_row(pool).await;
        assert_eq!((row.acked_sequence, row.lease_owner), (0, None));
        assert_eq!(forwarder.status().consecutive_failures, 3);
        db.drop().await;
    }

    #[tokio::test]
    #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
    async fn a_held_lease_is_taken_only_after_it_expires() {
        let db = Db::create().await;
        let pool = db.pool();
        let fixture = Fixture::load();
        let address = "127.0.0.1:9".parse().unwrap();
        let mut first = forwarder(pool, &fixture, address, quick());
        let mut second = forwarder(pool, &fixture, address, quick());
        assert_eq!(first.holder.digest, second.holder.digest);
        policy(pool, Some(first.holder.digest)).await;
        assert_eq!(first.run_once().await, Cycle::CaughtUp);
        assert_eq!(second.run_once().await, Cycle::Busy);
        // A renewal by the holder.
        assert_eq!(first.run_once().await, Cycle::CaughtUp);
        assert_eq!(
            cursor_row(pool).await.lease_owner,
            Some(first.holder.owner.clone())
        );
        // A release by a forwarder that does not hold the lease changes
        // nothing.
        second.release().await;
        assert_eq!(
            cursor_row(pool).await.lease_owner,
            Some(first.holder.owner.clone())
        );
        run(
            pool,
            "UPDATE audit_sink_cursor SET lease_expires_at = now() - interval '1 second'",
        )
        .await;
        assert_eq!(second.run_once().await, Cycle::CaughtUp);
        assert_eq!(first.run_once().await, Cycle::Busy);
        assert_eq!(
            cursor_row(pool).await.lease_owner,
            Some(second.holder.owner.clone())
        );
        db.drop().await;
    }

    #[tokio::test]
    #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
    async fn the_advance_is_a_compare_and_set_under_the_lease() {
        let db = Db::create().await;
        let pool = db.pool();
        let fixture = Fixture::load();
        let forwarder = forwarder(pool, &fixture, "127.0.0.1:9".parse().unwrap(), quick());
        let holder = &forwarder.holder;
        policy(pool, Some(holder.digest)).await;
        let first = append(pool, "success").await;
        let second = append(pool, "success").await;
        // Without the lease.
        assert!(
            !cursor::advance(pool, holder, 0, 1, &first.hash, &[])
                .await
                .unwrap()
        );
        let Lease::Held(acked, bound) = cursor::acquire(pool, holder).await.unwrap() else {
            panic!("the lease is free");
        };
        assert_eq!(
            acked,
            Acked {
                sequence: 0,
                hash: None
            }
        );
        // The acquire returns the chain head of its own statement.
        assert_eq!(
            bound,
            Bound {
                sequence: 2,
                hash: Some(second.hash)
            }
        );
        // From a position the cursor is not at.
        assert!(
            !cursor::advance(pool, holder, 1, 2, &second.hash, &[])
                .await
                .unwrap()
        );
        // With an expired lease.
        run(
            pool,
            "UPDATE audit_sink_cursor SET lease_expires_at = now() - interval '1 second'",
        )
        .await;
        assert!(
            !cursor::advance(pool, holder, 0, 1, &first.hash, &[])
                .await
                .unwrap()
        );
        cursor::acquire(pool, holder).await.unwrap();
        // After the cursor was re-keyed under another digest while the
        // lease was held.
        run(
            pool,
            r"UPDATE audit_sink_cursor SET config_digest = '\x0707070707070707070707070707070707070707070707070707070707070707'",
        )
        .await;
        assert!(
            !cursor::advance(pool, holder, 0, 1, &first.hash, &[])
                .await
                .unwrap()
        );
        run(pool, "UPDATE audit_sink_cursor SET config_digest = NULL").await;
        // After the policy row's digest changed.
        policy(pool, Some([9; 32])).await;
        assert!(
            !cursor::advance(pool, holder, 0, 1, &first.hash, &[])
                .await
                .unwrap()
        );
        policy(pool, Some(holder.digest)).await;
        assert!(
            cursor::advance(pool, holder, 0, 1, &first.hash, &[])
                .await
                .unwrap()
        );
        let row = cursor_row(pool).await;
        assert_eq!(row.acked_sequence, 1);
        assert_eq!(row.acked_hash, Some(first.hash.to_vec()));
        assert_eq!(
            cursor::acquire(pool, holder).await.unwrap(),
            Lease::Held(
                Acked {
                    sequence: 1,
                    hash: Some(first.hash)
                },
                Bound {
                    sequence: 2,
                    hash: Some(second.hash)
                }
            )
        );
        // The monotonic trigger refuses a cursor past the head.
        let error = cursor::advance(pool, holder, 1, 3, &second.hash, &[])
            .await
            .unwrap_err();
        assert_eq!(error.sqlstate.as_deref(), Some("SK001"));
        assert!(cursor::release(pool, holder).await.unwrap());
        assert!(!cursor::release(pool, holder).await.unwrap());
        db.drop().await;
    }

    #[tokio::test]
    #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
    async fn an_unconfirmed_batch_leaves_the_cursor_and_is_sent_again() {
        let db = Db::create().await;
        let pool = db.pool();
        let fixture = Fixture::load();
        let behaviours = vec![
            Behaviour::CloseEarly,
            Behaviour::NeverReplyToClose,
            Behaviour::NoCloseNotify,
            Behaviour::ResetAfterClose,
            Behaviour::DataAfterClose,
            Behaviour::HalfOpen,
            Behaviour::DataAfterCloseNotify,
            Behaviour::WaitForFin,
            Behaviour::CloseInHandshake,
            Behaviour::Clean,
        ];
        let acceptors = Acceptors::start(&fixture, "server_localhost", behaviours).await;
        let mut forwarder = forwarder(pool, &fixture, acceptors.address, quick());
        policy(pool, Some(forwarder.holder.digest)).await;
        append(pool, "success").await;
        append(pool, "success").await;
        let steps = [
            StepKind::Drain,
            StepKind::PeerSilent,
            StepKind::Drain,
            StepKind::Drain,
            StepKind::Drain,
            StepKind::Drain,
            StepKind::Drain,
            StepKind::PeerSilent,
            StepKind::Handshake,
        ];
        // The first acquire stamped the forwarder's digest (D6d); the
        // position never moves.
        let stamped = Some(forwarder.holder.digest.to_vec());
        for (failures, step) in steps.into_iter().enumerate() {
            assert_eq!(forwarder.run_once().await, Cycle::Failed(step));
            let row = cursor_row(pool).await;
            assert_eq!((row.acked_sequence, &row.config_digest), (0, &stamped));
            let status = forwarder.status();
            assert_eq!(status.consecutive_failures as usize, failures + 1);
            assert_eq!(status.lag_events, Some(2));
        }
        assert_eq!(
            forwarder.run_once().await,
            Cycle::Forwarded {
                through: 2,
                events: 2,
                caught_up: true
            }
        );
        assert_eq!(forwarder.status().consecutive_failures, 0);
        let reports = acceptors.reports().await;
        // The sinks that read to our close_notify got the whole batch; the
        // last one confirmed it.
        for report in &reports[1..8] {
            assert!(report.client_close_notify);
            assert_eq!(sequences(&report.data), [1, 2]);
        }
        assert!(!reports[0].client_close_notify);
        assert_eq!(sequences(&reports[9].data), [1, 2]);
        assert!(reports[9].client_fin);
        assert_eq!(cursor_row(pool).await.acked_sequence, 2);
        db.drop().await;
    }

    #[tokio::test]
    #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
    async fn a_stalled_sink_times_out_within_the_batch_deadline() {
        let db = Db::create().await;
        let pool = db.pool();
        let fixture = Fixture::load();
        let acceptor = Acceptor::start(&fixture, "server_localhost", None, Behaviour::Stall).await;
        let settings = Settings {
            batch_total: Duration::from_secs(1),
            ..quick()
        };
        let mut forwarder = forwarder(pool, &fixture, acceptor.address, settings);
        policy(pool, Some(forwarder.holder.digest)).await;
        append(pool, "success").await;
        let started = std::time::Instant::now();
        assert_eq!(forwarder.run_once().await, Cycle::Failed(StepKind::Timeout));
        assert!(started.elapsed() < Duration::from_secs(5));
        assert_eq!(cursor_row(pool).await.acked_sequence, 0);
        db.drop().await;
    }

    #[tokio::test]
    #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
    async fn batches_are_bounded_by_events_and_by_bytes() {
        let db = Db::create().await;
        let pool = db.pool();
        let fixture = Fixture::load();
        let acceptors =
            Acceptors::start(&fixture, "server_localhost", vec![Behaviour::Clean; 5]).await;
        let settings = Settings {
            batch_events: 2,
            ..quick()
        };
        let mut forwarder = forwarder(pool, &fixture, acceptors.address, settings);
        policy(pool, Some(forwarder.holder.digest)).await;
        let mut events = Vec::new();
        for _ in 0..5 {
            events.push(append(pool, "success").await);
        }
        for (through, events, caught_up) in [(2, 2, false), (4, 2, false), (5, 1, true)] {
            assert_eq!(
                forwarder.run_once().await,
                Cycle::Forwarded {
                    through,
                    events,
                    caught_up
                }
            );
        }
        assert_eq!(forwarder.status().lag_events, Some(0));
        // One frame and a byte under two: one event per batch.
        let one = frame::frame(&events[0]).unwrap().len();
        forwarder.settings.batch_events = 500;
        forwarder.settings.batch_bytes = 2 * one - 1;
        append(pool, "success").await;
        append(pool, "success").await;
        for (through, caught_up) in [(6, false), (7, true)] {
            assert_eq!(
                forwarder.run_once().await,
                Cycle::Forwarded {
                    through,
                    events: 1,
                    caught_up
                }
            );
        }
        let reports = acceptors.reports().await;
        let sent: Vec<Vec<i64>> = reports.iter().map(|r| sequences(&r.data)).collect();
        assert_eq!(sent, [vec![1, 2], vec![3, 4], vec![5], vec![6], vec![7]]);
        db.drop().await;
    }

    #[tokio::test]
    #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
    async fn the_forwarder_stalls_before_an_event_it_cannot_frame() {
        let db = Db::create().await;
        let pool = db.pool();
        let fixture = Fixture::load();
        let acceptor = Acceptor::start(&fixture, "server_localhost", None, Behaviour::Clean).await;
        let mut forwarder = forwarder(pool, &fixture, acceptor.address, quick());
        policy(pool, Some(forwarder.holder.digest)).await;
        append(pool, "success").await;
        append(pool, "success").await;
        // Event 3 has an actor the writer could not have written.
        run(
            pool,
            r"BEGIN;
             INSERT INTO audit_event (id, tenant_id, sequence, prev_hash, timestamp, actor,
                 action, object_id, previous_revision, new_revision, outcome)
             SELECT 'aud_bad', NULL, h.sequence + 1, h.head_hash, now(), 'not-an-actor',
                 'tenant.create', 'ten_a', NULL, 1, 'success' FROM audit_chain_head h;
             UPDATE audit_chain_head SET sequence = sequence + 1,
                 head_hash = decode(repeat('ab', 32), 'hex');
             COMMIT",
        )
        .await;
        append(pool, "success").await;
        // The events before it go; then the forwarder stalls, and stays.
        assert_eq!(
            forwarder.run_once().await,
            Cycle::Forwarded {
                through: 2,
                events: 2,
                caught_up: false
            }
        );
        for failures in 1..=2 {
            assert_eq!(
                forwarder.run_once().await,
                Cycle::Stalled {
                    sequence: 3,
                    reason: FrameError::Unencodable
                }
            );
            assert_eq!(forwarder.status().consecutive_failures, failures);
        }
        assert_eq!(cursor_row(pool).await.acked_sequence, 2);
        assert_eq!(sequences(&acceptor.report().await.data), [1, 2]);
        db.drop().await;
    }

    #[tokio::test]
    #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
    async fn an_event_over_8_kib_is_never_truncated() {
        let db = Db::create().await;
        let pool = db.pool();
        let fixture = Fixture::load();
        let acceptor = Acceptor::start(&fixture, "server_localhost", None, Behaviour::Clean).await;
        let mut forwarder = forwarder(pool, &fixture, acceptor.address, quick());
        policy(pool, Some(forwarder.holder.digest)).await;
        // An event before the oversized one and one after it.
        let first = append(pool, "success").await;
        append(pool, &"x".repeat(9000)).await;
        append(pool, "success").await;
        // The event before it is sent and confirmed, and nothing past it.
        assert_eq!(
            forwarder.run_once().await,
            Cycle::Forwarded {
                through: 1,
                events: 1,
                caught_up: false
            }
        );
        assert_eq!(sequences(&acceptor.report().await.data), [1]);
        for _ in 0..2 {
            assert_eq!(
                forwarder.run_once().await,
                Cycle::Stalled {
                    sequence: 2,
                    reason: FrameError::TooLarge
                }
            );
            let row = cursor_row(pool).await;
            assert_eq!(row.acked_sequence, 1);
            assert_eq!(row.acked_hash, Some(first.hash.to_vec()));
        }
        db.drop().await;
    }

    #[tokio::test(flavor = "current_thread")]
    #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
    async fn a_cursor_that_does_not_link_alerts_and_forwarding_goes_on() {
        // Every line of this crate on this thread, none of sqlx's (its
        // statements are the test's own).
        let capture = Capture::start();

        let db = Db::create().await;
        let pool = db.pool();
        let fixture = Fixture::load();
        let acceptors = Acceptors::start(
            &fixture,
            "server_localhost",
            vec![Behaviour::NeverReplyToClose, Behaviour::Clean],
        )
        .await;
        let mut forwarder = forwarder(pool, &fixture, acceptors.address, quick());
        policy(pool, Some(forwarder.holder.digest)).await;
        append(pool, "secret-outcome-1").await;
        append(pool, "secret-outcome-2").await;
        // An edited cursor: at 1, with a hash that is not event 1's.
        run(
            pool,
            "UPDATE audit_sink_cursor SET acked_sequence = 1, \
             acked_hash = decode(repeat('aa', 32), 'hex')",
        )
        .await;
        assert_eq!(
            forwarder.run_once().await,
            Cycle::Failed(StepKind::PeerSilent)
        );
        assert_eq!(
            forwarder.run_once().await,
            Cycle::Forwarded {
                through: 2,
                events: 1,
                caught_up: true
            }
        );
        let reports = acceptors.reports().await;
        assert_eq!(sequences(&reports[1].data), [2]);

        let logs = capture.logs();
        assert_eq!(logs.matches("audit_sink.cursor_link_mismatch").count(), 2);
        assert!(
            logs.contains("alert=\"audit_sink.delivery_failed\" step=\"peer_silent\""),
            "{logs}"
        );
        assert!(logs.contains("lag_events=1"), "{logs}");
        assert!(logs.contains("consecutive_failures=1"), "{logs}");
        // The outage line carries the chain head.
        let head: Vec<u8> = sqlx::query_scalar("SELECT head_hash FROM audit_chain_head")
            .fetch_one(pool)
            .await
            .unwrap();
        assert!(
            logs.contains(&format!("head_sequence=2 head_hash=\"{}\"", hex(&head))),
            "{logs}"
        );
        // No endpoint, name or event content in any line.
        for needle in [
            "secret-outcome",
            "127.0.0.1",
            "localhost",
            &fixture.sentinel(),
        ] {
            assert!(!logs.contains(needle), "{needle}: {logs}");
        }
        db.drop().await;
    }

    #[tokio::test(flavor = "current_thread")]
    #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
    async fn standing_conditions_are_logged_once_a_minute() {
        let capture = Capture::start();

        let db = Db::create().await;
        let pool = db.pool();
        let fixture = Fixture::load();
        let mut forwarder = forwarder(pool, &fixture, "127.0.0.1:9".parse().unwrap(), quick());
        for _ in 0..3 {
            assert_eq!(forwarder.run_once().await, Cycle::NotMirrored);
        }
        policy(pool, Some([3; 32])).await;
        for _ in 0..3 {
            assert_eq!(forwarder.run_once().await, Cycle::DigestMismatch);
        }
        let logs = capture.logs();
        assert_eq!(logs.matches("audit_sink.not_mirrored").count(), 1, "{logs}");
        assert_eq!(
            logs.matches("audit_sink.digest_mismatch").count(),
            1,
            "{logs}"
        );
        // A minute later, again.
        forwarder.settings.repeat = Duration::ZERO;
        assert_eq!(forwarder.run_once().await, Cycle::DigestMismatch);
        let logs = capture.logs();
        assert_eq!(
            logs.matches("audit_sink.digest_mismatch").count(),
            2,
            "{logs}"
        );
        db.drop().await;
    }

    /// The chain head is logged at the first failed batch of an outage and
    /// again once `repeat` has passed during it (which restarts the
    /// clock), not at every failure; a confirmed batch ends the outage,
    /// and the next failure logs it again.
    #[tokio::test(flavor = "current_thread")]
    #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
    async fn the_outage_head_is_logged_at_the_first_failure_and_once_a_minute() {
        let capture = Capture::start();
        let db = Db::create().await;
        let pool = db.pool();
        let fixture = Fixture::load();
        let mut behaviours = vec![Behaviour::CloseEarly; 4];
        behaviours.extend([Behaviour::Clean, Behaviour::CloseEarly]);
        let acceptors = Acceptors::start(&fixture, "server_localhost", behaviours).await;
        let mut forwarder = forwarder(pool, &fixture, acceptors.address, quick());
        policy(pool, Some(forwarder.holder.digest)).await;
        append(pool, "success").await;
        let heads = |logs: &str| logs.matches("alert=\"audit_sink.outage_head\"").count();
        for _ in 0..3 {
            assert_eq!(forwarder.run_once().await, Cycle::Failed(StepKind::Drain));
        }
        let logs = capture.logs();
        assert_eq!(logs.matches("audit_sink.delivery_failed").count(), 3);
        assert_eq!(heads(&logs), 1, "{logs}");
        assert!(logs.contains("head_sequence=1 "), "{logs}");
        // A minute later, during the same outage, again, and the repeat
        // restarts the clock.
        let first = forwarder.outage_logged.expect("an outage");
        forwarder.settings.repeat = Duration::ZERO;
        assert_eq!(forwarder.run_once().await, Cycle::Failed(StepKind::Drain));
        assert_eq!(heads(&capture.logs()), 2);
        assert!(forwarder.outage_logged.expect("an outage") > first);
        // A confirmed batch ends the outage; the next failure starts one.
        forwarder.settings.repeat = ALERT_REPEAT;
        assert_eq!(
            forwarder.run_once().await,
            Cycle::Forwarded {
                through: 1,
                events: 1,
                caught_up: true
            }
        );
        append(pool, "success").await;
        assert_eq!(forwarder.run_once().await, Cycle::Failed(StepKind::Drain));
        let logs = capture.logs();
        assert_eq!(heads(&logs), 3, "{logs}");
        assert!(logs.contains("head_sequence=2 "), "{logs}");
        db.drop().await;
    }

    #[tokio::test]
    #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
    async fn the_runtime_role_holds_what_the_forwarder_needs() {
        let mut db = Db::create().await;
        let fixture = Fixture::load();
        let role = db.create_role().await;
        persistence::apply_runtime_privileges(db.pool(), &role)
            .await
            .unwrap();
        let runtime = PgPoolOptions::new()
            .max_connections(2)
            .connect_with(db.options(Some(&role)))
            .await
            .unwrap();
        let current: String = sqlx::query_scalar("SELECT current_user::text")
            .fetch_one(&runtime)
            .await
            .unwrap();
        assert_eq!(current, role);
        policy(db.pool(), None).await;
        let acceptor = Acceptor::start(&fixture, "server_localhost", None, Behaviour::Clean).await;
        let mut forwarder = forwarder(&runtime, &fixture, acceptor.address, quick());
        policy(db.pool(), Some(forwarder.holder.digest)).await;
        append(db.pool(), "success").await;
        super::delivery_tests::insert(db.pool(), "a", 1, "'https://api.example'").await;
        // The sealer and the delivery mark run under the role too.
        super::delivery_tests::seal(&runtime).await;
        assert_eq!(
            forwarder.run_once().await,
            Cycle::Forwarded {
                through: 2,
                events: 2,
                caught_up: true
            }
        );
        assert_eq!(super::delivery_tests::delivered(db.pool()).await, ["a1"]);
        forwarder.release().await;
        assert_eq!(cursor_row(db.pool()).await.lease_owner, None);
        // No INSERT or DELETE: the privilege refuses before any trigger.
        for sql in [
            "INSERT INTO audit_sink_cursor (acked_sequence, updated_at, one) VALUES (0, now(), true)",
            "DELETE FROM audit_sink_cursor",
            "TRUNCATE audit_sink_cursor",
        ] {
            let error = sqlx::raw_sql(AssertSqlSafe(sql.to_owned()))
                .execute(&runtime)
                .await
                .unwrap_err();
            let code = error.as_database_error().and_then(|e| e.code());
            assert_eq!(code.as_deref(), Some("42501"), "{sql}");
        }
        runtime.close().await;
        db.drop().await;
    }

    #[tokio::test]
    #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
    async fn run_forwards_and_releases_the_lease_at_shutdown() {
        let db = Db::create().await;
        let pool = db.pool();
        let fixture = Fixture::load();
        let acceptor = Acceptor::start(&fixture, "server_localhost", None, Behaviour::Clean).await;
        let forwarder = forwarder(pool, &fixture, acceptor.address, quick());
        let mut status = forwarder.subscribe();
        policy(pool, Some(forwarder.holder.digest)).await;
        append(pool, "success").await;
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(forwarder.run(async {
            let _ = stopped.await;
        }));
        tokio::time::timeout(
            Duration::from_secs(10),
            status.wait_for(|status| status.last_ok_sequence == Some(1)),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(sequences(&acceptor.report().await.data), [1]);
        assert!(cursor_row(pool).await.lease_owner.is_some());
        stop.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(cursor_row(pool).await.lease_owner, None);
        db.drop().await;
    }

    /// A release that cannot finish (another session holds the cursor
    /// row) does not hold up shutdown: `run` gives up after its bound and
    /// the lease expires on its own.
    #[tokio::test]
    #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
    async fn a_stalled_release_does_not_hold_up_shutdown() {
        let db = Db::create().await;
        let pool = db.pool();
        let fixture = Fixture::load();
        let settings = Settings {
            // Longer than the release's bound: the lock wait would outlast it.
            timeouts: Timeouts {
                statement: Duration::from_secs(30),
                idle: Duration::from_secs(30),
            },
            release: Duration::from_secs(2),
            ..quick()
        };
        let mut forwarder = forwarder(pool, &fixture, "127.0.0.1:9".parse().unwrap(), settings);
        policy(pool, Some(forwarder.holder.digest)).await;
        assert_eq!(forwarder.run_once().await, Cycle::CaughtUp);
        let owner = forwarder.holder.owner.clone();
        let mut locker = PgConnection::connect_with(&db.options(None)).await.unwrap();
        sqlx::raw_sql("BEGIN; SELECT one FROM audit_sink_cursor FOR UPDATE")
            .execute(&mut locker)
            .await
            .unwrap();
        let started = Instant::now();
        tokio::time::timeout(Duration::from_secs(5), forwarder.run(async {}))
            .await
            .expect("shutdown returns within the release's bound");
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_secs(2) && elapsed < Duration::from_secs(5),
            "{elapsed:?}"
        );
        locker.close().await.unwrap();
        // Not released: the lease expires on its own.
        assert_eq!(cursor_row(pool).await.lease_owner, Some(owner));
        db.drop().await;
    }

    /// The read stops at the head the acquire returned: an event appended
    /// after the acquire waits for the next cycle.
    #[tokio::test]
    #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
    async fn the_read_stops_at_the_bound_of_the_acquire() {
        let db = Db::create().await;
        let pool = db.pool();
        let fixture = Fixture::load();
        let forwarder = forwarder(pool, &fixture, "127.0.0.1:9".parse().unwrap(), quick());
        policy(pool, Some(forwarder.holder.digest)).await;
        append(pool, "success").await;
        append(pool, "success").await;
        let Lease::Held(acked, bound) = cursor::acquire(pool, &forwarder.holder).await.unwrap()
        else {
            panic!("the lease is free");
        };
        assert_eq!(bound.sequence, 2);
        append(pool, "success").await;
        let page = forwarder.read(acked, bound.sequence).await.unwrap();
        let read: Vec<i64> = page
            .events
            .iter()
            .map(|event| event.as_ref().unwrap().sequence)
            .collect();
        assert_eq!(read, [1, 2]);
        let page = forwarder.read(acked, 3).await.unwrap();
        assert_eq!((page.events.len(), page.oversized), (3, None));
        db.drop().await;
    }

    /// The read measures each row in SQL before it fetches it: a row
    /// whose text and hash columns alone exceed the frame limit is not
    /// fetched, and the read ends before it; a row under that bound whose
    /// frame is still too large is fetched and stalls at the frame check.
    #[tokio::test]
    #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
    async fn a_row_over_the_frame_limit_is_not_fetched() {
        let db = Db::create().await;
        let pool = db.pool();
        let fixture = Fixture::load();
        let mut forwarder = forwarder(pool, &fixture, "127.0.0.1:9".parse().unwrap(), quick());
        policy(pool, Some(forwarder.holder.digest)).await;
        append(pool, "success").await;
        append(pool, &"x".repeat(frame::MAX_FRAME + 1)).await;
        append(pool, "success").await;
        let Lease::Held(acked, bound) = cursor::acquire(pool, &forwarder.holder).await.unwrap()
        else {
            panic!("the lease is free");
        };
        let page = forwarder.read(acked, bound.sequence).await.unwrap();
        let read: Vec<i64> = page
            .events
            .iter()
            .map(|event| event.as_ref().unwrap().sequence)
            .collect();
        assert_eq!((read, page.oversized), (vec![1], Some(2)));
        // Only the oversized row first: nothing fetched, and the cycle
        // stalls, not caught up.
        forwarder.settings.batch_events = 1;
        let after_first = Acked {
            sequence: 1,
            hash: page.events[0].as_ref().unwrap().hash.into(),
        };
        let page = forwarder.read(after_first, bound.sequence).await.unwrap();
        assert_eq!((page.events.len(), page.oversized), (0, Some(2)));
        // The bound looks only at the batch: an oversized row past it is
        // not reported.
        let page = forwarder.read(acked, bound.sequence).await.unwrap();
        assert_eq!((page.events.len(), page.oversized), (1, None));
        db.drop().await;
    }

    /// A row under the SQL bound whose frame is over the limit (its
    /// content grows when escaped) is fetched and stalls at the frame
    /// check, as `frame_too_large`.
    #[tokio::test]
    #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
    async fn a_row_under_the_sql_bound_whose_frame_is_too_large_still_stalls() {
        let db = Db::create().await;
        let pool = db.pool();
        let fixture = Fixture::load();
        let mut forwarder = forwarder(pool, &fixture, "127.0.0.1:9".parse().unwrap(), quick());
        policy(pool, Some(forwarder.holder.digest)).await;
        // Each control character is six bytes in the JSON (\u0001).
        append(pool, &"\u{1}".repeat(2000)).await;
        let Lease::Held(acked, bound) = cursor::acquire(pool, &forwarder.holder).await.unwrap()
        else {
            panic!("the lease is free");
        };
        let page = forwarder.read(acked, bound.sequence).await.unwrap();
        assert_eq!((page.events.len(), page.oversized), (1, None));
        assert_eq!(
            forwarder.run_once().await,
            Cycle::Stalled {
                sequence: 1,
                reason: FrameError::TooLarge
            }
        );
        db.drop().await;
    }

    /// A whole cycle reads no further than the head its acquire saw. The
    /// head is rewound below a committed event (its guard trigger
    /// disabled for the rewind, as the database owner may): a cycle that
    /// read past the bound would send event 3 and fail to advance past
    /// the head.
    #[tokio::test]
    #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
    async fn a_cycle_sends_no_event_past_the_head_its_acquire_saw() {
        let db = Db::create().await;
        let pool = db.pool();
        let fixture = Fixture::load();
        let acceptor = Acceptor::start(&fixture, "server_localhost", None, Behaviour::Clean).await;
        let mut forwarder = forwarder(pool, &fixture, acceptor.address, quick());
        policy(pool, Some(forwarder.holder.digest)).await;
        append(pool, "success").await;
        let second = append(pool, "success").await;
        append(pool, "success").await;
        let rewind = format!(
            "BEGIN; \
             ALTER TABLE audit_chain_head DISABLE TRIGGER audit_chain_head_advance; \
             UPDATE audit_chain_head SET sequence = 2, head_hash = '\\x{}'; \
             ALTER TABLE audit_chain_head ENABLE ALWAYS TRIGGER audit_chain_head_advance; \
             COMMIT",
            hex(&second.hash)
        );
        run(pool, &rewind).await;
        assert_eq!(
            forwarder.run_once().await,
            Cycle::Forwarded {
                through: 2,
                events: 2,
                caught_up: true
            }
        );
        assert_eq!(sequences(&acceptor.report().await.data), [1, 2]);
        assert_eq!(forwarder.status().lag_events, Some(0));
        db.drop().await;
    }

    // The server's task (D6c): validation, then forwarding.

    /// A sink that fails its validation forwards nothing, even with the
    /// policy row's digest in place: the task alerts, counts the failure,
    /// and validates again after the backoff (1 second after the first
    /// failure); once a validation passes, the status says so, the count
    /// is reset, and the events go. The stop signal then releases the
    /// lease.
    #[tokio::test(flavor = "current_thread")]
    #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
    async fn the_task_validates_again_after_a_failure_and_then_forwards() {
        let capture = Capture::start();
        let db = Db::create().await;
        let pool = db.pool();
        let fixture = Fixture::load();
        let acceptors = Acceptors::start(
            &fixture,
            "server_localhost",
            vec![
                Behaviour::CloseInHandshake,
                Behaviour::Clean,
                Behaviour::Clean,
            ],
        )
        .await;
        let forwarder = unvalidated(pool, &fixture, acceptors.address, quick());
        policy(pool, Some(forwarder.holder.digest)).await;
        append(pool, "success").await;
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let task = SinkTask::start(forwarder, async {
            let _ = stopped.await;
        });
        let mut status = task.status();
        assert!(!status.borrow().validated);
        let failed = tokio::time::timeout(
            Duration::from_secs(10),
            status.wait_for(|status| status.consecutive_failures == 1),
        )
        .await
        .unwrap()
        .unwrap()
        .clone();
        let failed_at = Instant::now();
        assert!(failed.configured && !failed.validated, "{failed:?}");
        // Within the backoff: nothing acquired, nothing sent.
        let row = cursor_row(pool).await;
        assert_eq!((row.acked_sequence, row.lease_owner), (0, None));
        let logs = capture.logs();
        assert!(
            logs.contains(
                "alert=\"audit_sink.validate_failed\" step=\"handshake\" consecutive_failures=1"
            ),
            "{logs}"
        );
        // The next validation waits for the backoff after one failure,
        // exactly 1 second (`backoff(1, ..)` is its minimum): the second
        // validation, against a clean sink, passes within milliseconds of
        // its start.
        let validated = tokio::time::timeout(
            Duration::from_secs(10),
            status.wait_for(|status| status.validated),
        )
        .await
        .unwrap()
        .unwrap()
        .clone();
        let waited = failed_at.elapsed();
        assert!(
            waited >= Duration::from_millis(900) && waited < Duration::from_secs(5),
            "{waited:?}: {validated:?}"
        );
        let forwarded = tokio::time::timeout(
            Duration::from_secs(10),
            status.wait_for(|status| status.last_ok_sequence == Some(1)),
        )
        .await
        .unwrap()
        .unwrap()
        .clone();
        assert!(forwarded.validated, "{forwarded:?}");
        assert_eq!(forwarded.consecutive_failures, 0);
        assert!(cursor_row(pool).await.lease_owner.is_some());
        stop.send(()).unwrap();
        let started = Instant::now();
        task.wait().await;
        assert!(started.elapsed() < Duration::from_secs(5));
        assert_eq!(cursor_row(pool).await.lease_owner, None);
        let reports = acceptors.reports().await;
        // The validation sends nothing; the batch, event 1.
        assert!(reports[1].data.is_empty() && reports[1].client_close_notify);
        assert_eq!(sequences(&reports[2].data), [1]);
        let logs = capture.logs();
        assert_eq!(logs.matches("audit_sink.validate_failed").count(), 1);
        assert!(logs.contains("audit sink validated; forwarding"), "{logs}");
        for needle in ["127.0.0.1", "localhost", &fixture.sentinel()] {
            assert!(!logs.contains(needle), "{needle}: {logs}");
        }
        db.drop().await;
    }

    /// The heartbeat frames of `data`: each one's JSON.
    fn heartbeats(data: &[u8]) -> Vec<String> {
        frames_of(data)
            .iter()
            .filter_map(|frame| frame.split_once(" - skyoauth - heartbeat - "))
            .map(|(_, json)| json.to_owned())
            .collect()
    }

    /// D6d: a due heartbeat goes after the batch's frames on the same
    /// connection, or alone when nothing is sent; never at start; a failed
    /// one is a failed delivery; none moves the cursor.
    #[tokio::test]
    #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
    async fn a_due_heartbeat_follows_the_frames_or_goes_alone() {
        let db = Db::create().await;
        let pool = db.pool();
        let fixture = Fixture::load();
        let behaviours = vec![
            Behaviour::Clean,
            Behaviour::Clean,
            Behaviour::CloseEarly,
            Behaviour::Clean,
            Behaviour::CloseEarly,
        ];
        let acceptors = Acceptors::start(&fixture, "server_localhost", behaviours).await;
        let mut forwarder = forwarder(pool, &fixture, acceptors.address, quick());
        policy(pool, Some(forwarder.holder.digest)).await;
        let first = append(pool, "success").await;
        // Not at start: the first is due a full interval on.
        assert!(forwarder.next_heartbeat > Instant::now() + Duration::from_secs(50));
        let one = Cycle::Forwarded {
            through: 1,
            events: 1,
            caught_up: true,
        };
        assert_eq!(forwarder.run_once().await, one);
        // Due with nothing to send: alone, and the next is a full interval
        // on.
        forwarder.next_heartbeat = Instant::now();
        assert_eq!(forwarder.run_once().await, Cycle::CaughtUp);
        assert!(forwarder.next_heartbeat > Instant::now() + Duration::from_secs(50));
        // Not due: no connection.
        assert_eq!(forwarder.run_once().await, Cycle::CaughtUp);
        // Due with an event, and the sink fails: a failed delivery, with
        // its backoff; the cursor stays.
        let second = append(pool, "success").await;
        forwarder.next_heartbeat = Instant::now();
        assert_eq!(forwarder.run_once().await, Cycle::Failed(StepKind::Drain));
        assert_eq!(forwarder.status().consecutive_failures, 1);
        assert_eq!(cursor_row(pool).await.acked_sequence, 1);
        // Still due: after the batch's frames; `events` counts the events.
        let two = Cycle::Forwarded {
            through: 2,
            events: 1,
            caught_up: true,
        };
        assert_eq!(forwarder.run_once().await, two);
        assert!(forwarder.next_heartbeat > Instant::now() + Duration::from_secs(50));
        // A heartbeat alone that fails is a failed delivery too.
        forwarder.next_heartbeat = Instant::now();
        assert_eq!(forwarder.run_once().await, Cycle::Failed(StepKind::Drain));
        assert_eq!(forwarder.status().consecutive_failures, 1);
        assert_eq!(cursor_row(pool).await.acked_sequence, 2);
        let reports = acceptors.reports().await;
        assert_eq!(sequences(&reports[0].data), [1]);
        let beat = |event: &AuditEvent| {
            format!(
                "{{\"head_hash\":\"{}\",\"head_sequence\":{}}}",
                hex(&event.hash),
                event.sequence
            )
        };
        assert_eq!(frames_of(&reports[1].data).len(), 1);
        assert_eq!(heartbeats(&reports[1].data), [beat(&first)]);
        let frames = frames_of(&reports[3].data);
        assert_eq!(frames.len(), 2);
        assert!(frames[0].contains(" - audit - "), "{frames:?}");
        assert_eq!(heartbeats(&reports[3].data), [beat(&second)]);
        db.drop().await;
    }

    /// D6d: [`Forwarder::run`] sends the first heartbeat a full interval
    /// after it starts, however long before that the forwarder was built,
    /// and the next one a full interval after the one before.
    #[tokio::test(flavor = "current_thread")]
    #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
    async fn run_sends_each_heartbeat_a_full_interval_on() {
        let interval = Duration::from_secs(1);
        let db = Db::create().await;
        let pool = db.pool();
        let fixture = Fixture::load();
        let behaviours = vec![Behaviour::Clean, Behaviour::Clean];
        let acceptors = Acceptors::start(&fixture, "server_localhost", behaviours).await;
        let settings = Settings {
            heartbeat: interval,
            poll: Duration::from_millis(20),
            ..quick()
        };
        let forwarder = forwarder(pool, &fixture, acceptors.address, settings);
        policy(pool, Some(forwarder.holder.digest)).await;
        // Past the time the constructor set: only `run` setting it again
        // keeps a heartbeat from going at start.
        sleep(interval + Duration::from_millis(200)).await;
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let started = Instant::now();
        let task = tokio::spawn(forwarder.run(async {
            let _ = stopped.await;
        }));
        // The chain is empty, so each connection carries a heartbeat alone.
        let reports = acceptors.reports().await;
        let elapsed = started.elapsed();
        stop.send(()).unwrap();
        task.await.unwrap();
        assert!(elapsed >= 2 * interval, "{elapsed:?}");
        for report in &reports {
            assert_eq!(frames_of(&report.data).len(), 1);
            assert_eq!(heartbeats(&report.data).len(), 1);
        }
        db.drop().await;
    }

    /// D6d: a stall is alerted even while the due heartbeat cannot be
    /// delivered.
    #[tokio::test(flavor = "current_thread")]
    #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
    async fn a_stall_is_alerted_while_the_heartbeat_fails() {
        let capture = Capture::start();
        let db = Db::create().await;
        let pool = db.pool();
        let fixture = Fixture::load();
        let acceptor =
            Acceptor::start(&fixture, "server_localhost", None, Behaviour::CloseEarly).await;
        let mut forwarder = forwarder(pool, &fixture, acceptor.address, quick());
        policy(pool, Some(forwarder.holder.digest)).await;
        append(pool, &"x".repeat(9000)).await;
        forwarder.next_heartbeat = Instant::now();
        assert_eq!(forwarder.run_once().await, Cycle::Failed(StepKind::Drain));
        let logs = capture.logs();
        assert!(logs.contains("audit_sink.stalled"), "{logs}");
        db.drop().await;
    }

    /// [`quick`], with the idle poll and the backoff in tenths of a second,
    /// so a test sees many loops.
    fn fast() -> Settings {
        Settings {
            poll: Duration::from_millis(100),
            backoff_min: Duration::from_millis(100),
            backoff_max: Duration::from_millis(400),
            ..quick()
        }
    }

    /// Whether the policy row holds a validation time.
    async fn validated(pool: &PgPool) -> bool {
        sqlx::query_scalar(
            "SELECT audit_sink_validated_at IS NOT NULL FROM instance_security_policy",
        )
        .fetch_one(pool)
        .await
        .unwrap()
    }

    /// Polls `check` until it holds, for at most 15 seconds.
    async fn until<F: Future<Output = bool>>(mut check: impl FnMut() -> F) {
        tokio::time::timeout(Duration::from_secs(15), async {
            while !check().await {
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("not within 15 seconds");
    }

    /// The `record_validation` failures in `logs`.
    fn record_failures(logs: &str) -> usize {
        logs.lines()
            .filter(|line| {
                line.contains("alert=\"audit_sink.store_failed\"")
                    && line.contains("step=\"record_validation\"")
            })
            .count()
    }

    /// A pass whose record fails is kept and written again after a
    /// backoff, until it is written: here the first two writes fail, the
    /// third writes the time, and no write follows while the forwarder
    /// runs on. Each failure alerts; forwarding is not held up.
    #[tokio::test(flavor = "current_thread")]
    #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
    async fn a_passed_validation_whose_record_fails_is_written_again() {
        let capture = Capture::start();
        let db = Db::create().await;
        let pool = db.pool();
        let fixture = Fixture::load();
        let acceptors =
            Acceptors::start(&fixture, "server_localhost", vec![Behaviour::Clean]).await;
        let forwarder = unvalidated(pool, &fixture, acceptors.address, fast())
            .recording(MirroredDigest::Changed);
        let faults = forwarder.record_faults.clone();
        faults.fail_next(2);
        policy(pool, Some(forwarder.holder.digest)).await;
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let task = SinkTask::start(forwarder, async {
            let _ = stopped.await;
        });
        let mut status = task.status();
        tokio::time::timeout(
            Duration::from_secs(10),
            status.wait_for(|status| status.validated),
        )
        .await
        .unwrap()
        .unwrap();
        until(|| validated(pool)).await;
        assert_eq!(faults.attempts(), 3);
        // Each write again waits for the backoff (at least its minimum,
        // 100 ms here), not for the next loop.
        let gaps = faults.gaps();
        assert!(
            gaps.iter().all(|gap| *gap >= Duration::from_millis(100)),
            "{gaps:?}"
        );
        // The forwarder runs on (polls every 100 ms); nothing is written
        // again.
        sleep(Duration::from_secs(1)).await;
        assert_eq!(faults.attempts(), 3);
        stop.send(()).unwrap();
        task.wait().await;
        let logs = capture.logs();
        assert_eq!(record_failures(&logs), 2, "{logs}");
        assert_eq!(
            logs.matches("the validation time is recorded in the policy row")
                .count(),
            1,
            "{logs}"
        );
        assert!(logs.contains("audit sink validated; forwarding"), "{logs}");
        db.drop().await;
    }

    /// The clear of a stored time after the first failed validation of an
    /// unchanged digest is kept and written again when its write fails,
    /// while the validation keeps failing: the time is cleared once, and
    /// the later failures write nothing.
    #[tokio::test(flavor = "current_thread")]
    #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
    async fn a_failed_validation_whose_clear_fails_is_cleared_again() {
        let capture = Capture::start();
        let db = Db::create().await;
        let pool = db.pool();
        let fixture = Fixture::load();
        // Nothing listens there: every validation fails at the connect.
        let forwarder = unvalidated(pool, &fixture, "127.0.0.1:9".parse().unwrap(), fast())
            .recording(MirroredDigest::Unchanged);
        let faults = forwarder.record_faults.clone();
        faults.fail_next(1);
        policy(pool, Some(forwarder.holder.digest)).await;
        run(
            pool,
            "UPDATE instance_security_policy \
             SET audit_sink_validated_at = now() - interval '1 minute'",
        )
        .await;
        assert!(validated(pool).await);
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let task = SinkTask::start(forwarder, async {
            let _ = stopped.await;
        });
        until(|| async { !validated(pool).await }).await;
        assert_eq!(faults.attempts(), 2);
        let mut status = task.status();
        tokio::time::timeout(
            Duration::from_secs(10),
            status.wait_for(|status| status.consecutive_failures >= 4),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(faults.attempts(), 2);
        stop.send(()).unwrap();
        task.wait().await;
        let logs = capture.logs();
        assert_eq!(record_failures(&logs), 1, "{logs}");
        assert_eq!(
            logs.matches("alert=\"audit_sink.validation_cleared\"")
                .count(),
            1,
            "{logs}"
        );
        db.drop().await;
    }

    /// A kept result stops being written again once the row holds another
    /// digest: the write after the failed one finds another digest, writes
    /// nothing, and no write follows.
    #[tokio::test(flavor = "current_thread")]
    #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
    async fn a_kept_result_is_dropped_when_the_row_holds_another_digest() {
        let capture = Capture::start();
        let db = Db::create().await;
        let pool = db.pool();
        let fixture = Fixture::load();
        let acceptors =
            Acceptors::start(&fixture, "server_localhost", vec![Behaviour::Clean]).await;
        let forwarder = unvalidated(pool, &fixture, acceptors.address, fast())
            .recording(MirroredDigest::Changed);
        let faults = forwarder.record_faults.clone();
        faults.fail_next(1);
        policy(pool, Some([0x77; 32])).await;
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let task = SinkTask::start(forwarder, async {
            let _ = stopped.await;
        });
        until(|| async { faults.attempts() == 2 }).await;
        sleep(Duration::from_secs(1)).await;
        assert_eq!(faults.attempts(), 2);
        assert!(!validated(pool).await);
        stop.send(()).unwrap();
        task.wait().await;
        let logs = capture.logs();
        assert_eq!(record_failures(&logs), 1, "{logs}");
        assert!(logs.contains("audit_sink.digest_mismatch"), "{logs}");
        db.drop().await;
    }

    /// A stop signal while a validation waits on a sink that never
    /// answers ends the task at once, well before the validation's own
    /// deadline, with no lease to release.
    #[tokio::test]
    async fn a_stop_during_the_validation_ends_the_task_at_once() {
        let fixture = Fixture::load();
        let acceptor = Acceptor::start(&fixture, "server_localhost", None, Behaviour::Stall).await;
        let pool = PgPool::connect_lazy("postgres://localhost/unused").unwrap();
        let forwarder = unvalidated(&pool, &fixture, acceptor.address, quick());
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let task = SinkTask::start(forwarder, async {
            let _ = stopped.await;
        });
        let status = task.status();
        tokio::time::sleep(Duration::from_millis(200)).await;
        stop.send(()).unwrap();
        let started = Instant::now();
        tokio::time::timeout(
            Duration::from_secs(2),
            task.wait_within(Duration::from_secs(4)),
        )
        .await
        .expect("the task ends at once");
        assert!(started.elapsed() < Duration::from_secs(1));
        let status = status.borrow().clone();
        assert!(status.configured && !status.validated, "{status:?}");
        assert_eq!(status.consecutive_failures, 0);
    }

    /// A stop signal while `run` writes a kept result again (a retry: one
    /// write of it failed already) ends `run` at once, well before the
    /// write's own bound, and no write follows. The database here accepts
    /// connections and never answers, so the retry's write waits for the
    /// pool's acquire timeout (60 seconds), and the forwarder's backoff is
    /// as long; only the release at shutdown is bounded short.
    #[tokio::test]
    async fn a_stop_during_a_retried_record_write_ends_run_at_once() {
        let fixture = Fixture::load();
        let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let pool = PgPoolOptions::new()
            .acquire_timeout(Duration::from_secs(60))
            .connect_lazy(&format!(
                "postgres://skyoauth@{}/unused",
                silent.local_addr().unwrap()
            ))
            .unwrap();
        let settings = Settings {
            backoff_min: Duration::from_secs(60),
            release: Duration::from_millis(200),
            ..quick()
        };
        let mut forwarder = forwarder(&pool, &fixture, "127.0.0.1:9".parse().unwrap(), settings)
            .recording(MirroredDigest::Changed);
        forwarder.kept = Some(Kept {
            validation: Validation::Passed(SystemTime::now()),
            failures: 1,
            due: Instant::now(),
        });
        let faults = forwarder.record_faults.clone();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let run = tokio::spawn(forwarder.run(async {
            let _ = stopped.await;
        }));
        until(|| async { faults.attempts() == 1 }).await;
        sleep(Duration::from_millis(200)).await;
        assert!(!run.is_finished());
        stop.send(()).unwrap();
        let started = Instant::now();
        tokio::time::timeout(Duration::from_secs(5), run)
            .await
            .expect("run returns at once")
            .unwrap();
        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(faults.attempts(), 1);
        drop(silent);
    }

    /// A kept result whose backoff has not passed is skipped: no write is
    /// tried and it stays kept as it was. Once due, it is written; a
    /// failed write keeps it, one more failure in a row, due again after
    /// the backoff for that many. The injected failure touches no
    /// database.
    #[tokio::test]
    async fn a_retry_not_yet_due_is_skipped() {
        let fixture = Fixture::load();
        let pool = PgPool::connect_lazy("postgres://localhost/unused").unwrap();
        let settings = Settings {
            backoff_min: Duration::from_secs(1),
            backoff_max: Duration::from_secs(60),
            ..fast()
        };
        let mut forwarder = forwarder(&pool, &fixture, "127.0.0.1:9".parse().unwrap(), settings)
            .recording(MirroredDigest::Changed);
        let faults = forwarder.record_faults.clone();
        faults.fail_next(u32::MAX);
        let due = Instant::now() + Duration::from_secs(60);
        forwarder.kept = Some(Kept {
            validation: Validation::Passed(SystemTime::now()),
            failures: 3,
            due,
        });
        forwarder.record_kept().await;
        assert_eq!(faults.attempts(), 0);
        let kept = forwarder.kept.expect("still kept");
        assert_eq!((kept.failures, kept.due), (3, due));
        // Due now: written, and the failed write keeps it.
        forwarder.kept = Some(Kept {
            due: Instant::now(),
            ..kept
        });
        let tried = Instant::now();
        forwarder.record_kept().await;
        let after = Instant::now();
        assert_eq!(faults.attempts(), 1);
        let kept = forwarder.kept.expect("still kept");
        // The backoff for four failures in a row: between 4 and 8 seconds
        // on a 1 second minimum, so neither the backoff of another count
        // nor the minimum or maximum alone passes.
        assert_eq!(kept.failures, 4);
        assert!(
            kept.due >= tried + Duration::from_secs(4)
                && kept.due <= after + Duration::from_secs(8),
            "{kept:?}"
        );
    }

    /// Forwarding is not gated on a kept result's write: with every write
    /// failing, `run` tries the due result before its first cycle, then
    /// forwards anyway; the result stays kept, is skipped while its backoff
    /// (3 seconds here) has not passed, though cycles run every 100 ms, and
    /// is tried again once it has.
    #[tokio::test(flavor = "current_thread")]
    #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
    async fn a_failed_retry_leaves_the_result_kept_and_the_cycle_runs() {
        let capture = Capture::start();
        let db = Db::create().await;
        let pool = db.pool();
        let fixture = Fixture::load();
        let acceptors =
            Acceptors::start(&fixture, "server_localhost", vec![Behaviour::Clean]).await;
        let settings = Settings {
            backoff_min: Duration::from_secs(3),
            backoff_max: Duration::from_secs(3),
            ..fast()
        };
        let mut forwarder = forwarder(pool, &fixture, acceptors.address, settings)
            .recording(MirroredDigest::Changed);
        forwarder.kept = Some(Kept {
            validation: Validation::Passed(SystemTime::now()),
            failures: 0,
            due: Instant::now(),
        });
        let faults = forwarder.record_faults.clone();
        faults.fail_next(u32::MAX);
        policy(pool, Some(forwarder.holder.digest)).await;
        append(pool, "success").await;
        append(pool, "success").await;
        let mut status = forwarder.subscribe();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let run = tokio::spawn(forwarder.run(async {
            let _ = stopped.await;
        }));
        tokio::time::timeout(
            Duration::from_secs(10),
            status.wait_for(|status| status.last_ok_sequence == Some(2)),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(faults.attempts(), 1);
        assert!(!validated(pool).await);
        // Idle cycles run on; the retry is not yet due.
        sleep(Duration::from_millis(500)).await;
        assert_eq!(faults.attempts(), 1);
        until(|| async { faults.attempts() == 2 }).await;
        let gaps = faults.gaps();
        assert!(gaps[0] >= Duration::from_secs(3), "{gaps:?}");
        stop.send(()).unwrap();
        run.await.unwrap();
        assert_eq!(sequences(&acceptors.reports().await[0].data), [1, 2]);
        assert_eq!(cursor_row(pool).await.acked_sequence, 2);
        assert!(!validated(pool).await);
        let logs = capture.logs();
        assert_eq!(record_failures(&logs), 2, "{logs}");
        db.drop().await;
    }

    /// A task that does not end within the bound is aborted, with an
    /// alert: here its stop signal never comes while it validates a sink
    /// that refuses every connection.
    #[tokio::test(flavor = "current_thread")]
    async fn a_task_that_does_not_stop_in_time_is_aborted_with_an_alert() {
        let capture = Capture::start();
        let fixture = Fixture::load();
        let pool = PgPool::connect_lazy("postgres://localhost/unused").unwrap();
        let forwarder = unvalidated(&pool, &fixture, "127.0.0.1:9".parse().unwrap(), quick());
        let task = SinkTask::start(forwarder, std::future::pending());
        let status = task.status();
        let started = Instant::now();
        task.wait_within(Duration::from_millis(300)).await;
        assert!(started.elapsed() < Duration::from_secs(2));
        let logs = capture.logs();
        assert!(logs.contains("audit_sink.stop_timeout"), "{logs}");
        assert!(
            logs.contains("alert=\"audit_sink.validate_failed\" step=\"connect\""),
            "{logs}"
        );
        // Aborted: the status sender is gone with the task.
        tokio::time::timeout(Duration::from_secs(2), async {
            let mut status = status;
            while status.changed().await.is_ok() {}
        })
        .await
        .expect("the task was aborted");
    }

    /// What is left of the test database `name` and its role `{name}_fwd`.
    async fn leftovers(admin_url: &str, name: &str) -> (i64, i64) {
        let mut admin = PgConnection::connect(admin_url).await.unwrap();
        let left = sqlx::query_as(
            "SELECT (SELECT count(*) FROM pg_database WHERE datname = $1), \
                    (SELECT count(*) FROM pg_roles WHERE rolname = $1 || '_fwd')",
        )
        .bind(name)
        .fetch_one(&mut admin)
        .await
        .unwrap();
        admin.close().await.unwrap();
        left
    }

    /// The server's task alerts at half of the configured bound: its
    /// forwarder carries the one [`SinkTask::spawn`] is given. Nothing is
    /// connected.
    #[tokio::test]
    async fn the_sink_tasks_forwarder_takes_the_configured_bound() {
        let pool = PgPoolOptions::new()
            .connect_lazy("postgres://nobody@127.0.0.1:1/none")
            .unwrap();
        let bound = IssuanceBound::new(7, Duration::from_secs(90)).unwrap();
        let forwarder = SinkTask::forwarder(
            pool,
            sink(&Fixture::load(), ([127, 0, 0, 1], 1).into()),
            None,
            MirroredDigest::Unchanged,
            bound,
        )
        .unwrap();
        assert_eq!(forwarder.settings.bound, bound);
    }

    #[tokio::test]
    #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
    async fn a_test_database_and_its_role_leave_nothing_behind() {
        // The normal path.
        let mut db = Db::create().await;
        db.create_role().await;
        let (admin_url, name) = (db.admin_url.clone(), db.name.clone());
        assert_eq!(leftovers(&admin_url, &name).await, (1, 1));
        db.drop().await;
        assert_eq!(leftovers(&admin_url, &name).await, (0, 0));
        // The path of a failed test: `Drop` alone.
        let mut db = Db::create().await;
        db.create_role().await;
        let name = db.name.clone();
        drop(db);
        assert_eq!(leftovers(&admin_url, &name).await, (0, 0));
        // Without a role, on both paths.
        let db = Db::create().await;
        let name = db.name.clone();
        db.drop().await;
        assert_eq!(leftovers(&admin_url, &name).await, (0, 0));
        let db = Db::create().await;
        let name = db.name.clone();
        drop(db);
        assert_eq!(leftovers(&admin_url, &name).await, (0, 0));
    }

    /// A test that created no role runs no `DROP ROLE`, which a login
    /// that may create databases but not roles could not run.
    #[test]
    fn only_the_roles_a_test_created_are_dropped() {
        assert_eq!(
            drop_statements("skyoauth_test_1_sink_2", &[]),
            ["DROP DATABASE IF EXISTS skyoauth_test_1_sink_2 WITH (FORCE)"]
        );
        assert_eq!(
            drop_statements("db", &["db_fwd".to_owned()]),
            [
                "DROP DATABASE IF EXISTS db WITH (FORCE)",
                "DROP ROLE IF EXISTS db_fwd"
            ]
        );
    }
}
