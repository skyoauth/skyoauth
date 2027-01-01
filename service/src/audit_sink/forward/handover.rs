//! The handover of the cursor to a new sink (slice D6d of
//! `docs/proposals/audit-sink-forwarder.md`, "Changing the sink", option
//! (ii) as ruled 2026-12-04).
//!
//! A forwarder whose acquire finds the cursor under another digest than
//! its own, while the policy row holds its own, takes the lease with the
//! handover's acquire, which also finds the anchor: the earliest mirror
//! digest change (`instance_security_policy.change_sink`, outcome
//! `success`) after the cursor. No anchor: it refuses, as before D6d
//! (`audit_sink.sink_changed`). With one, it first drains to the previous
//! sink, when `SKYOAUTH_AUDIT_SINK_PREVIOUS_*` configures one whose digest
//! is the cursor's: the events after the cursor through the anchor, best
//! effort, within 30 seconds and the cycle's deadline, with no cursor
//! write; the issuance records of each batch the previous sink confirms are
//! marked delivered at once, and the sealer takes those the reset leaves
//! behind the cursor undelivered. Then it resets the cursor to the anchor's
//! predecessor under its own digest (a compare and set under its live
//! lease, whatever the drain did), so the new sink's stream starts with the
//! anchor.
//!
//! The drain's failure, timeout or stall (an event it cannot frame ends
//! the drain, not the handover) raises one `audit_sink.previous_drain_failed`
//! (error: the step, the sequence the previous sink last confirmed in the
//! drain, the anchor and, for a stall, the event's `sequence` and the
//! reason; never an endpoint, a name or event content). The handover
//! itself is logged at `info` with the drain's result, at `warn` when the
//! previous sink's digest is not the cursor's (nothing is drained then).
//! It writes no audit event: the anchor is the record of the change. A
//! handover that leaves events the new sink does not get, and no drain
//! completed through the anchor, is logged at `warn` with their count
//! (`skipped`).
//!
//! None of this happens for a cursor of the forwarder's own sink identity
//! (the same endpoint and server name, other TLS material): it is re-keyed
//! at its position first ([`cursor::rekey`]; IR-053, #583).

use std::sync::Arc;

use tokio::time::{Instant, timeout_at};

use super::{Batch, Cycle, Forwarder, Page, Previous, SinkStatus, Standing, deliver, store_failed};
use crate::audit_sink::{
    cursor::{self, Acked, Handover, HandoverLease},
    frame::FrameError,
    validate::StepKind,
};
use crate::persistence::registry::Delivered;

/// What the drain to the previous sink did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Drain {
    /// No previous sink is configured.
    Absent,
    /// The previous sink's digest is not the one the cursor was under.
    OtherDigest,
    /// The previous sink confirmed every event through the anchor.
    Done,
    /// It failed, timed out or stalled (alerted).
    Failed,
}

impl Drain {
    fn as_str(self) -> &'static str {
        match self {
            Self::Absent => "absent",
            Self::OtherDigest => "other_digest",
            Self::Done => "done",
            Self::Failed => "failed",
        }
    }
}

/// Why the drain ended before the anchor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DrainFailure {
    /// A read failed, or found no event to send.
    Read,
    /// A delivery failed at this step, or the drain's deadline passed.
    Step(StepKind),
    /// The event at this `sequence` cannot be framed.
    Stalled(i64, FrameError),
    /// The lease was lost, or the policy row holds another digest.
    Lease,
}

impl Forwarder {
    /// The cycle of a forwarder whose acquire found the cursor under
    /// another digest (see the module docs).
    pub(super) async fn hand_over(&mut self, deadline: Instant) -> Cycle {
        // The same sink with other TLS material is no change of sink: the
        // position stays, and there is nothing to drain.
        match cursor::rekey(&self.pool, &self.holder).await {
            Ok(Some(acked)) => {
                self.status.send_modify(|status| status.held(acked));
                tracing::info!(
                    "audit sink: the sink's TLS configuration changed at the same endpoint and \
                     server name; forwarding continues from the cursor"
                );
                self.standing = None;
                // The rekey took the lease.
                self.leading = true;
                return Cycle::Rekeyed;
            }
            Ok(None) => {}
            Err(error) => return self.store(&error, "rekey"),
        }
        let handover = match cursor::acquire_handover(&self.pool, &self.holder).await {
            Ok(HandoverLease::Held(handover)) => handover,
            Ok(HandoverLease::Busy) => {
                self.standing = None;
                return Cycle::Busy;
            }
            Ok(HandoverLease::NoAnchor) => {
                self.status.send_modify(SinkStatus::failed);
                self.stand(Standing::SinkChanged);
                return Cycle::SinkChanged;
            }
            Err(error) => return self.store(&error, "handover"),
        };
        self.leading = true;
        self.status
            .send_modify(|status| status.held(handover.from.sequence));
        let drain = self.drain(&handover, deadline).await;
        let anchor = handover.anchor.sequence;
        match cursor::reset(&self.pool, &self.holder, &handover).await {
            Ok(true) => {
                // The events after the cursor and before the anchor, which
                // the new sink does not get.
                let skipped = anchor - 1 - handover.from.sequence;
                if drain == Drain::OtherDigest || (skipped > 0 && drain != Drain::Done) {
                    tracing::warn!(
                        anchor,
                        from = handover.from.sequence,
                        skipped,
                        drain = drain.as_str(),
                        "audit sink: the sink changed and the cursor was handed over; the new \
                         sink's stream starts with the sink-changed event, and the skipped \
                         events after `from` are not sent to it"
                    );
                } else {
                    tracing::info!(
                        anchor,
                        from = handover.from.sequence,
                        skipped,
                        drain = drain.as_str(),
                        "audit sink: the sink changed and the cursor was handed over; the new \
                         sink's stream starts with the sink-changed event"
                    );
                }
                self.standing = None;
                self.status.send_modify(|status| status.held(anchor - 1));
                Cycle::HandedOver { anchor }
            }
            Ok(false) => {
                tracing::warn!(
                    alert = "audit_sink.lease_lost",
                    sequence = anchor,
                    "audit sink: the handover's reset matched no cursor; the next cycle sees"
                );
                Cycle::LeaseLost
            }
            Err(error) => self.store(&error, "reset"),
        }
    }

    /// Drains to the previous sink when it is the one the cursor was
    /// under: the events after the cursor through the anchor, within
    /// `drain_total` and `deadline`. Never moves the cursor.
    async fn drain(&self, handover: &Handover, deadline: Instant) -> Drain {
        let Some(previous) = &self.previous else {
            return Drain::Absent;
        };
        if previous.digest != handover.digest {
            return Drain::OtherDigest;
        }
        let bound = deadline.min(Instant::now() + self.settings.drain_total);
        let anchor = handover.anchor.sequence;
        let mut through = handover.from.sequence;
        let drained = timeout_at(bound, self.drain_to(previous, anchor, &mut through, bound)).await;
        let failure = match drained {
            Ok(Ok(())) => return Drain::Done,
            Ok(Err(failure)) => failure,
            Err(_) => DrainFailure::Step(StepKind::Timeout),
        };
        let (step, stalled) = match failure {
            DrainFailure::Read => ("read", None),
            DrainFailure::Step(step) => (step.as_str(), None),
            DrainFailure::Stalled(sequence, reason) => ("stalled", Some((sequence, reason))),
            DrainFailure::Lease => ("lease_lost", None),
        };
        tracing::error!(
            alert = "audit_sink.previous_drain_failed",
            step,
            through,
            anchor,
            sequence = stalled.map(|(sequence, _)| sequence),
            reason = stalled.map(|(_, reason)| reason.as_str()),
            "audit sink: the drain to the previous sink ended before the sink-changed event; \
             the handover goes on"
        );
        Drain::Failed
    }

    /// Marks the issuance records a confirmed batch of the drain carried,
    /// none included: every batch checks the lease and the policy row. A
    /// failure only leaves them unmarked: behind the reset cursor they are
    /// sealed again, for the new sink. `false` when the handover can no
    /// longer reset (see [`cursor::confirm_drained`]): the drain stops.
    async fn mark_drained(&self, delivered: &[Delivered]) -> bool {
        match cursor::confirm_drained(&self.pool, &self.holder, delivered).await {
            Ok(held) => held,
            Err(error) => {
                store_failed(&error, "drain_mark");
                true
            }
        }
    }

    /// The drain's batches, each on a connection of its own, from
    /// `through` up to `anchor`; `through` follows what the previous sink
    /// confirmed.
    async fn drain_to(
        &self,
        previous: &Previous,
        anchor: i64,
        through: &mut i64,
        deadline: Instant,
    ) -> Result<(), DrainFailure> {
        while *through < anchor {
            let acked = Acked {
                sequence: *through,
                hash: None,
            };
            let Page { batch, .. } = self
                .read(acked, anchor)
                .await
                .map_err(|_| DrainFailure::Read)?;
            let Batch {
                frames,
                last,
                stall,
                delivered,
                ..
            } = batch;
            if let Some((sequence, _)) = last {
                let client = Arc::clone(&previous.client);
                deliver(&previous.sink, client, &frames, &self.settings, deadline)
                    .await
                    .map_err(DrainFailure::Step)?;
                *through = sequence;
                if !self.mark_drained(&delivered).await {
                    return Err(DrainFailure::Lease);
                }
            }
            match (stall, last) {
                (Some((sequence, reason)), _) => {
                    return Err(DrainFailure::Stalled(sequence, reason));
                }
                (None, None) => return Err(DrainFailure::Read),
                (None, Some(_)) => {}
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::{
        net::SocketAddr,
        time::{Duration, SystemTime},
    };

    use sqlx::PgPool;
    use tokio_rustls::rustls::ClientConfig;

    use super::super::{
        Settings,
        delivery_tests::{delivered, groups, insert, seal},
        tests::{
            Db, Row, append, cursor_row, forwarder, forwarder_to, frames_of, quick, run, sequences,
            sink, sink_trusting,
        },
    };
    use super::*;
    use crate::{
        audit_sink::{
            cursor::Anchor,
            frame::hex,
            test_acceptor::{Acceptor, Acceptors, Behaviour, Fixture},
            test_logs::Capture,
        },
        ids::RandomIds,
        persistence::registry::{
            IssuanceBound,
            mirror::{
                self, CHANGE_SINK, ConfiguredAlgorithms, Deployment, MirroredSink, Validation,
            },
        },
    };

    const BOUND: Duration = Duration::from_secs(5);

    /// The server's start mirroring `digest` (S8): a changed digest is a
    /// `change_sink` event with outcome `success`.
    async fn mirror(pool: &PgPool, digest: Option<[u8; 32]>) {
        let deployment = Deployment {
            single_actor_mode: false,
            sink: digest.map_or(MirroredSink::Absent, |digest| MirroredSink::Configured {
                digest,
            }),
        };
        let algorithms = ConfiguredAlgorithms::default();
        let ids = RandomIds::new();
        mirror::sync_with_algorithms(
            pool,
            &deployment,
            &algorithms,
            &ids,
            SystemTime::now(),
            BOUND,
        )
        .await
        .unwrap();
    }

    /// A validation of `digest` recorded in the policy row: a `change_sink`
    /// event with outcome `validated` or `validation_cleared`.
    async fn record(pool: &PgPool, digest: [u8; 32], validation: Validation) {
        let ids = RandomIds::new();
        mirror::record_validation(pool, &digest, validation, &ids, SystemTime::now(), BOUND)
            .await
            .unwrap();
    }

    async fn passed(pool: &PgPool, digest: [u8; 32]) {
        record(pool, digest, Validation::Passed(SystemTime::now())).await;
    }

    /// Each event's `action` and `outcome`, in order.
    async fn events(pool: &PgPool) -> Vec<(String, String)> {
        sqlx::query_as("SELECT action, outcome FROM audit_event ORDER BY sequence")
            .fetch_all(pool)
            .await
            .unwrap()
    }

    /// The event at `sequence`'s hash, as the next event's `prev_hash`
    /// records it (the chain stores no hash column).
    async fn hash_at(pool: &PgPool, sequence: i64) -> Vec<u8> {
        sqlx::query_scalar("SELECT prev_hash FROM audit_event WHERE sequence = $1 + 1")
            .bind(sequence)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    /// `forwarder`, draining to the sink at `address`, the client's clock
    /// fixed at the fixture's.
    fn draining(forwarder: Forwarder, fixture: &Fixture, address: SocketAddr) -> Forwarder {
        let previous = sink(fixture, address);
        let mut client = ClientConfig::clone(previous.client_config());
        client.time_provider = fixture.clock();
        forwarder.previous_with(previous, Arc::new(client))
    }

    /// The forwarder's handover lease, which must be free to take.
    async fn take(pool: &PgPool, forwarder: &Forwarder) -> Handover {
        match cursor::acquire_handover(pool, &forwarder.holder)
            .await
            .unwrap()
        {
            HandoverLease::Held(handover) => handover,
            other => panic!("no handover: {other:?}"),
        }
    }

    /// A sink D forwards through 3 (its creation event, its validation and
    /// one event) and stops; the returned forwarder is D's.
    async fn forwarded_under_d(pool: &PgPool, fixture: &Fixture, d: SocketAddr) -> Forwarder {
        let mut forwarder = forwarder(pool, fixture, d, quick());
        let digest = forwarder.holder.digest;
        mirror(pool, Some(digest)).await;
        passed(pool, digest).await;
        append(pool, "success").await;
        let three = Cycle::Forwarded {
            through: 3,
            events: 3,
            caught_up: true,
        };
        assert_eq!(forwarder.run_once().await, three);
        forwarder.release().await;
        forwarder
    }

    fn change(outcome: &str) -> (String, String) {
        (CHANGE_SINK.to_owned(), outcome.to_owned())
    }

    /// Renewed TLS material at the same endpoint and server name: the cursor
    /// keeps its position and the whole backlog is delivered, with no
    /// previous sink configured; a replica still running the old
    /// configuration cannot take the cursor back.
    #[tokio::test]
    #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
    async fn a_renewal_with_a_backlog_delivers_every_event() {
        let db = Db::create().await;
        let pool = db.pool();
        let fixture = Fixture::load();
        let behaviours = vec![Behaviour::Clean; 2];
        let d = Acceptors::start(&fixture, "server_localhost", behaviours).await;
        let mut old = forwarded_under_d(pool, &fixture, d.address).await;
        // The backlog: 4 and 5 before the restart, then the change at 6.
        append(pool, "success").await;
        append(pool, "success").await;
        let renewed = sink_trusting(&fixture, d.address, &["server_ca", "unrelated_ca"]);
        let mut new = forwarder_to(pool, &fixture, renewed, quick());
        assert_ne!(new.holder.digest, old.holder.digest);
        assert_eq!(new.holder.identity, old.holder.identity);
        mirror(pool, Some(new.holder.digest)).await;
        // The rekey takes the lease, so its cycle reports the backlog.
        insert(pool, "a", 1, "'https://api.example'").await;
        new.settings.bound = IssuanceBound::new(1, std::time::Duration::from_secs(3600)).unwrap();
        let capture = Capture::start();
        assert_eq!(new.run_once().await, Cycle::Rekeyed);
        let logs = capture.logs();
        assert!(
            logs.contains("forwarding continues from the cursor")
                && logs.contains("issuance_record.backlog_half_bound"),
            "{logs}"
        );
        assert_eq!(
            cursor_row(pool).await,
            Row {
                acked_sequence: 3,
                acked_hash: Some(hash_at(pool, 3).await),
                config_digest: Some(new.holder.digest.to_vec()),
                lease_owner: Some(new.holder.owner.clone()),
            }
        );
        assert_eq!(new.status().last_ok_sequence, Some(3));
        // The old configuration is refused by the policy row's digest, with
        // no lease in its way either.
        assert_eq!(old.run_once().await, Cycle::DigestMismatch);
        new.release().await;
        assert!(matches!(cursor::rekey(pool, &old.holder).await, Ok(None)));
        let six = Cycle::Forwarded {
            through: 6,
            events: 3,
            caught_up: true,
        };
        assert_eq!(new.run_once().await, six);
        let reports = d.reports().await;
        assert_eq!(sequences(&reports[0].data), [1, 2, 3]);
        assert_eq!(sequences(&reports[1].data), [4, 5, 6]);
        db.drop().await;
    }

    /// A rolling restart: while the old replica holds its lease, the renewed
    /// one is `Busy` and moves nothing; with the lease free, the handover
    /// still does not take a cursor of its own identity, and the next cycle
    /// re-keys it.
    #[tokio::test]
    #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
    async fn a_renewed_replica_waits_for_the_old_lease_and_never_hands_over() {
        let db = Db::create().await;
        let pool = db.pool();
        let fixture = Fixture::load();
        let d = Acceptor::start(&fixture, "server_localhost", None, Behaviour::Clean).await;
        let mut old = forwarded_under_d(pool, &fixture, d.address).await;
        assert_eq!(old.run_once().await, Cycle::CaughtUp);
        let renewed = sink_trusting(&fixture, d.address, &["server_ca", "unrelated_ca"]);
        let mut new = forwarder_to(pool, &fixture, renewed, quick());
        mirror(pool, Some(new.holder.digest)).await;
        let held = cursor_row(pool).await;
        assert_eq!(held.lease_owner, Some(old.holder.owner.clone()));
        assert_eq!(new.run_once().await, Cycle::Busy);
        assert_eq!(cursor_row(pool).await, held);
        old.release().await;
        assert!(matches!(
            cursor::acquire_handover(pool, &new.holder).await,
            Ok(cursor::HandoverLease::Busy)
        ));
        assert_eq!(new.run_once().await, Cycle::Rekeyed);
        assert_eq!(cursor_row(pool).await.acked_sequence, 3);
        db.drop().await;
    }

    /// Another endpoint is another sink: the events between the cursor and
    /// the change are skipped, and the warning counts them. A cursor with no
    /// stored identity is handed over in the same way, even to the same
    /// endpoint.
    #[tokio::test]
    #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
    async fn a_changed_or_unknown_identity_skips_and_warns_with_the_count() {
        for unknown in [false, true] {
            let db = Db::create().await;
            let pool = db.pool();
            let fixture = Fixture::load();
            let d = Acceptor::start(&fixture, "server_localhost", None, Behaviour::Clean).await;
            let e = Acceptor::start(&fixture, "server_localhost", None, Behaviour::Clean).await;
            forwarded_under_d(pool, &fixture, d.address).await;
            append(pool, "success").await;
            append(pool, "success").await;
            let next = if unknown {
                run(pool, "UPDATE audit_sink_cursor SET sink_identity = NULL").await;
                sink_trusting(&fixture, d.address, &["server_ca", "unrelated_ca"])
            } else {
                sink(&fixture, e.address)
            };
            let mut new = forwarder_to(pool, &fixture, next, quick());
            mirror(pool, Some(new.holder.digest)).await;
            let capture = Capture::start();
            assert_eq!(new.run_once().await, Cycle::HandedOver { anchor: 6 });
            let logs = capture.logs();
            assert!(logs.contains(" WARN "), "{logs}");
            assert!(logs.contains("from=3 skipped=2 drain=\"absent\""), "{logs}");
            assert_eq!(cursor_row(pool).await.acked_sequence, 5);
            db.drop().await;
        }
    }

    /// The new sink's stream starts with the mirror's digest change, never
    /// with a validation's `change_sink` before or after it.
    #[tokio::test]
    #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
    async fn the_new_stream_starts_at_the_mirror_change_not_at_a_validation() {
        let db = Db::create().await;
        let pool = db.pool();
        let fixture = Fixture::load();
        let d = Acceptor::start(&fixture, "server_localhost", None, Behaviour::Clean).await;
        let e = Acceptor::start(&fixture, "server_localhost", None, Behaviour::Clean).await;
        let old = forwarded_under_d(pool, &fixture, d.address).await;
        let d_digest = old.holder.digest;
        // A failed and a passed validation of D after the cursor: 4 and 5.
        record(pool, d_digest, Validation::Failed).await;
        passed(pool, d_digest).await;
        append(pool, "success").await;
        let mut new = forwarder(pool, &fixture, e.address, quick());
        mirror(pool, Some(new.holder.digest)).await;
        passed(pool, new.holder.digest).await;
        let recorded = events(pool).await;
        assert_eq!(recorded[1], change("validated"));
        assert_eq!(recorded[3], change("validation_cleared"));
        assert_eq!(recorded[4], change("validated"));
        assert_eq!(recorded[6], change("success"));
        assert_eq!(recorded[7], change("validated"));
        assert_eq!(new.run_once().await, Cycle::HandedOver { anchor: 7 });
        assert_eq!(
            cursor_row(pool).await,
            Row {
                acked_sequence: 6,
                acked_hash: Some(hash_at(pool, 6).await),
                config_digest: Some(new.holder.digest.to_vec()),
                lease_owner: Some(new.holder.owner.clone()),
            }
        );
        assert_eq!(new.status().last_ok_sequence, Some(6));
        let eight = Cycle::Forwarded {
            through: 8,
            events: 2,
            caught_up: true,
        };
        assert_eq!(new.run_once().await, eight);
        assert_eq!(sequences(&e.report().await.data), [7, 8]);
        assert_eq!(sequences(&d.report().await.data), [1, 2, 3]);
        db.drop().await;
    }

    /// The drain marks the records of each batch the previous sink
    /// confirmed, and none of a batch it did not: those the reset leaves
    /// behind the cursor are sealed again and sent to the new sink, also by
    /// a forwarder started right after the reset.
    #[tokio::test]
    #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
    async fn a_drain_marks_what_it_confirmed_and_the_rest_is_sealed_again() {
        let db = Db::create().await;
        let pool = db.pool();
        let fixture = Fixture::load();
        // The previous sink confirms the drain's first batch only.
        let behaviours = vec![Behaviour::Clean, Behaviour::NeverReplyToClose];
        let d = Acceptor::start(&fixture, "server_localhost", None, Behaviour::Clean).await;
        let drain = Acceptors::start(&fixture, "server_localhost", behaviours).await;
        let e = Acceptor::start(&fixture, "server_localhost", None, Behaviour::Clean).await;
        let old = forwarded_under_d(pool, &fixture, d.address).await;
        insert(pool, "a", 2, "'https://api.example'").await;
        seal(pool).await;
        insert(pool, "b", 2, "'https://api.example'").await;
        seal(pool).await;
        // E's digest is D's identity elsewhere: the drain goes to `drain`,
        // under D's configuration.
        let mut new = draining(
            forwarder(pool, &fixture, e.address, quick()),
            &fixture,
            drain.address,
        );
        new.previous.as_mut().unwrap().digest = old.holder.digest;
        // One seal's group in each batch of the drain.
        new.settings.batch_events = 3;
        mirror(pool, Some(new.holder.digest)).await;
        let anchor: i64 = sqlx::query_scalar("SELECT sequence FROM audit_chain_head")
            .fetch_one(pool)
            .await
            .unwrap();
        assert_eq!(new.run_once().await, Cycle::HandedOver { anchor });
        assert_eq!(delivered(pool).await, ["a1", "a2"]);
        new.release().await;
        // The records of the unconfirmed batch are behind the cursor.
        seal(pool).await;
        let mut restarted = forwarder(pool, &fixture, e.address, quick());
        let head: i64 = sqlx::query_scalar("SELECT sequence FROM audit_chain_head")
            .fetch_one(pool)
            .await
            .unwrap();
        assert!(matches!(
            restarted.run_once().await,
            Cycle::Forwarded { through, caught_up: true, .. } if through == head
        ));
        assert_eq!(
            groups(&e.report().await.data),
            [(vec!["b1".to_owned(), "b2".to_owned()], true)]
        );
        assert_eq!(delivered(pool).await, ["a1", "a2", "b1", "b2"]);
        let reports = drain.reports().await;
        assert_eq!(groups(&reports[0].data)[0].0, ["a1", "a2"]);
        db.drop().await;
    }

    /// D -> E, which acknowledged nothing, -> F: F's stream starts at the
    /// change to E, so nothing from that change on is lost.
    #[tokio::test]
    #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
    async fn a_sink_that_never_acknowledged_is_skipped_from_its_change_on() {
        let db = Db::create().await;
        let pool = db.pool();
        let fixture = Fixture::load();
        let d = Acceptor::start(&fixture, "server_localhost", None, Behaviour::Clean).await;
        let f = Acceptor::start(&fixture, "server_localhost", None, Behaviour::Clean).await;
        forwarded_under_d(pool, &fixture, d.address).await;
        append(pool, "success").await;
        mirror(pool, Some([5; 32])).await;
        append(pool, "success").await;
        let mut third = forwarder(pool, &fixture, f.address, quick());
        mirror(pool, Some(third.holder.digest)).await;
        append(pool, "success").await;
        assert_eq!(events(pool).await[4], change("success"));
        assert_eq!(third.run_once().await, Cycle::HandedOver { anchor: 5 });
        let eight = Cycle::Forwarded {
            through: 8,
            events: 4,
            caught_up: true,
        };
        assert_eq!(third.run_once().await, eight);
        assert_eq!(sequences(&f.report().await.data), [5, 6, 7, 8]);
        db.drop().await;
    }

    /// D -> none -> E: the change to no sink is a mirror change too, and
    /// E's stream starts there; while no sink is mirrored, D forwards
    /// nothing.
    #[tokio::test]
    #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
    async fn a_period_without_a_sink_starts_the_new_stream_at_its_change() {
        let db = Db::create().await;
        let pool = db.pool();
        let fixture = Fixture::load();
        let d = Acceptor::start(&fixture, "server_localhost", None, Behaviour::Clean).await;
        let e = Acceptor::start(&fixture, "server_localhost", None, Behaviour::Clean).await;
        let mut old = forwarded_under_d(pool, &fixture, d.address).await;
        append(pool, "success").await;
        mirror(pool, None).await;
        assert_eq!(old.run_once().await, Cycle::NotMirrored);
        append(pool, "success").await;
        let mut new = forwarder(pool, &fixture, e.address, quick());
        mirror(pool, Some(new.holder.digest)).await;
        assert_eq!(events(pool).await[4], change("success"));
        assert_eq!(new.run_once().await, Cycle::HandedOver { anchor: 5 });
        let seven = Cycle::Forwarded {
            through: 7,
            events: 3,
            caught_up: true,
        };
        assert_eq!(new.run_once().await, seven);
        assert_eq!(sequences(&e.report().await.data), [5, 6, 7]);
        db.drop().await;
    }

    /// D -> E -> D: back before E forwarded anything, D's cursor still
    /// holds and D goes on with no handover; after E forwarded, D's stream
    /// starts at the change back to D.
    #[tokio::test]
    #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
    async fn a_change_back_hands_over_only_after_the_other_sink_forwarded() {
        let db = Db::create().await;
        let pool = db.pool();
        let fixture = Fixture::load();
        let behaviours = vec![Behaviour::Clean; 3];
        let d = Acceptors::start(&fixture, "server_localhost", behaviours).await;
        let e = Acceptors::start(&fixture, "server_localhost", vec![Behaviour::Clean; 2]).await;
        let mut old = forwarded_under_d(pool, &fixture, d.address).await;
        let mut new = forwarder(pool, &fixture, e.address, quick());
        // Back before E forwarded: no handover, D gets both changes.
        mirror(pool, Some(new.holder.digest)).await;
        mirror(pool, Some(old.holder.digest)).await;
        let five = Cycle::Forwarded {
            through: 5,
            events: 2,
            caught_up: true,
        };
        assert_eq!(old.run_once().await, five);
        old.release().await;
        // To E, which forwards; then back to D.
        mirror(pool, Some(new.holder.digest)).await;
        assert_eq!(new.run_once().await, Cycle::HandedOver { anchor: 6 });
        let six = Cycle::Forwarded {
            through: 6,
            events: 1,
            caught_up: true,
        };
        assert_eq!(new.run_once().await, six);
        append(pool, "success").await;
        let seven = Cycle::Forwarded {
            through: 7,
            events: 1,
            caught_up: true,
        };
        assert_eq!(new.run_once().await, seven);
        new.release().await;
        mirror(pool, Some(old.holder.digest)).await;
        assert_eq!(old.run_once().await, Cycle::HandedOver { anchor: 8 });
        let eight = Cycle::Forwarded {
            through: 8,
            events: 1,
            caught_up: true,
        };
        assert_eq!(old.run_once().await, eight);
        let reports = d.reports().await;
        assert_eq!(sequences(&reports[1].data), [4, 5]);
        assert_eq!(sequences(&reports[2].data), [8]);
        let reports = e.reports().await;
        assert_eq!(sequences(&reports[0].data), [6]);
        assert_eq!(sequences(&reports[1].data), [7]);
        db.drop().await;
    }

    /// A sink that took the lease (stamping its digest) and acknowledged
    /// nothing before it changed is handed over all the same.
    #[tokio::test]
    #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
    async fn a_sink_that_acknowledged_nothing_is_still_handed_over() {
        let db = Db::create().await;
        let pool = db.pool();
        let fixture = Fixture::load();
        let d = Acceptor::start(&fixture, "server_localhost", None, Behaviour::CloseEarly).await;
        let e = Acceptor::start(&fixture, "server_localhost", None, Behaviour::Clean).await;
        let mut old = forwarder(pool, &fixture, d.address, quick());
        mirror(pool, Some(old.holder.digest)).await;
        assert!(matches!(old.run_once().await, Cycle::Failed(_)));
        old.release().await;
        let stamped = cursor_row(pool).await;
        assert_eq!(stamped.acked_sequence, 0);
        assert_eq!(stamped.config_digest, Some(old.holder.digest.to_vec()));
        append(pool, "success").await;
        let mut new = forwarder(pool, &fixture, e.address, quick());
        mirror(pool, Some(new.holder.digest)).await;
        assert_eq!(new.run_once().await, Cycle::HandedOver { anchor: 3 });
        let three = Cycle::Forwarded {
            through: 3,
            events: 1,
            caught_up: true,
        };
        assert_eq!(new.run_once().await, three);
        assert_eq!(sequences(&e.report().await.data), [3]);
        db.drop().await;
    }

    /// No mirror change after the cursor: a mirror change at or before it,
    /// a validation's `change_sink` and a `change_sink` of another object
    /// are no anchor. Refused, no lease taken, and the alert stands.
    #[tokio::test(flavor = "current_thread")]
    #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
    async fn no_mirror_change_after_the_cursor_refuses_the_handover() {
        let capture = Capture::start();
        let db = Db::create().await;
        let pool = db.pool();
        let fixture = Fixture::load();
        let d = Acceptor::start(&fixture, "server_localhost", None, Behaviour::Clean).await;
        let mut old = forwarder(pool, &fixture, d.address, quick());
        let d_digest = old.holder.digest;
        // 1 the creation (no sink), 2 the change to D: at the cursor.
        mirror(pool, None).await;
        mirror(pool, Some(d_digest)).await;
        let two = Cycle::Forwarded {
            through: 2,
            events: 2,
            caught_up: true,
        };
        assert_eq!(old.run_once().await, two);
        old.release().await;
        // After it: validations (3, 4) and a change_sink of another object
        // (5); the policy row is set to E with no event.
        passed(pool, d_digest).await;
        record(pool, d_digest, Validation::Failed).await;
        run(
            pool,
            &format!(
                "BEGIN;
                 INSERT INTO audit_event (id, tenant_id, sequence, prev_hash, timestamp, actor,
                     action, object_id, previous_revision, new_revision, outcome)
                 SELECT 'aud_other', NULL, h.sequence + 1, h.head_hash, now(), 'system',
                     '{CHANGE_SINK}', 'inst_other', 1, 1, 'success' FROM audit_chain_head h;
                 UPDATE audit_chain_head SET sequence = sequence + 1,
                     head_hash = decode(repeat('ab', 32), 'hex');
                 COMMIT"
            ),
        )
        .await;
        let e = "127.0.0.1:9".parse().unwrap();
        let mut new = forwarder(pool, &fixture, e, quick());
        let other = hex(&new.holder.digest);
        run(
            pool,
            &format!("UPDATE instance_security_policy SET audit_sink_config_digest = '\\x{other}'"),
        )
        .await;
        assert_eq!(new.run_once().await, Cycle::SinkChanged);
        assert_eq!(new.run_once().await, Cycle::SinkChanged);
        let row = cursor_row(pool).await;
        assert_eq!(row.acked_sequence, 2);
        assert_eq!(row.config_digest, Some(d_digest.to_vec()));
        assert_eq!(row.lease_owner, None);
        assert_eq!(new.status().consecutive_failures, 2);
        let logs = capture.logs();
        assert_eq!(logs.matches("audit_sink.sink_changed").count(), 1, "{logs}");
        db.drop().await;
    }

    /// The handover's acquire respects a live lease, and its reset is a
    /// compare and set on the lease, the old position and digest and the
    /// policy row's digest.
    #[tokio::test]
    #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
    async fn the_handover_is_a_compare_and_set_under_the_lease() {
        let db = Db::create().await;
        let pool = db.pool();
        let fixture = Fixture::load();
        let d = Acceptor::start(&fixture, "server_localhost", None, Behaviour::Clean).await;
        let old = forwarded_under_d(pool, &fixture, d.address).await;
        let e = "127.0.0.1:9".parse().unwrap();
        let new = forwarder(pool, &fixture, e, quick());
        let replica = forwarder(pool, &fixture, e, quick());
        let fourth = append(pool, "success").await;
        mirror(pool, Some(new.holder.digest)).await;
        // Another holder's live lease: not taken; once expired, taken.
        run(
            pool,
            "UPDATE audit_sink_cursor SET lease_owner = 'other', \
             lease_expires_at = now() + interval '1 hour'",
        )
        .await;
        assert_eq!(
            cursor::acquire_handover(pool, &new.holder).await.unwrap(),
            HandoverLease::Busy
        );
        run(
            pool,
            "UPDATE audit_sink_cursor SET lease_expires_at = now() - interval '1 second'",
        )
        .await;
        let handover = take(pool, &new).await;
        assert_eq!(
            handover,
            Handover {
                from: Acked {
                    sequence: 3,
                    hash: Some(hash_at(pool, 3).await.try_into().unwrap()),
                },
                digest: old.holder.digest,
                anchor: Anchor {
                    sequence: 5,
                    prev_hash: Some(fourth.hash),
                },
            }
        );
        // A replica of the new sink: busy, and its reset matches nothing.
        assert_eq!(
            cursor::acquire_handover(pool, &replica.holder)
                .await
                .unwrap(),
            HandoverLease::Busy
        );
        assert!(
            !cursor::reset(pool, &replica.holder, &handover)
                .await
                .unwrap()
        );
        // Each guard, then restored.
        let other = format!("\\x{}", "07".repeat(32));
        let d_hex = format!("\\x{}", hex(&old.holder.digest));
        let e_hex = format!("\\x{}", hex(&new.holder.digest));
        let owner = &new.holder.owner;
        for (break_it, restore) in [
            (
                "UPDATE audit_sink_cursor SET lease_expires_at = now() - interval '1 second'"
                    .to_owned(),
                "UPDATE audit_sink_cursor SET lease_expires_at = now() + interval '1 hour'"
                    .to_owned(),
            ),
            (
                "UPDATE audit_sink_cursor SET lease_owner = 'other'".to_owned(),
                format!("UPDATE audit_sink_cursor SET lease_owner = '{owner}'"),
            ),
            (
                format!("UPDATE audit_sink_cursor SET config_digest = '{other}'"),
                format!("UPDATE audit_sink_cursor SET config_digest = '{d_hex}'"),
            ),
            (
                format!("UPDATE instance_security_policy SET audit_sink_config_digest = '{other}'"),
                format!("UPDATE instance_security_policy SET audit_sink_config_digest = '{e_hex}'"),
            ),
        ] {
            run(pool, &break_it).await;
            assert!(
                !cursor::reset(pool, &new.holder, &handover).await.unwrap(),
                "{break_it}"
            );
            run(pool, &restore).await;
        }
        let row = cursor_row(pool).await;
        assert_eq!(
            (row.acked_sequence, &row.config_digest),
            (3, &Some(old.holder.digest.to_vec()))
        );
        // The cursor moved meanwhile (under D still): the old position does
        // not match; a fresh handover's does.
        let at_four = format!(
            "UPDATE audit_sink_cursor SET acked_sequence = 4, acked_hash = '\\x{}'",
            hex(&fourth.hash)
        );
        run(pool, &at_four).await;
        assert!(!cursor::reset(pool, &new.holder, &handover).await.unwrap());
        let handover = take(pool, &new).await;
        assert_eq!(handover.from.sequence, 4);
        assert!(cursor::reset(pool, &new.holder, &handover).await.unwrap());
        assert_eq!(
            cursor_row(pool).await,
            Row {
                acked_sequence: 4,
                acked_hash: Some(fourth.hash.to_vec()),
                config_digest: Some(new.holder.digest.to_vec()),
                lease_owner: Some(owner.clone()),
            }
        );
        // Now under E: the plain acquire holds; the old sink's refused.
        assert!(matches!(
            cursor::acquire(pool, &new.holder).await.unwrap(),
            cursor::Lease::Held(..)
        ));
        assert_eq!(
            cursor::acquire(pool, &old.holder).await.unwrap(),
            cursor::Lease::PolicyMismatch
        );
        db.drop().await;
    }

    /// The drain sends the events after the cursor through the anchor to
    /// the previous sink, in batches, and never moves the cursor; the
    /// handover then resets it.
    #[tokio::test]
    #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
    async fn the_previous_sink_is_drained_through_the_anchor() {
        let db = Db::create().await;
        let pool = db.pool();
        let fixture = Fixture::load();
        let d = Acceptors::start(&fixture, "server_localhost", vec![Behaviour::Clean; 5]).await;
        let e = Acceptor::start(&fixture, "server_localhost", None, Behaviour::Clean).await;
        let old = forwarded_under_d(pool, &fixture, d.address).await;
        append(pool, "success").await;
        append(pool, "success").await;
        let settings = Settings {
            batch_events: 2,
            ..quick()
        };
        let new = forwarder(pool, &fixture, e.address, settings);
        let mut new = draining(new, &fixture, d.address);
        mirror(pool, Some(new.holder.digest)).await;
        passed(pool, new.holder.digest).await;
        // The drain alone: two batches, through the anchor, not past it.
        let handover = take(pool, &new).await;
        let deadline = Instant::now() + Duration::from_secs(30);
        assert_eq!(new.drain(&handover, deadline).await, Drain::Done);
        let row = cursor_row(pool).await;
        assert_eq!(
            (row.acked_sequence, &row.config_digest),
            (3, &Some(old.holder.digest.to_vec()))
        );
        // The whole handover drains again (at least once), then resets.
        assert_eq!(new.run_once().await, Cycle::HandedOver { anchor: 6 });
        assert_eq!(cursor_row(pool).await.acked_sequence, 5);
        let seven = Cycle::Forwarded {
            through: 7,
            events: 2,
            caught_up: true,
        };
        assert_eq!(new.run_once().await, seven);
        let reports = d.reports().await;
        assert_eq!(sequences(&reports[0].data), [1, 2, 3]);
        assert_eq!(sequences(&reports[1].data), [4, 5]);
        assert_eq!(sequences(&reports[2].data), [6]);
        assert_eq!(sequences(&reports[3].data), [4, 5]);
        assert_eq!(sequences(&reports[4].data), [6]);
        assert_eq!(sequences(&e.report().await.data), [6, 7]);
        db.drop().await;
    }

    /// A drain whose policy row moved on stops after the batch it is
    /// sending, one without issuance records included.
    #[tokio::test(flavor = "current_thread")]
    #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
    async fn a_drain_stops_when_the_policy_row_moves_on() {
        let capture = Capture::start();
        let db = Db::create().await;
        let pool = db.pool();
        let fixture = Fixture::load();
        // D's own batch and one of the drain; a further one finds no sink.
        let d = Acceptors::start(&fixture, "server_localhost", vec![Behaviour::Clean; 2]).await;
        forwarded_under_d(pool, &fixture, d.address).await;
        append(pool, "success").await;
        append(pool, "success").await;
        let settings = Settings {
            batch_events: 2,
            ..quick()
        };
        let new = forwarder(pool, &fixture, "127.0.0.1:9".parse().unwrap(), settings);
        let new = draining(new, &fixture, d.address);
        mirror(pool, Some(new.holder.digest)).await;
        let handover = take(pool, &new).await;
        let other = format!("\\x{}", "07".repeat(32));
        run(
            pool,
            &format!("UPDATE instance_security_policy SET audit_sink_config_digest = '{other}'"),
        )
        .await;
        let deadline = Instant::now() + Duration::from_secs(30);
        assert_eq!(new.drain(&handover, deadline).await, Drain::Failed);
        let logs = capture.logs();
        assert!(logs.contains("step=\"lease_lost\""), "{logs}");
        assert_eq!(sequences(&d.reports().await[1].data).len(), 2);
        db.drop().await;
    }

    /// A failed drain is one redacted alert, and the handover goes on.
    #[tokio::test(flavor = "current_thread")]
    #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
    async fn a_failed_drain_alerts_once_and_the_handover_goes_on() {
        let capture = Capture::start();
        let db = Db::create().await;
        let pool = db.pool();
        let fixture = Fixture::load();
        let behaviours = vec![Behaviour::Clean, Behaviour::CloseEarly];
        let d = Acceptors::start(&fixture, "server_localhost", behaviours).await;
        forwarded_under_d(pool, &fixture, d.address).await;
        append(pool, "success").await;
        let new = forwarder(pool, &fixture, "127.0.0.1:9".parse().unwrap(), quick());
        let mut new = draining(new, &fixture, d.address);
        mirror(pool, Some(new.holder.digest)).await;
        assert_eq!(new.run_once().await, Cycle::HandedOver { anchor: 5 });
        assert_eq!(cursor_row(pool).await.acked_sequence, 4);
        let logs = capture.logs();
        assert_eq!(
            logs.matches("alert=\"audit_sink.previous_drain_failed\"")
                .count(),
            1,
            "{logs}"
        );
        assert!(logs.contains("step=\"drain\" through=3 anchor=5"), "{logs}");
        assert!(logs.contains("drain=\"failed\""), "{logs}");
        for needle in ["127.0.0.1", "localhost", &fixture.sentinel()] {
            assert!(!logs.contains(needle), "{needle}: {logs}");
        }
        db.drop().await;
    }

    /// A previous sink that never answers is given up at the drain's
    /// bound, well within the cycle and the lease.
    #[tokio::test(flavor = "current_thread")]
    #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
    async fn a_stalled_previous_sink_is_given_up_at_the_drain_bound() {
        let capture = Capture::start();
        let db = Db::create().await;
        let pool = db.pool();
        let fixture = Fixture::load();
        // One stall for each drain below: an acceptor that answers no
        // further connection would end the second one on its own.
        let behaviours = vec![Behaviour::Clean, Behaviour::Stall, Behaviour::Stall];
        let d = Acceptors::start(&fixture, "server_localhost", behaviours).await;
        let old = forwarded_under_d(pool, &fixture, d.address).await;
        let settings = Settings {
            drain_total: Duration::from_millis(300),
            ..quick()
        };
        let new = forwarder(pool, &fixture, "127.0.0.1:9".parse().unwrap(), settings);
        let mut new = draining(new, &fixture, d.address);
        mirror(pool, Some(new.holder.digest)).await;
        let started = Instant::now();
        assert_eq!(new.run_once().await, Cycle::HandedOver { anchor: 4 });
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "{:?}",
            started.elapsed()
        );
        let logs = capture.logs();
        assert!(
            logs.contains("step=\"timeout\" through=3 anchor=4"),
            "{logs}"
        );
        // The cycle's deadline bounds it too.
        let handover = Handover {
            from: Acked {
                sequence: 3,
                hash: None,
            },
            digest: old.holder.digest,
            anchor: Anchor {
                sequence: 4,
                prev_hash: None,
            },
        };
        new.settings.drain_total = Duration::from_secs(30);
        let deadline = Instant::now() + Duration::from_millis(200);
        let started = Instant::now();
        assert_eq!(new.drain(&handover, deadline).await, Drain::Failed);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "{:?}",
            started.elapsed()
        );
        db.drop().await;
    }

    /// An event the drain cannot frame ends the drain after the events
    /// before it, not the handover; the new stream starts at the anchor.
    #[tokio::test(flavor = "current_thread")]
    #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
    async fn an_unframeable_event_ends_the_drain_not_the_handover() {
        let capture = Capture::start();
        let db = Db::create().await;
        let pool = db.pool();
        let fixture = Fixture::load();
        let d = Acceptors::start(&fixture, "server_localhost", vec![Behaviour::Clean; 2]).await;
        let e = Acceptor::start(&fixture, "server_localhost", None, Behaviour::Clean).await;
        forwarded_under_d(pool, &fixture, d.address).await;
        append(pool, "success").await;
        append(pool, &"x".repeat(9000)).await;
        let new = forwarder(pool, &fixture, e.address, quick());
        let mut new = draining(new, &fixture, d.address);
        mirror(pool, Some(new.holder.digest)).await;
        assert_eq!(new.run_once().await, Cycle::HandedOver { anchor: 6 });
        let logs = capture.logs();
        assert!(
            logs.contains(
                "step=\"stalled\" through=4 anchor=6 sequence=5 reason=\"frame_too_large\""
            ),
            "{logs}"
        );
        // `skipped` counts what the new sink does not get, 4 included,
        // which the previous sink did confirm.
        assert!(logs.contains("from=3 skipped=2 drain=\"failed\""), "{logs}");
        assert!(!logs.contains("audit_sink.stalled"), "{logs}");
        let six = Cycle::Forwarded {
            through: 6,
            events: 1,
            caught_up: true,
        };
        assert_eq!(new.run_once().await, six);
        assert_eq!(sequences(&d.reports().await[1].data), [4]);
        assert_eq!(sequences(&e.report().await.data), [6]);
        db.drop().await;
    }

    /// No previous sink, or one whose digest is not the cursor's: nothing
    /// is drained (the second is logged), and the handover goes on.
    #[tokio::test(flavor = "current_thread")]
    #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
    async fn only_the_previous_sink_the_cursor_was_under_is_drained() {
        let capture = Capture::start();
        let db = Db::create().await;
        let pool = db.pool();
        let fixture = Fixture::load();
        let d = Acceptor::start(&fixture, "server_localhost", None, Behaviour::Clean).await;
        forwarded_under_d(pool, &fixture, d.address).await;
        // Port 9 refuses: a drain there would fail, and be alerted.
        let e = "127.0.0.1:9".parse().unwrap();
        let elsewhere = "127.0.0.2:9".parse().unwrap();
        let mut absent = forwarder(pool, &fixture, e, quick());
        let mut other = draining(forwarder(pool, &fixture, e, quick()), &fixture, elsewhere);
        mirror(pool, Some(other.holder.digest)).await;
        let handover = take(pool, &absent).await;
        let deadline = Instant::now() + Duration::from_secs(30);
        assert_eq!(absent.drain(&handover, deadline).await, Drain::Absent);
        assert_eq!(other.drain(&handover, deadline).await, Drain::OtherDigest);
        absent.release().await;
        assert_eq!(other.run_once().await, Cycle::HandedOver { anchor: 4 });
        let logs = capture.logs();
        assert!(logs.contains("drain=\"other_digest\""), "{logs}");
        assert!(logs.contains("WARN"), "{logs}");
        assert!(!logs.contains("previous_drain_failed"), "{logs}");
        assert_eq!(frames_of(&d.report().await.data).len(), 3);
        db.drop().await;
    }
}
