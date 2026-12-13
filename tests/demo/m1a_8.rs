//! Demo journey M1a-8 (docs/proposals/demo-walkthroughs.md §1, M1a,
//! optional): the replay primitive: one single-use proof, two replicas,
//! one committed consumption. The viewer sees two replicas present the same proof of a
//! `single_use` source and exactly one of them consume it, the other
//! refused as a replay. It maps to A24's M1a stage ("consume primitive: one
//! consumption across replica pools; replay and store failure denied
//! (registry API)"), as `security::a24` tests it: the same
//! `registry::consume_assertion`, the same replica harness
//! (`skyoauth_scenarios::rep`), and the source, proofs and stored rows of
//! `security::consume_fixture`, which A24 uses too. It is a walk-through,
//! not evidence: these tests are not scenario tests, no name in them
//! matches `a\d\d_` and no stage lists them; A24's own tests stay the
//! proof.
//!
//! Library level, with captioned library calls as `command` records (the
//! consume runs at the token exchange, M2; the registry primitive is what
//! M1a has), against a fresh test database, with two replicas: each a pool
//! of one connection, one backend session, as one service replica with its
//! own pool would be ([`Replicas`]). `Consumed` means the caller may issue,
//! `Replay` that it denies:
//!
//! 1. the setup: a tenant, the instance bootstrapped with the committed
//!    test recovery key (its public key; the seed is never shown), the
//!    egress allowlist entry of the source's discovery URL through the
//!    audited writer, and one `single_use` source (`on_demand_jwt` on
//!    `oidc_discovery`); then the two replicas;
//! 2. a **staged** order, built so, not a race: the first replica consumes
//!    proof 1 in an open transaction (`Consumed`); the second replica
//!    presents proof 1 and is observed blocked behind the first one's
//!    transaction ([`rep::wait_until_blocked`], with the first replica's
//!    backend PID, which no record shows); the first commits, and the
//!    second's consume returns `Replay`. The key has one row, the first
//!    replica's, and both replicas presenting proof 1 again get `Replay`;
//! 3. the same staging with proof 2, but the first replica rolls back: the
//!    key is freed, and the second replica's consume returns `Consumed`;
//!    the key has one row, the second replica's;
//! 4. a **free** race, [`ROUNDS`] rounds, a new proof each: both replicas
//!    present the same proof, under the same digest-key version and with
//!    the same times, released together ([`Replicas::race`]). The stored
//!    row is then the same whichever replica wins, and the transcript
//!    shows only the outcomes as a multiset (one `Consumed`, one `Replay`)
//!    and the one row; it never says which replica won.
//!
//! In the staged order each replica stamps the proof with its own clock
//! (the second one second later), so the stored row tells which replica
//! wrote it: the journey asserts it is the replica the staging names.
//!
//! The journey asserts every outcome as it goes, so it fails, whatever its
//! golden says, if a replay is not refused (both replicas consume), if the
//! staged order is not the one shown (the second replica is not seen
//! blocked behind the first alone within [`rep::DEADLINE`], the observer
//! sees a row for the key while it waits, the second replica's consume
//! has returned, or the first does not consume),
//! if a rollback does not free the key, or if any key has other than one
//! row.
//!
//! # Why the races are free and symmetric, and the named winner is staged
//!
//! A free race's winner is not deterministic, and a golden transcript must
//! be. Forcing the order with A24's pattern (a holder session consumes in an
//! open transaction and two replicas queue behind it) does not name a
//! winner either: `consume_assertion` is `INSERT ... ON CONFLICT DO
//! NOTHING`, and both waiters wait on the holder's transaction ID, not on
//! each other; when the holder rolls back, both wake together and race
//! again. In an experiment of 200 rounds per run (a holder, then two
//! queued waiters R0 and R1, the holder rolling back), R0 won 110 to 127
//! times and R1 73 to 90 times, over three runs on one machine; the bias
//! varies between machines (a reviewer measured the opposite one), and
//! only that both win some rounds matters. So no record names the
//! winner of a race (not its index, not a digest-key version written by
//! it); the one named order is the staged one of steps 2 and 3, with one
//! waiter, which is deterministic by construction.
//!
//! No record holds a backend PID, a timing, the output of
//! `pg_blocking_pids` or any value of the database URL. Nothing sleeps:
//! the only wait is [`rep::wait_until_blocked`]'s bounded poll, and the
//! staged consumes run under twice [`rep::DEADLINE`]. The wait is checked,
//! not trusted: once the second replica is seen blocked, and before the
//! first replica ends its transaction, `staged` takes an observation, a
//! value it returns ([`Seen`]): the second replica's blockers as
//! `pg_blocking_pids` reports them, the key's rows that the observer's own
//! connection can see (a plain read of committed rows, independent of the
//! lock catalog and of the wait helper), and whether the second replica's
//! consume had returned. The journey asserts it ([`waiting_line`]: the
//! first replica's backend alone, no row, not returned) and derives the
//! waiting line from it: the blockers name the replica waited behind, the
//! rows say the transaction is open, the pending consume says waiting. No
//! record shows any of these values; the line is the golden's text only
//! when the observation is the expected one.
//!
//! Deleting the observation leaves `staged` no [`Seen`] to return (a
//! compile error), and dropping its use as well drops the waiting line
//! (the golden fails). Deleting the wait alone leaves the observation
//! racing the block, which the blockers assertion catches in most runs
//! (39 of 40 in a review trial); a run where it does not still saw the
//! real block.
//!
//! Ending the first transaction before the wait fails the wait's deadline,
//! and an observation taken after it ends fails the assertions (a blocker
//! set without the first replica, a visible row after a commit, a returned
//! consume). What survives, by design, is a mutant that fabricates the
//! observation (writes the expected [`Seen`], or the literal line, without
//! observing): the second replica gets the same outcome either way and the
//! stored rows are the same, so only the observation tells the staged order
//! from an immediate end, and a test cannot tell a fabricated one from a
//! real one.
//!
//! Every ID comes from one `SequentialIds` (seed 0), every time from the
//! fixed clock of `security::consume_fixture`, and every replay key from
//! [`replay_key`] (one per scenario and round), so two runs give the same
//! transcript ([`two_runs_give_byte_identical_transcripts`]); the golden
//! test ([`the_transcript_matches_its_golden`]) compares with
//! `tests/demo/golden/m1a/m1a-8.jsonl` (`runner::finish`).
//!
//! Not shown: the M2 stage (issuance at the exchange, one issuance across
//! grants, a missing `jti`), a set of digest-key versions
//! (`consume_assertion_set`) and the store failures, which A24 tests.

use skyoauth_scenarios::{
    pg::TestDb,
    rep::{self, Replicas},
};
use skyoauth_service::admin::{self, AdminRequest, EgressEntryCreate};
use skyoauth_service::ids::{IdGenerator, IdKind, test_support::SequentialIds};
use skyoauth_service::operation::Gated;
use skyoauth_service::persistence::{
    PgPool,
    registry::{
        self, BootstrapRequest, Consumption, EgressPurpose, NewConsumedAssertion, NewTenant,
        RegistryError, Status, bootstrap_instance,
    },
};
use sqlx::Connection;
use std::sync::atomic::{AtomicBool, Ordering};

use super::m1a_9::test_recovery_public_key;
use super::redaction::Secrets;
use super::runner::{self, Journey, Transcript, count};
use crate::security::consume_fixture::{
    Row, T0, at, consumed_by, consumption, key_rows, rows, single_use_source, stored,
};
use crate::security::source_rows;

/// The journey's ids and title (§6.1, §6.2).
pub(super) static JOURNEY: Journey = Journey {
    milestone: "M1a",
    id: "M1a-8",
    title: "One single-use proof, two replicas, one committed consumption",
};

/// The instance's ID, a UUIDv7 (IR-057); not shown.
const INSTANCE_ID: &str = "019a9f3c-5b2e-7c41-9d8e-000000000008";
/// The canonical public identity of the bootstrapped `security_admin`.
const FIRST_KEY: &str = "spki-sha256:demo-first-operator";
/// The one digest-key version every proof is consumed under.
const VERSION: &str = "dk_1";
/// The free race's rounds, a new proof each.
const ROUNDS: u8 = 8;

/// The scenarios, each with replay keys of its own ([`replay_key`]).
const COMMITTED: u8 = 1;
const ROLLED_BACK: u8 = 2;
const FREE_RACE: u8 = 3;

/// The 32-byte replay key digest of `round` of `scenario`: `0x08` in every
/// byte but the last two, which are the scenario and the round, so every
/// (scenario, round) has a key of its own in the journey's database.
fn replay_key(scenario: u8, round: u8) -> Vec<u8> {
    let mut digest = vec![0x08; 32];
    digest[30] = scenario;
    digest[31] = round;
    digest
}

fn new_id(ids: &SequentialIds, kind: IdKind) -> String {
    ids.new_id(kind).expect("a sequential ID")
}

/// A consume's outcome as a transcript shows it.
fn shown(outcome: &Result<Consumption, RegistryError>) -> &'static str {
    match outcome {
        Ok(Consumption::Consumed) => "Consumed",
        Ok(Consumption::Replay) => "Replay",
        Err(_) => "a registry error",
    }
}

/// The shown outcome, after asserting it is `expected`.
#[track_caller]
fn expect(
    what: &str,
    outcome: &Result<Consumption, RegistryError>,
    expected: Consumption,
) -> &'static str {
    let actual = shown(outcome);
    assert!(
        matches!(outcome, Ok(consumption) if *consumption == expected),
        "{what}: {actual}, where {} was expected",
        shown(&Ok(expected))
    );
    actual
}

/// The one row of `new`'s key, after asserting that it is exactly `new` as
/// stored, written by `writer`.
#[track_caller]
fn one_row_line(what: &str, rows: &[Row], new: &NewConsumedAssertion, writer: &str) -> String {
    assert!(
        rows.len() == 1,
        "{what}: the key has {} rows, where exactly one was expected",
        rows.len()
    );
    assert!(
        rows == [stored(new)],
        "{what}: the key's one row is not {writer}'s"
    );
    format!("1 row for the key, {writer}'s")
}

/// What the observer saw in a staged consume once the second replica was
/// seen blocked, before the first replica ended its transaction. Printed
/// nowhere (no record holds a PID or the output of `pg_blocking_pids`):
/// the waiting line is derived from it ([`waiting_line`]), so a staging
/// that does not observe has no line to show.
struct Seen {
    /// `pg_blocking_pids` of the second replica's backend.
    blockers: Vec<i32>,
    /// The key's `consumed_assertion` rows visible to the observer's own
    /// connection, which sees only committed rows.
    visible: usize,
    /// Whether the second replica's consume had returned, read last, just
    /// before the first replica ends its transaction.
    returned: bool,
}

/// A staged consume's results.
struct Staged {
    /// The first replica's outcome inside its transaction, as shown after
    /// asserting it is `Consumed` (before the second replica starts).
    held: &'static str,
    /// What the observer saw while the second replica waited.
    seen: Seen,
    /// The second replica's outcome.
    waited: Result<Consumption, RegistryError>,
}

/// A staged consume of one proof by the two replicas: the first replica
/// consumes `first` in an open transaction; the second presents `second`
/// (the same key) and is observed blocked behind the first replica's
/// transaction ([`Seen`], asserted by [`waiting_line`]); then the first
/// commits (`commit`) or rolls back. Bounded by twice [`rep::DEADLINE`], so
/// the wait's own deadline fails first; never sleeps.
async fn staged(
    observer: &PgPool,
    replicas: &Replicas,
    pids: &[i32],
    first: &NewConsumedAssertion,
    second: &NewConsumedAssertion,
    commit: bool,
) -> Staged {
    let [first_pool, second_pool] = replicas.pools() else {
        unreachable!("two replicas")
    };
    let &[first_pid, second_pid] = pids else {
        unreachable!("two replicas")
    };
    let mut connection = first_pool.acquire().await.unwrap();
    let mut transaction = Connection::begin(&mut *connection).await.unwrap();
    let held = expect(
        "the first replica, holding",
        &registry::consume_assertion(&mut *transaction, first).await,
        Consumption::Consumed,
    );
    // Set when the second replica's consume returns: the wait below is real
    // only if the consume is still pending once it has been seen blocked.
    let second_done = AtomicBool::new(false);
    let end = async {
        rep::wait_until_blocked(observer, &[second_pid], first_pid).await;
        let blockers: Vec<i32> = sqlx::query_scalar("SELECT unnest(pg_blocking_pids($1))")
            .bind(second_pid)
            .fetch_all(observer)
            .await
            .unwrap();
        let visible = key_rows(
            observer,
            &first.tenant_id,
            &first.trust_source_id,
            &first.replay_key_digest,
        )
        .await
        .len();
        let seen = Seen {
            blockers,
            visible,
            returned: second_done.load(Ordering::SeqCst),
        };
        if commit {
            transaction.commit().await.unwrap();
        } else {
            transaction.rollback().await.unwrap();
        }
        seen
    };
    let (waited, seen) = tokio::time::timeout(2 * rep::DEADLINE, async {
        tokio::join!(
            async {
                let outcome = registry::consume_assertion(second_pool, second).await;
                second_done.store(true, Ordering::SeqCst);
                outcome
            },
            end
        )
    })
    .await
    .unwrap_or_else(|_| panic!("the staged consume did not end in time"));
    Staged { held, seen, waited }
}

/// The transcript's name of the replica whose backend is `pid`.
fn replica_name(pids: &[i32], pid: i32) -> &'static str {
    match pids.iter().position(|&known| known == pid) {
        Some(0) => "the first replica",
        Some(1) => "the second replica",
        _ => "another backend",
    }
}

/// The waiting line of a staged consume, after asserting what the observer
/// saw: the first replica's backend is the second's only blocker, the
/// first replica's consume is not committed (the key has no row the
/// observer can see), and the second's consume has not returned. The line
/// is derived from the observation, not written as a literal: the blockers
/// name the replica it waits behind, the visible rows say the transaction
/// is open, and the pending consume says waiting, so it is the golden's
/// text only when the observation is the expected one.
#[track_caller]
fn waiting_line(what: &str, seen: &Seen, pids: &[i32]) -> String {
    assert!(
        seen.blockers == pids[..1],
        "{what}: the second replica is blocked by {} backends, where only the first replica's was expected",
        seen.blockers.len()
    );
    assert!(
        seen.visible == 0,
        "{what}: the observer saw {} rows for the key while the second replica waited, where none was expected (the first replica's consume is uncommitted)",
        seen.visible
    );
    assert!(
        !seen.returned,
        "{what}: the second replica's consume returned while the first replica still held the key"
    );
    let state = if seen.returned { "returned" } else { "waiting" };
    let behind: Vec<&str> = seen
        .blockers
        .iter()
        .map(|&pid| replica_name(pids, pid))
        .collect();
    let open = if seen.visible == 0 {
        "open"
    } else {
        "committed"
    };
    format!(
        "{state}: seen blocked behind {}'s {open} transaction (pg_blocking_pids)",
        behind.join(" and ")
    )
}

/// Runs the journey on `pool` (a fresh test database `db`) and returns its
/// transcript and the replicas' pools. Panics on any outcome the journey
/// does not expect.
async fn journey(db: &TestDb, pool: &PgPool) -> (Transcript, Vec<PgPool>) {
    let ids = SequentialIds::new();
    let mut t = Transcript::new(&JOURNEY);
    t.caption("A single_use proof is consumed once: two replicas present it, and exactly one consumption commits");
    t.note(
        "Captioned library calls at the registry: Consumed means the caller may issue, Replay that it denies;\n\
         the issuance itself is the token exchange of M2",
    );

    // 1. The setup.
    t.caption(
        "Setup: a tenant, the bootstrapped instance, an egress entry and a single_use source",
    );
    let tenant = new_id(&ids, IdKind::Tenant);
    t.command("registry::test_support::create_tenant(name: \"example\")");
    registry::test_support::create_tenant(
        pool,
        &NewTenant {
            id: tenant.clone(),
            name: "example".into(),
            secret_namespace: "ns_example".into(),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    t.output(&[format!("tenant: {tenant}"), "status: enabled".into()]);

    let (first_admin, first_credential, first_binding, bootstrap_event) = (
        new_id(&ids, IdKind::AdminIdentity),
        new_id(&ids, IdKind::AdminCredential),
        new_id(&ids, IdKind::AdminRoleBinding),
        new_id(&ids, IdKind::AuditEvent),
    );
    t.command("registry::bootstrap_instance(first security_admin, the TEST-ONLY recovery key \"recovery\")");
    let recovery_public_key = test_recovery_public_key();
    let mut transaction = pool.begin().await.unwrap();
    bootstrap_instance(
        &mut transaction,
        &BootstrapRequest {
            instance_id: INSTANCE_ID,
            admin_id: &first_admin,
            credential_id: &first_credential,
            public_identity: FIRST_KEY,
            trust_anchor_ref: "deployment/operator-ca",
            binding_id: &first_binding,
            recovery_public_key: &recovery_public_key,
            audit_event_id: &bootstrap_event,
            now: at(T0),
        },
    )
    .await
    .unwrap();
    transaction.commit().await.unwrap();
    t.output(&[
        format!("security_admin: {first_admin}"),
        "recovery key: the public key of recovery.test-key.json (its seed is never shown)".into(),
    ]);

    let source = single_use_source(&tenant, &new_id(&ids, IdKind::TrustSource), "github");
    let discovery = source.discovery_url.clone().expect("a discovery URL");
    t.command("admin::create_egress_entry(purpose: oidc_discovery, destination: the source's discovery URL)");
    let mut transaction = pool.begin().await.unwrap();
    let outcome = admin::create_egress_entry(
        &mut transaction,
        &AdminRequest {
            public_identity: FIRST_KEY,
            ids: &ids,
            now: at(T0),
        },
        &EgressEntryCreate {
            purpose: EgressPurpose::OidcDiscovery,
            exact_destination: discovery.clone(),
            status: Status::Enabled,
        },
        true,
    )
    .await;
    transaction.commit().await.unwrap();
    // The gate is off: the create applies at once.
    let entry = match outcome {
        Ok(Gated::Applied(entry)) => entry,
        other => panic!("the egress entry: {other:?}"),
    };
    t.output(&[
        format!("egress entry: {}", entry.row.id),
        format!("destination: {discovery}"),
        format!("status: {}", entry.row.status.as_str()),
    ]);

    t.command(
        "registry::test_support::create_trust_source(oidc_discovery, on_demand_jwt, replay_mode: single_use)",
    );
    let row = registry::test_support::create_trust_source(pool, &source)
        .await
        .unwrap();
    assert!(
        row == source_rows::stored(&source, 1),
        "the source was not written as requested"
    );
    t.output(&[
        format!("id: {}", row.id),
        format!("name: {}", row.name),
        format!("kind: {}", row.kind.as_str()),
        format!("exact_issuer: {}", row.exact_issuer),
        format!("assertion_profile: {}", row.assertion_profile.as_str()),
        format!("replay_mode: {}", row.replay_mode.as_str()),
        format!("status: {}", row.status.as_str()),
    ]);
    let proof = |scenario: u8, round: u8| {
        consumption(&tenant, &row.id, replay_key(scenario, round), VERSION)
    };

    t.caption(
        "Two replicas: each its own pool of one connection, as two service replicas would be",
    );
    t.command("rep::Replicas::start(2)");
    let replicas = Replicas::start(db, 2).await;
    let pids = replicas.backend_pids().await;
    assert!(
        pids.len() == 2 && pids[0] != pids[1],
        "two backend sessions"
    );
    t.output(&[
        "the first replica and the second replica: one connection each, one backend session each",
        "the same database, the same source",
    ]);

    // 2. Staged: the first replica holds, the second waits, the first commits.
    t.caption(
        "Staged, not a race: the first replica consumes proof 1 and holds its transaction open",
    );
    let first = proof(COMMITTED, 0);
    // The second replica's clock is one second later: the row tells the two
    // apart.
    let second = NewConsumedAssertion {
        consumed_at: at(T0 + 1),
        ..first.clone()
    };
    let Staged { held, seen, waited } = staged(pool, &replicas, &pids, &first, &second, true).await;
    t.command("first replica: BEGIN; registry::consume_assertion(proof 1)");
    t.output(&[format!(
        "{held}, in a transaction still open: it may issue only once that commits"
    )]);
    t.command("second replica: registry::consume_assertion(proof 1)");
    t.output(&[waiting_line("proof 1", &seen, &pids)]);
    t.caption("The first replica commits; the second replica's consume then returns Replay");
    t.command("first replica: COMMIT");
    t.output(&[
        "the first replica's consume is committed: it may issue".to_owned(),
        format!(
            "second replica: {}: refused, it may not issue",
            expect("the second replica, proof 1", &waited, Consumption::Replay)
        ),
    ]);
    let digest = &first.replay_key_digest;
    t.command("read back: the consumed_assertion rows of proof 1's key");
    let committed = key_rows(pool, &tenant, &row.id, digest).await;
    t.output(&[
        one_row_line("proof 1", &committed, &first, "the first replica"),
        "committed consumptions for proof 1: 1".into(),
    ]);

    t.caption("Later, both replicas present proof 1 again: both refused");
    t.command("rep::Replicas::race(both replicas: registry::consume_assertion(proof 1))");
    let again = first.clone();
    let outcomes = replicas
        .race(move |_, mut connection| {
            let new = again.clone();
            async move { registry::consume_assertion(&mut *connection, &new).await }
        })
        .await;
    let first_again = expect("the first replica again", &outcomes[0], Consumption::Replay);
    let second_again = expect(
        "the second replica again",
        &outcomes[1],
        Consumption::Replay,
    );
    let still = key_rows(pool, &tenant, &row.id, digest).await;
    t.output(&[
        format!("first replica: {first_again}: refused"),
        format!("second replica: {second_again}: refused"),
        one_row_line("proof 1, replayed", &still, &first, "the first replica"),
    ]);

    // 3. Staged again: the first replica rolls back.
    t.caption("Staged again with proof 2, and this time the first replica rolls back");
    let first = proof(ROLLED_BACK, 0);
    let second = NewConsumedAssertion {
        consumed_at: at(T0 + 1),
        ..first.clone()
    };
    let Staged { held, seen, waited } =
        staged(pool, &replicas, &pids, &first, &second, false).await;
    t.command("first replica: BEGIN; registry::consume_assertion(proof 2)");
    t.output(&[format!(
        "{held}, in a transaction still open: it may issue only once that commits"
    )]);
    t.command("second replica: registry::consume_assertion(proof 2)");
    t.output(&[waiting_line("proof 2", &seen, &pids)]);
    t.command("first replica: ROLLBACK");
    t.output(&[
        "the first replica's consume is undone: nothing is consumed by it".to_owned(),
        format!(
            "second replica: {}: the key was freed; it may issue",
            expect(
                "the second replica, proof 2",
                &waited,
                Consumption::Consumed
            )
        ),
    ]);
    t.command("read back: the consumed_assertion rows of proof 2's key");
    let rolled_back = key_rows(pool, &tenant, &row.id, &first.replay_key_digest).await;
    t.output(&[
        one_row_line("proof 2", &rolled_back, &second, "the second replica"),
        "committed consumptions for proof 2: 1".into(),
    ]);

    // 4. The free race.
    t.caption(format!(
        "A free race: both replicas present the same proof at once, {} rounds, a new proof each",
        runner::decimal(u64::from(ROUNDS))
    ));
    t.note(
        "Both present the same proof under the same digest-key version, so the row is the same whoever wins;\n\
         the winner is whichever replica PostgreSQL ordered first, and is not shown",
    );
    let (from, to) = (3, 2 + u64::from(ROUNDS));
    t.command(format!(
        "rep::Replicas::race(both replicas: registry::consume_assertion(proof N)), N = {} to {}",
        runner::decimal(from),
        runner::decimal(to)
    ));
    let mut lines = Vec::new();
    for round in 0..ROUNDS {
        let new = proof(FREE_RACE, round);
        let racing = new.clone();
        let outcomes = replicas
            .race(move |_, mut connection| {
                let new = racing.clone();
                async move { registry::consume_assertion(&mut *connection, &new).await }
            })
            .await;
        assert!(outcomes.len() == 2, "two outcomes");
        let consumed = consumed_by(outcomes).len();
        assert!(
            consumed == 1,
            "round {round}: {consumed} replicas consumed, where exactly one was expected"
        );
        let label = format!("proof {}", runner::decimal(from + u64::from(round)));
        let key = key_rows(pool, &tenant, &row.id, &new.replay_key_digest).await;
        assert!(
            key.len() == 1,
            "{label}: the key has {} rows, where exactly one was expected",
            key.len()
        );
        assert!(
            key == [stored(&new)],
            "{label}: the key's one row is not the proof's own"
        );
        lines.push(format!(
            "{label}: Consumed {}, Replay {}; rows for the key: {}; committed consumptions: {}",
            runner::decimal(u64::try_from(consumed).unwrap()),
            runner::decimal(u64::try_from(2 - consumed).unwrap()),
            runner::decimal(u64::try_from(key.len()).unwrap()),
            runner::decimal(u64::try_from(consumed).unwrap()),
        ));
    }
    t.output(&lines);

    let total = rows(pool).await;
    let proofs = 2 + usize::from(ROUNDS);
    assert!(
        total.len() == proofs,
        "{} rows in all, where one per proof was expected",
        total.len()
    );
    t.command("read back: every consumed_assertion row");
    t.output(&[format!(
        "{} rows for {} proofs: one row, one committed consumption per proof",
        count(i64::try_from(total.len()).unwrap()),
        count(i64::try_from(proofs).unwrap())
    )]);
    t.caption(
        "One single-use proof: exactly one consumption commits for each proof, whatever the schedule",
    );
    (t, replicas.into_pools())
}

/// The journey on a fresh test database, with the secrets of that run.
async fn run() -> (Transcript, Secrets) {
    let db = TestDb::create().await;
    let pool = db.pool().await;
    let (transcript, replicas) = journey(&db, &pool).await;
    let secrets = Secrets::for_database(&db);
    db.drop([pool].into_iter().chain(replicas)).await;
    (transcript, secrets)
}

/// The journey's transcript passes the format and redaction checks, is
/// written to `SKYOAUTH_DEMO_OUT` when that is set, and equals the
/// committed golden `tests/demo/golden/m1a/m1a-8.jsonl` (or is written as
/// it with `SKYOAUTH_DEMO_BLESS=1`). Multi-thread: the replicas run in
/// parallel.
#[tokio::test(flavor = "multi_thread")]
async fn the_transcript_matches_its_golden() {
    let (transcript, secrets) = run().await;
    runner::finish(&transcript, &secrets);
}

/// Two runs on two fresh databases give byte-identical transcripts (§6.6),
/// although each free race's winner may differ between them.
#[tokio::test(flavor = "multi_thread")]
async fn two_runs_give_byte_identical_transcripts() {
    let (first, first_secrets) = run().await;
    let (second, second_secrets) = run().await;
    runner::assert_identical(&first, &second, &[&first_secrets, &second_secrets]);
}
