//! Demo journey M1a-4 (docs/proposals/demo-walkthroughs.md §1, M1a): a
//! widening write needs a second approver. The viewer sees the toggle
//! (`widening_second_approver`), a gated keyset version and a gated trust
//! source each go pending at the first actor's request and change nothing,
//! the requester and an operator without instance `security_admin`
//! refused as approvers, and a distinct `security_admin`'s approval apply
//! the change and its audit events in one transaction. It maps to A48, A04
//! and A05 (not A37, the predicate row), partially, as `security::a48`,
//! `security::a04` and `security::a05` test them, with the same call
//! shapes. It is a walk-through, not evidence: these tests are not scenario
//! tests, no name in them matches `a\d\d_` and no stage lists them; those
//! modules' tests stay the proof.
//!
//! Library level: captioned calls of the second-approver flow
//! ([`skyoauth_service::operation`]: `submit_widening_toggle`,
//! `prepare_approval`, `approve_operation`, `cancel_operation`,
//! `reject_operation`) and of its gated requests
//! ([`skyoauth_service::trust`]: `validate_upload`,
//! `submit_create_version`, `submit_create_source`), plus two reads of the
//! admin router (`admin_http::admin_router`, served nowhere until S7b): the
//! S4a operation reads and the instance security policy's read, driven
//! through `security::wire_fixture::get_with`, which hands the router an
//! *already-verified* peer identity. Against a fresh test database:
//!
//! 1. the setup: the instance bootstrapped with the committed test
//!    recovery key (its public key; the seed is never shown), a tenant, a
//!    second instance `security_admin` and the tenant's `trust_admin` (the
//!    bare writers, as every scenario fixture writes operators), two egress
//!    allowlist entries and the tenant's keyset with its first version
//!    (`signing-a`, day 0 to day 30), each applied at once while
//!    `widening_second_approver` is off (outcome `success_widening`);
//! 2. the toggle (A48): the policy read on the wire; the first
//!    `security_admin` asks to turn it on, which goes pending and changes
//!    no table but the operation, its event and the chain's head; the second
//!    `security_admin` reads the operation on the wire; the requester's own
//!    approval is `SelfApproval` and the `trust_admin`'s `Unauthorized`,
//!    with nothing written; the second `security_admin` approves, echoing
//!    the digest and revision it read: before the commit another connection
//!    still reads the old policy and a pending operation, after it the
//!    policy is on at revision 2, the operation `applied`, and the approve
//!    event and the policy's update event are in the chain; approving
//!    again is `NotApprovable(Consumed)`. Turning it off again (widening,
//!    acknowledged) goes pending as well and is rejected by the second
//!    `security_admin`, so the policy stays on;
//! 3. a gated keyset version (A04, A05): an upload with a private member
//!    is refused at Stage A, before any transaction; the rotation key
//!    `signing-b` (from day 20) goes pending, no version is written, and
//!    the operation's plan, read on the wire by the requesting `trust_admin`,
//!    holds the public projection only (the upload's `use` dropped); the
//!    `trust_admin` cannot approve
//!    it (`Unauthorized`), the first `security_admin` approves it, and the
//!    keyset then has both versions, whose windows overlap from day 20 to
//!    day 30, with its ID and the first version unchanged;
//! 4. a gated trust source (A05): a `partner-ci` source goes pending; its
//!    egress entry is disabled (not widening: applied at once), so the
//!    second `security_admin`'s approval is refused with
//!    `ApprovalError::Source(EgressNotAllowed)` naming `discovery_url`,
//!    nothing written and the operation still pending; the `trust_admin`
//!    cancels it; a `release-ci` source on a listed destination goes
//!    pending, and the second `security_admin`'s approval writes it and
//!    leaves its operation `applied`.
//!
//! After every request and approval, [`delta`] compares every table of the
//! database (its rows, as text, and their count) and the audit chain with
//! the ledger taken before it ([`crate::security::ledger`]) and fails the
//! journey unless exactly the tables it names changed: a pending request,
//! a cancel and a reject change only `administrative_operation`,
//! `audit_event` and `audit_chain_head`, and an approval those and its
//! target's table. A refusal
//! leaves every table as it was ([`unchanged_line`]). Every transaction is
//! committed whatever the call returned (as `security::a48` does), so a
//! savepoint's leftovers would show.
//!
//! The journey asserts every outcome as it goes, so it fails, whatever its
//! golden says, if a request applies at once or a refusal turns into
//! another, if a pending request or a refused approval writes anything, if
//! an approval applies anything but its plan, or if a read on the wire
//! answers other than 200 with the operation or policy it names.
//!
//! Every ID comes from one `SequentialIds` (seed 0) and every time from the
//! wire fixture's fixed clock ([`at`], [`FixedClock`]), so two runs give
//! the same transcript ([`two_runs_give_byte_identical_transcripts`]); the
//! golden test ([`the_transcript_matches_its_golden`]) compares with
//! `tests/demo/golden/m1a/m1a-4.jsonl` (`runner::finish`). No digest, key
//! coordinate or fingerprint is printed, and the placeholder value of the
//! private member the refused upload carries is registered as a secret.
//!
//! Not shown: `single_actor_mode` (a deployment setting mirrored at start,
//! under which one `security_admin` acts alone; `security::a48`), the
//! approve, cancel, reject and write routes on the wire (they exist on the
//! admin router, S4-1 to S4-3, but no listener serves it until S7b, and
//! this journey calls the library), an audited operator write and a keyset
//! parent's create (no writer exists for the parent; operators come from
//! the bare writers here), and the egress allowlist writes' own gate (with
//! the gate on, a create or an enable goes pending as an egress operation
//! kind; the journey adds its entries with the gate off).

use std::sync::Arc;
use std::time::SystemTime;

use axum::Router;
use serde_json::{Value, json};
use skyoauth_scenarios::pg::TestDb;
use skyoauth_service::admin::{self, AdminRequest, Audited, EgressEntryCreate};
use skyoauth_service::admin_http::{
    AdminState, INSTANCE_OPERATION, INSTANCE_SECURITY_POLICY, TENANT_OPERATION, admin_router,
};
use skyoauth_service::ids::{IdGenerator, IdKind, test_support::SequentialIds};
use skyoauth_service::jwk::{DEFAULT_ALLOWED_ALGORITHMS, JwkError, JwkSetError, ValidatedKeyset};
use skyoauth_service::operation::{
    Applied, ApprovalEcho, ApprovalError, ApprovalIds, ApprovalScope, Clock, Gated,
    NotApprovableReason, OperationKind, PendingOperation, PreparedApproval, RevokeIds, Submission,
    approve_operation, cancel_operation, prepare_approval, reject_operation,
    submit_widening_toggle,
};
use skyoauth_service::persistence::{
    PgPool,
    registry::{
        self, AdminRole, AssertionProfile, BootstrapRequest, EgressAllowlistEntry, EgressPurpose,
        JsonObject, NewAdminCredential, NewAdminIdentity, NewAdminRoleBinding, NewTenant,
        NewTrustKeyset, NewTrustSource, Page, RegistryError, ReplayMode, Status,
        TrustKeysetVersion, TrustSourceKind, bootstrap_instance,
    },
};
use skyoauth_service::trust::{
    KeysetWriteError, NewKeysetVersion, SourceWriteError, submit_create_source,
    submit_create_version, validate_upload,
};

use super::m1a_9::test_recovery_public_key;
use super::redaction::Secrets;
use super::runner::{self, Journey, Transcript, count};
use crate::security::ledger::{Ledger, assert_unchanged, audit_head, ledger};
use crate::security::source_rows;
use crate::security::wire_fixture::{FixedClock, at, get_with, key};

/// The journey's ids and title (§6.1, §6.2).
pub(super) static JOURNEY: Journey = Journey {
    milestone: "M1a",
    id: "M1a-4",
    title: "A widening write needs a second approver: toggle, keyset, trust source",
};

/// The instance's ID, a UUIDv7 (IR-057); not shown.
const INSTANCE_ID: &str = "019a9f3c-5b2e-7c41-9d8e-000000000004";
/// The seeds of the operators' keys ([`key`]): canonical public
/// identities, the form the acceptor will hand over. No key is printed.
const FIRST: u8 = 0x41;
const SECOND: u8 = 0x42;
const TRUST: u8 = 0x43;
const TRUST_ANCHOR: &str = "deployment/operator-ca";

/// The two partner CIs: their issuers and discovery documents, each with
/// an egress allowlist entry.
const PARTNER_ISSUER: &str = "https://ci.partner.example";
const PARTNER_DISCOVERY: &str = "https://ci.partner.example/.well-known/openid-configuration";
const RELEASE_ISSUER: &str = "https://ci.release.example";
const RELEASE_DISCOVERY: &str = "https://ci.release.example/.well-known/openid-configuration";
/// The audience the sources accept for their proofs.
const PROOF_AUDIENCE: &str = "https://skyoauth.example";

/// The keys of the two versions: the RFC 7517 appendix A.1 P-256 public
/// key and the P-256 point 2G (as `security::a05` and `security::a04`
/// use them). Never printed.
const SIGNING_A: (&str, &str) = (
    "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
    "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM",
);
const SIGNING_B: (&str, &str) = (
    "fPJ7GI0DT36KUjgDBLUaw8CJaeJ38hs1pgtI_EdmmXg",
    "B3dVENuO0EApPZrGn3Qw27p9reY86YIpngS3nSJ4c9E",
);
/// The value of the private `d` the refused upload carries: a placeholder,
/// not a key. Stage A refuses a JWK on the presence of a private member,
/// whatever its value (`skyoauth_service::jwk`), so no real vector is
/// needed. Registered as a secret all the same, so a transcript that
/// echoes the refused upload fails; never printed.
const PRIVATE_D: &str = "placeholder-not-a-private-scalar";

const DAY: u64 = 86_400;

fn new_id(ids: &SequentialIds, kind: IdKind) -> String {
    ids.new_id(kind).expect("a sequential ID")
}

fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| value.to_string()).collect()
}

fn object(value: Value) -> JsonObject {
    match value {
        Value::Object(map) => map,
        other => panic!("not an object: {other}"),
    }
}

/// A time as a transcript shows it: whole days after bootstrap.
fn day(time: SystemTime) -> String {
    let seconds = time
        .duration_since(at(0))
        .expect("after bootstrap")
        .as_secs();
    assert!(seconds.is_multiple_of(DAY), "not a whole day");
    format!("day {}", runner::decimal(seconds / DAY))
}

/// The approve's clock (D28), set by the journey.
struct ApproveClock(SystemTime);

impl Clock for ApproveClock {
    fn now(&self) -> SystemTime {
        self.0
    }
}

/// Unpadded base64url (RFC 4648 §5) of `bytes`: how the router writes a
/// request digest. Compared, never shown.
fn base64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let group = chunk
            .iter()
            .enumerate()
            .fold(0u32, |acc, (i, &b)| acc | (u32::from(b) << (16 - 8 * i)));
        for i in 0..=chunk.len() {
            out.push(char::from(
                ALPHABET[((group >> (18 - 6 * i)) & 0x3f) as usize],
            ));
        }
    }
    out
}

// ---------------------------------------------------------------------------
// What changed

/// The line a transcript shows after a refusal, once every table and the
/// audit chain are found as `before` left them ([`assert_unchanged`]).
/// Panics otherwise.
async fn unchanged_line(pool: &PgPool, what: &str, before: &Ledger) -> String {
    let after = ledger(pool).await;
    assert_unchanged(what, before, &after);
    format!(
        "written: nothing (every table row for row as before; audit chain intact, last sequence {})",
        count(after.head)
    )
}

/// The tables a pending request changes: its operation, its event and the
/// audit chain's head, and nothing else.
const PENDING_TABLES: [&str; 3] = [
    "administrative_operation",
    "audit_chain_head",
    "audit_event",
];

/// What a write changed since `before`: each changed table with its row
/// counts before and after, byte-wise by name, one line each. Panics
/// unless the changed tables are exactly `expected` and the audit chain is
/// intact.
async fn delta(pool: &PgPool, what: &str, before: &Ledger, expected: &[&str]) -> Vec<String> {
    let after = ledger(pool).await;
    assert!(
        after.tables.len() == before.tables.len(),
        "{what}: the tables changed"
    );
    let mut changed = Vec::new();
    let mut names = Vec::new();
    for (old, new) in before.tables.iter().zip(&after.tables) {
        assert!(old.0 == new.0, "{what}: the tables changed");
        if old != new {
            names.push(new.0.as_str());
            changed.push(if old.1 == new.1 {
                format!("  {}: rows {}, updated in place", new.0, count(new.1))
            } else {
                format!("  {}: rows {} -> {}", new.0, count(old.1), count(new.1))
            });
        }
    }
    assert!(
        names == expected,
        "{what}: changed {names:?}, where {expected:?} was expected"
    );
    let mut lines = vec!["tables changed, and no other:".to_owned()];
    lines.extend(changed);
    lines
}

/// One audit event, as a read-only query of the `audit_event` table reads
/// it (no registry call lists events), as `security::ledger` reads every
/// table.
struct Event {
    sequence: i64,
    action: String,
    actor: String,
    object_id: String,
    outcome: String,
}

/// The events after `sequence`, in chain order.
async fn events_after(pool: &PgPool, sequence: i64) -> Vec<Event> {
    let rows: Vec<(i64, String, String, String, String)> = sqlx::query_as(
        "SELECT sequence, action, actor, object_id, outcome FROM audit_event \
         WHERE sequence > $1 ORDER BY sequence",
    )
    .bind(sequence)
    .fetch_all(pool)
    .await
    .unwrap();
    rows.into_iter()
        .map(|(sequence, action, actor, object_id, outcome)| {
            let actor: Value = serde_json::from_str(&actor).expect("an actor object");
            assert!(actor["type"] == "operator", "an event of another actor");
            Event {
                sequence,
                action,
                actor: actor["id"].as_str().expect("an actor ID").into(),
                object_id,
                outcome,
            }
        })
        .collect()
}

/// The events after `sequence` as a transcript shows them, after
/// asserting each is `(action, actor, object, outcome)` of `expected`, in
/// that order.
async fn event_lines(
    pool: &PgPool,
    sequence: i64,
    expected: &[(&str, &str, &str, &str)],
) -> Vec<String> {
    let events = events_after(pool, sequence).await;
    let found: Vec<(&str, &str, &str, &str)> = events
        .iter()
        .map(|event| {
            (
                event.action.as_str(),
                event.actor.as_str(),
                event.object_id.as_str(),
                event.outcome.as_str(),
            )
        })
        .collect();
    assert!(
        found == expected,
        "the events: {found:?}, where {expected:?} was expected"
    );
    events
        .iter()
        .map(|event| {
            format!(
                "  sequence {}: {}, actor {}, outcome {}",
                count(event.sequence),
                event.action,
                event.actor,
                event.outcome
            )
        })
        .collect()
}

/// An audited admin write's event, as a transcript shows it.
fn event_line<T>(audited: &Audited<T>) -> String {
    format!(
        "{}, sequence {}, outcome {}",
        audited.event.action,
        count(audited.event.sequence),
        audited.event.outcome
    )
}

// ---------------------------------------------------------------------------
// The wire

/// `GET uri` with the verified peer `peer`, as JSON, after asserting 200.
async fn read(router: &Router, peer: &str, uri: &str) -> Value {
    let answer = get_with(router, Some(peer), uri, &[]).await;
    assert!(
        answer.status.as_u16() == 200,
        "{uri}: {} where 200 was expected",
        answer.status
    );
    answer.json()
}

/// An operation as the router answers it, after asserting it is the one
/// its request returned (its ID, kind, digest and expected revision), of
/// `actor`, with `outcome`. Shows the operation, its requester and its
/// outcome, on two lines.
fn operation_lines(
    body: &Value,
    pending: &PendingOperation,
    actor: &str,
    outcome: &str,
) -> [String; 2] {
    assert!(
        body["id"] == pending.id.as_str()
            && body["kind"] == pending.kind.as_str()
            && body["actor_id"] == actor
            && body["outcome"] == outcome
            && body["expected_revision"] == pending.expected_revision
            && body["request_digest"] == base64url(pending.request_digest.as_bytes()).as_str(),
        "the operation read is not the request's: {body}"
    );
    [
        format!("-> 200, {} {}", pending.id, pending.kind.as_str()),
        format!("  requester {actor}, outcome {outcome}"),
    ]
}

/// The policy as the router answers it, after asserting its values.
fn policy_line(body: &Value, on: bool, revision: i64) -> String {
    assert!(
        body["widening_second_approver"] == on
            && body["single_actor_mode"] == false
            && body["revision"] == revision,
        "the policy read: {body}"
    );
    format!(
        "-> 200, widening_second_approver {on}, single_actor_mode false, revision {}",
        count(revision)
    )
}

/// The policy as the registry reads it, after asserting its values.
async fn stored_policy(pool: &PgPool, on: bool, revision: i64) -> String {
    let policy = registry::get_instance_security_policy(pool).await.unwrap();
    assert!(
        policy.widening_second_approver == on
            && !policy.single_actor_mode
            && policy.revision == revision,
        "the policy: {} at revision {}",
        policy.widening_second_approver,
        policy.revision
    );
    format!(
        "policy: widening_second_approver {}, revision {}",
        if on { "on" } else { "off" },
        count(revision)
    )
}

// ---------------------------------------------------------------------------
// Typed outcomes, as a transcript shows them

/// The name of an approval error, by its variant (and the reason or inner
/// error a transcript needs).
fn approval_name(err: &ApprovalError) -> String {
    match err {
        ApprovalError::Unauthorized => "Unauthorized".into(),
        ApprovalError::SelfApproval => "SelfApproval".into(),
        ApprovalError::NotApprovable(NotApprovableReason::Consumed) => {
            "NotApprovable(Consumed)".into()
        }
        ApprovalError::Source(SourceWriteError::EgressNotAllowed { member }) => {
            format!("Source(EgressNotAllowed {{ member: \"{member}\" }})")
        }
        other => format!("another approval error: {other:?}"),
    }
}

/// A refused approval as a transcript shows it, after asserting it is
/// `expected`.
#[track_caller]
fn refusal<T>(what: &str, outcome: Result<T, ApprovalError>, expected: &str) -> Vec<String> {
    let err = match outcome {
        Ok(_) => panic!("{what}: accepted, where {expected} was expected"),
        Err(err) => err,
    };
    let name = approval_name(&err);
    assert!(
        name == expected,
        "{what}: {name}, where {expected} was expected"
    );
    let mut lines = vec![format!("refused: ApprovalError::{name}")];
    // The error's own text, quoted, broken after its first colon when it
    // would not fit a line.
    let text = format!("\"{err}\"");
    match text.split_once(": ") {
        Some((head, tail)) if text.len() > 100 => {
            lines.push(format!("  {head}:"));
            lines.push(format!("   {tail}"));
        }
        _ => lines.push(format!("  {text}")),
    }
    lines
}

/// The pending operation a gated request returned, after asserting its
/// kind and expected revision.
#[track_caller]
fn pending<T: std::fmt::Debug, E: std::fmt::Debug>(
    what: &str,
    outcome: Result<Gated<T>, E>,
    kind: OperationKind,
    expected_revision: i64,
) -> PendingOperation {
    match outcome {
        Ok(Gated::Pending(pending)) => {
            assert!(
                pending.kind == kind && pending.expected_revision == expected_revision,
                "{what}: another operation: {pending:?}"
            );
            pending
        }
        other => panic!("{what}: not pending: {other:?}"),
    }
}

fn pending_line(pending: &PendingOperation) -> String {
    format!(
        "pending: operation {}, {}, expected revision {}",
        pending.id,
        pending.kind.as_str(),
        count(pending.expected_revision)
    )
}

// ---------------------------------------------------------------------------
// The calls

/// The common input of a gated request by `key` at `seconds`, with new
/// operation and event IDs.
struct Request {
    key: String,
    operation_id: String,
    event_id: String,
    now: SystemTime,
    acknowledge_widening: bool,
}

impl Request {
    fn new(ids: &SequentialIds, key: &str, seconds: u64, acknowledge_widening: bool) -> Self {
        Self {
            key: key.into(),
            operation_id: new_id(ids, IdKind::AdministrativeOperation),
            event_id: new_id(ids, IdKind::AuditEvent),
            now: at(seconds),
            acknowledge_widening,
        }
    }

    fn submission(&self) -> Submission<'_> {
        Submission {
            public_identity: &self.key,
            acknowledge_widening: self.acknowledge_widening,
            operation_id: &self.operation_id,
            event_id: &self.event_id,
            now: self.now,
        }
    }
}

/// The toggle requested by `key` at `seconds`: `on` at `expected_revision`,
/// in a transaction committed whatever the call returned.
async fn toggle(
    pool: &PgPool,
    ids: &SequentialIds,
    key: &str,
    seconds: u64,
    expected_revision: i64,
    on: bool,
) -> Result<Gated<registry::InstanceSecurityPolicy>, ApprovalError> {
    let request = Request::new(ids, key, seconds, !on);
    let mut transaction = pool.begin().await.unwrap();
    let outcome = submit_widening_toggle(
        &mut transaction,
        &request.submission(),
        expected_revision,
        on,
    )
    .await;
    transaction.commit().await.unwrap();
    outcome
}

/// The preparation of an approval by `key` (outside any transaction).
async fn prepare(
    pool: &PgPool,
    key: &str,
    scope: ApprovalScope<'_>,
    operation: &str,
    seconds: u64,
) -> Result<PreparedApproval, ApprovalError> {
    prepare_approval(
        pool,
        key,
        scope,
        operation,
        DEFAULT_ALLOWED_ALGORITHMS,
        at(seconds),
    )
    .await
}

/// The approve of `prepared` by `key`, echoing `echo`, with new IDs and
/// the clock at `seconds`, in the open `transaction`.
async fn approve_in(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    ids: &SequentialIds,
    key: &str,
    scope: ApprovalScope<'_>,
    prepared: &PreparedApproval,
    echo: &ApprovalEcho,
    seconds: u64,
) -> Result<Applied, ApprovalError> {
    let (approve_operation_id, approve_event_id, write_event_id) = (
        new_id(ids, IdKind::AdministrativeOperation),
        new_id(ids, IdKind::AuditEvent),
        new_id(ids, IdKind::AuditEvent),
    );
    approve_operation(
        transaction,
        key,
        scope,
        prepared,
        echo,
        &ApprovalIds {
            approve_operation_id: &approve_operation_id,
            approve_event_id: &approve_event_id,
            write_event_id: &write_event_id,
        },
        &ApproveClock(at(seconds)),
    )
    .await
}

/// Prepares and approves `pending` by `key` at `seconds`, echoing what the
/// request returned (the digest and revision the operation read shows), in
/// a transaction committed whatever the call returned.
async fn approve(
    pool: &PgPool,
    ids: &SequentialIds,
    key: &str,
    scope: ApprovalScope<'_>,
    pending: &PendingOperation,
    seconds: u64,
) -> Result<Applied, ApprovalError> {
    let prepared = prepare(pool, key, scope, &pending.id, seconds).await?;
    let mut transaction = pool.begin().await.unwrap();
    let outcome = approve_in(
        &mut transaction,
        ids,
        key,
        scope,
        &prepared,
        &echo(pending),
        seconds,
    )
    .await;
    transaction.commit().await.unwrap();
    outcome
}

fn echo(pending: &PendingOperation) -> ApprovalEcho {
    ApprovalEcho {
        request_digest: pending.request_digest,
        expected_revision: pending.expected_revision,
    }
}

fn revoke_ids(ids: &SequentialIds) -> (String, String) {
    (
        new_id(ids, IdKind::AdministrativeOperation),
        new_id(ids, IdKind::AuditEvent),
    )
}

// ---------------------------------------------------------------------------
// Setup helpers

/// One operator: an enabled identity, its enabled credential of
/// `key(seed)` and its enabled binding of `role` in `tenant` (`None`: the
/// instance), with the bare registry writers.
async fn operator(
    pool: &PgPool,
    ids: &SequentialIds,
    seed: u8,
    role: AdminRole,
    tenant: Option<&str>,
) -> String {
    let (admin_id, credential_id, binding_id) = (
        new_id(ids, IdKind::AdminIdentity),
        new_id(ids, IdKind::AdminCredential),
        new_id(ids, IdKind::AdminRoleBinding),
    );
    registry::test_support::create_admin_identity(
        pool,
        &NewAdminIdentity {
            id: admin_id.clone(),
            status: Status::Enabled,
            created_at: at(0),
        },
    )
    .await
    .unwrap();
    registry::test_support::create_admin_credential(
        pool,
        &NewAdminCredential {
            id: credential_id,
            admin_id: admin_id.clone(),
            public_identity: key(seed),
            trust_anchor_ref: TRUST_ANCHOR.into(),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    registry::test_support::create_admin_role_binding(
        pool,
        &NewAdminRoleBinding {
            id: binding_id,
            admin_id: admin_id.clone(),
            role,
            tenant_id: tenant.map(Into::into),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    admin_id
}

/// The egress allowlist entry of `destination`, created by the first
/// `security_admin`, acknowledged as widening; panics unless it applies.
async fn egress_entry(
    pool: &PgPool,
    ids: &SequentialIds,
    destination: &str,
    seconds: u64,
) -> Audited<EgressAllowlistEntry> {
    let mut transaction = pool.begin().await.unwrap();
    let entry = admin::create_egress_entry(
        &mut transaction,
        &AdminRequest {
            public_identity: &key(FIRST),
            ids,
            now: at(seconds),
        },
        &EgressEntryCreate {
            purpose: EgressPurpose::OidcDiscovery,
            exact_destination: destination.into(),
            status: Status::Enabled,
        },
        true,
    )
    .await;
    transaction.commit().await.unwrap();
    // The setup runs before the gate goes on: the create applies at once.
    match entry {
        Ok(Gated::Applied(entry)) => entry,
        other => panic!("the egress entry {destination}: {other:?}"),
    }
}

/// The one-key set of `kid` on the P-256 point `(x, y)`.
fn key_set(kid: &str, (x, y): (&str, &str)) -> Value {
    json!({"keys": [{"kty": "EC", "crv": "P-256", "kid": kid, "x": x, "y": y}]})
}

/// Stage A, as the wiring runs it: the upload validated against the
/// default allowed algorithms.
async fn upload(set: Value) -> Result<ValidatedKeyset, KeysetWriteError> {
    validate_upload(set, DEFAULT_ALLOWED_ALGORITHMS).await
}

/// Stage B: the gated create of `version` in `keyset` with `keys`, by the
/// `trust_admin`, at `seconds`, in a transaction committed whatever the
/// call returned.
#[allow(clippy::too_many_arguments)]
async fn create_version(
    pool: &PgPool,
    ids: &SequentialIds,
    tenant: &str,
    keyset: &str,
    version: &str,
    keys: &ValidatedKeyset,
    window: (SystemTime, Option<SystemTime>),
    seconds: u64,
) -> Result<Gated<TrustKeysetVersion>, KeysetWriteError> {
    let request = Request::new(ids, &key(TRUST), seconds, true);
    let provenance = object(json!({"uploaded_by": "trust_admin", "file": "signing.jwks.json"}));
    let mut transaction = pool.begin().await.unwrap();
    let outcome = submit_create_version(
        &mut transaction,
        &request.submission(),
        &NewKeysetVersion {
            id: version,
            tenant_id: tenant,
            keyset_id: keyset,
            keys,
            effective_at: window.0,
            expires_at: window.1,
            status: Status::Enabled,
            provenance: &provenance,
        },
        DEFAULT_ALLOWED_ALGORITHMS,
    )
    .await;
    transaction.commit().await.unwrap();
    outcome
}

/// The source `id` named `name` of `tenant` on `issuer`, discovered at
/// `discovery`: reusable JWTs.
fn source(tenant: &str, id: String, name: &str, issuer: &str, discovery: &str) -> NewTrustSource {
    NewTrustSource {
        id,
        tenant_id: tenant.into(),
        name: name.into(),
        kind: TrustSourceKind::OidcDiscovery,
        exact_issuer: issuer.into(),
        discovery_url: Some(discovery.into()),
        jwks_keyset_id: None,
        cluster_id: None,
        token_review_endpoint: None,
        ca_bundle_ref: None,
        ca_fingerprint: None,
        reviewer_credential_ref: None,
        review_timeout_ms: None,
        audiences: strings(&[PROOF_AUDIENCE]),
        algorithms: Some(strings(&["RS256"])),
        proof_bounds: object(json!({"max_ttl_s": 600})),
        assertion_profile: AssertionProfile::ReusableJwt,
        stale_revocation_acknowledged: None,
        replay_mode: ReplayMode::Reusable,
        status: Status::Enabled,
    }
}

/// The gated create of `new` by the `trust_admin` at `seconds`, in a
/// transaction committed whatever the call returned.
async fn create_source(
    pool: &PgPool,
    ids: &SequentialIds,
    new: &NewTrustSource,
    seconds: u64,
) -> Result<Gated<registry::TrustSource>, SourceWriteError> {
    let request = Request::new(ids, &key(TRUST), seconds, true);
    let mut transaction = pool.begin().await.unwrap();
    let outcome = submit_create_source(&mut transaction, &request.submission(), new).await;
    transaction.commit().await.unwrap();
    outcome
}

/// The versions of `keyset`, by ID.
async fn versions(pool: &PgPool, tenant: &str, keyset: &str) -> Vec<TrustKeysetVersion> {
    registry::list_trust_keyset_versions(pool, tenant, keyset, Page::first(100))
        .await
        .unwrap()
}

/// A version as a transcript shows it: its ID, `kid`, window, status and
/// revision.
fn version_line(version: &TrustKeysetVersion) -> String {
    let keys = version.public_jwks["keys"].as_array().expect("keys");
    assert!(keys.len() == 1, "a one-key version");
    let until = match version.expires_at {
        Some(expires_at) => format!("{} to {}", day(version.effective_at), day(expires_at)),
        None => format!("from {}", day(version.effective_at)),
    };
    format!(
        "{}: kid {}, {until}, {}, revision {}",
        version.id,
        keys[0]["kid"].as_str().expect("a kid"),
        version.status.as_str(),
        count(version.revision)
    )
}

// ---------------------------------------------------------------------------
// The journey

/// Runs the journey on `pool` (a fresh test database) and returns its
/// transcript. Panics on any outcome the journey does not expect.
async fn journey(pool: &PgPool) -> Transcript {
    let ids = SequentialIds::new();
    let (first_key, second_key, trust_key) = (key(FIRST), key(SECOND), key(TRUST));
    let router = admin_router(AdminState::new(pool.clone(), Arc::new(FixedClock)));
    let mut t = Transcript::new(&JOURNEY);
    t.caption("A widening write waits for a second approver: pending first, applied by another");
    t.note(
        "Captioned library calls, and the admin router's reads with an already-verified peer \
         (no listener serves it yet, S7b)",
    );

    // 1. The setup.
    t.caption("Setup: the instance, a tenant, three operators, egress entries and a keyset");
    let (first, first_credential, first_binding, bootstrap_event) = (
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
            admin_id: &first,
            credential_id: &first_credential,
            public_identity: &first_key,
            trust_anchor_ref: TRUST_ANCHOR,
            binding_id: &first_binding,
            recovery_public_key: &recovery_public_key,
            audit_event_id: &bootstrap_event,
            now: at(0),
        },
    )
    .await
    .unwrap();
    transaction.commit().await.unwrap();
    t.output(&[
        format!("security_admin: {first} (the first)"),
        "recovery key: the public key of recovery.test-key.json (its seed is never shown)".into(),
    ]);

    let tenant = new_id(&ids, IdKind::Tenant);
    t.command(
        "registry::test_support::create_tenant(\"example\"), create_admin_identity, _credential, \
         _role_binding",
    );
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
    let second = operator(pool, &ids, SECOND, AdminRole::SecurityAdmin, None).await;
    let trust_admin = operator(pool, &ids, TRUST, AdminRole::TrustAdmin, Some(&tenant)).await;
    t.output(&[
        format!("tenant: {tenant}"),
        format!("security_admin: {second} (the second)"),
        format!("trust_admin: {trust_admin}, of tenant {tenant}"),
        "each with one enabled credential, a key registered for it".into(),
    ]);

    t.command(format!(
        "admin::create_egress_entry(oidc_discovery, {PARTNER_DISCOVERY})"
    ));
    let partner_entry = egress_entry(pool, &ids, PARTNER_DISCOVERY, 1).await;
    t.output(&[
        format!("egress entry: {}", partner_entry.row.id),
        event_line(&partner_entry),
    ]);
    t.command(format!(
        "admin::create_egress_entry(oidc_discovery, {RELEASE_DISCOVERY})"
    ));
    let release_entry = egress_entry(pool, &ids, RELEASE_DISCOVERY, 2).await;
    t.output(&[
        format!("egress entry: {}", release_entry.row.id),
        event_line(&release_entry),
    ]);

    let keyset = new_id(&ids, IdKind::TrustKeyset);
    let first_version = new_id(&ids, IdKind::TrustKeysetVersion);
    t.command(
        "registry::test_support::create_trust_keyset(\"uploaded-keys\"); trust::validate_upload, \
         submit_create_version",
    );
    registry::test_support::create_trust_keyset(
        pool,
        &NewTrustKeyset {
            id: keyset.clone(),
            tenant_id: tenant.clone(),
            name: "uploaded-keys".into(),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    let head = audit_head(pool).await;
    let keys = upload(key_set("signing-a", SIGNING_A)).await.unwrap();
    let written = match create_version(
        pool,
        &ids,
        &tenant,
        &keyset,
        &first_version,
        &keys,
        (at(0), Some(at(30 * DAY))),
        3,
    )
    .await
    {
        Ok(Gated::Applied(row)) => row,
        other => panic!("the first version: {other:?}"),
    };
    let mut lines = vec![
        format!("keyset: {keyset}"),
        format!("version {}", version_line(&written)),
        "  the trust_admin's upload, applied at once:".to_owned(),
    ];
    lines.extend(
        event_lines(
            pool,
            head,
            &[(
                "trust_keyset_version.create",
                &trust_admin,
                &first_version,
                "success_widening",
            )],
        )
        .await,
    );
    lines.push(stored_policy(pool, false, 1).await);
    t.output(&lines);
    t.note("widening_second_approver is off: each widening write so far applied at once");

    // 2. The toggle.
    t.caption(
        "The toggle (A48): the first security_admin asks to turn widening_second_approver on",
    );
    t.command(format!(
        "GET {INSTANCE_SECURITY_POLICY}, verified peer: the first security_admin's key"
    ));
    let body = read(&router, &first_key, INSTANCE_SECURITY_POLICY).await;
    t.output(&[policy_line(&body, false, 1)]);

    t.command("operation::submit_widening_toggle(the first security_admin's key, revision 1, on)");
    let before = ledger(pool).await;
    let on = pending(
        "the toggle on",
        toggle(pool, &ids, &first_key, 10, 1, true).await,
        OperationKind::InstanceSecurityPolicyUpdate,
        1,
    );
    let mut lines = vec![pending_line(&on)];
    lines.extend(
        event_lines(
            pool,
            before.head,
            &[("administrative_operation.create", &first, &on.id, "success")],
        )
        .await,
    );
    lines.extend(delta(pool, "the toggle on", &before, &PENDING_TABLES).await);
    lines.push(stored_policy(pool, false, 1).await);
    t.output(&lines);

    let on_uri = INSTANCE_OPERATION.replace("{operation}", &on.id);
    t.command(format!(
        "GET {on_uri}, verified peer: the second security_admin's key"
    ));
    let body = read(&router, &second_key, &on_uri).await;
    let plan: Value = serde_json::from_str(body["plan"].as_str().expect("a plan")).unwrap();
    assert!(
        plan["widening_second_approver"] == true
            && plan["requester_credential_id"] == first_credential.as_str()
            && plan.as_object().map(|plan| plan.len()) == Some(2),
        "the toggle's plan: {plan}"
    );
    let mut lines = operation_lines(&body, &on, &first, "pending").to_vec();
    lines.push("  plan: widening_second_approver true, and the requester's credential".into());
    lines.push(
        "  its request_digest and expected_revision: what an approver echoes (not shown)".into(),
    );
    t.output(&lines);

    t.caption("Neither the requester nor an operator without instance security_admin may approve");
    let before = ledger(pool).await;
    t.command(format!(
        "operation::prepare_approval(the first security_admin's key, instance, {})",
        on.id
    ));
    let mut lines = refusal(
        "the requester's own approval",
        prepare(pool, &first_key, ApprovalScope::Instance, &on.id, 20).await,
        "SelfApproval",
    );
    lines.push(unchanged_line(pool, "the requester's own approval", &before).await);
    t.output(&lines);
    t.command(format!(
        "operation::prepare_approval(the trust_admin's key, instance, {})",
        on.id
    ));
    let mut lines = refusal(
        "the trust_admin's approval",
        prepare(pool, &trust_key, ApprovalScope::Instance, &on.id, 21).await,
        "Unauthorized",
    );
    lines.push(unchanged_line(pool, "the trust_admin's approval", &before).await);
    t.output(&lines);

    t.caption(
        "A distinct security_admin approves: one transaction applies the change and its events",
    );
    t.command(format!(
        "operation::prepare_approval, approve_operation(the second security_admin, {}, the echo)",
        on.id
    ));
    let before = ledger(pool).await;
    let prepared = prepare(pool, &second_key, ApprovalScope::Instance, &on.id, 30)
        .await
        .unwrap();
    let mut transaction = pool.begin().await.unwrap();
    let applied = approve_in(
        &mut transaction,
        &ids,
        &second_key,
        ApprovalScope::Instance,
        &prepared,
        &echo(&on),
        30,
    )
    .await
    .unwrap();
    let policy = match applied {
        Applied::InstanceSecurityPolicy(policy) => policy,
        other => panic!("the toggle applied another row: {other:?}"),
    };
    assert!(policy.widening_second_approver && policy.revision == 2);
    // Before the commit, another connection sees nothing of it.
    let outside = stored_policy(pool, false, 1).await;
    let body = read(&router, &first_key, &on_uri).await;
    let still = operation_lines(&body, &on, &first, "pending");
    assert!(
        ledger(pool).await == before,
        "the approve is visible before its commit"
    );
    let mut lines = vec![
        "applied in the open transaction: widening_second_approver on, revision 2".to_owned(),
        format!("another connection, before the commit: {outside}"),
        "and its read of the operation on the wire:".to_owned(),
    ];
    lines.extend(still);
    lines.push("every table row for row as before the approve".into());
    t.output(&lines);
    t.command("COMMIT");
    transaction.commit().await.unwrap();
    let mut lines = vec![stored_policy(pool, true, 2).await];
    lines.extend(
        event_lines(
            pool,
            before.head,
            &[
                (
                    "administrative_operation.approve",
                    &second,
                    &on.id,
                    "success",
                ),
                (
                    "instance_security_policy.update",
                    &first,
                    INSTANCE_ID,
                    "success",
                ),
            ],
        )
        .await,
    );
    lines.extend(
        delta(
            pool,
            "the toggle's approval",
            &before,
            &[
                "administrative_operation",
                "audit_chain_head",
                "audit_event",
                "instance_security_policy",
            ],
        )
        .await,
    );
    t.output(&lines);

    t.command(format!(
        "GET {on_uri}, then the policy, the first security_admin"
    ));
    let body = read(&router, &first_key, &on_uri).await;
    let mut lines = operation_lines(&body, &on, &first, "applied").to_vec();
    let body = read(&router, &first_key, INSTANCE_SECURITY_POLICY).await;
    lines.push(policy_line(&body, true, 2));
    t.output(&lines);

    t.command(format!(
        "operation::prepare_approval(the second security_admin's key, instance, {}), again",
        on.id
    ));
    let before = ledger(pool).await;
    let mut lines = refusal(
        "the second approval",
        prepare(pool, &second_key, ApprovalScope::Instance, &on.id, 40).await,
        "NotApprovable(Consumed)",
    );
    lines.push(unchanged_line(pool, "the second approval", &before).await);
    t.output(&lines);

    t.caption("Turning it off is widening too: it waits, and the second security_admin rejects it");
    t.command(
        "operation::submit_widening_toggle(the first security_admin's key, revision 2, off, \
         acknowledge_widening)",
    );
    let before = ledger(pool).await;
    let off = pending(
        "the toggle off",
        toggle(pool, &ids, &first_key, 50, 2, false).await,
        OperationKind::InstanceSecurityPolicyUpdate,
        2,
    );
    let mut lines = vec![pending_line(&off)];
    lines.extend(delta(pool, "the toggle off", &before, &PENDING_TABLES).await);
    lines.push(stored_policy(pool, true, 2).await);
    t.output(&lines);
    t.command(format!(
        "operation::reject_operation(the second security_admin's key, instance, {})",
        off.id
    ));
    let before = ledger(pool).await;
    let (revoking, event) = revoke_ids(&ids);
    let mut transaction = pool.begin().await.unwrap();
    reject_operation(
        &mut transaction,
        &second_key,
        ApprovalScope::Instance,
        &off.id,
        &RevokeIds {
            revoking_operation_id: &revoking,
            event_id: &event,
        },
        at(60),
    )
    .await
    .unwrap();
    transaction.commit().await.unwrap();
    let off_uri = INSTANCE_OPERATION.replace("{operation}", &off.id);
    let body = read(&router, &first_key, &off_uri).await;
    let mut lines = vec![format!("GET {off_uri}, the first security_admin:")];
    lines.extend(operation_lines(&body, &off, &first, "rejected"));
    lines.extend(
        event_lines(
            pool,
            before.head,
            &[(
                "administrative_operation.reject",
                &second,
                &off.id,
                "success",
            )],
        )
        .await,
    );
    lines.extend(delta(pool, "the reject", &before, &PENDING_TABLES).await);
    lines.push(stored_policy(pool, true, 2).await);
    t.output(&lines);

    // 3. A gated keyset version.
    t.caption("A gated keyset version (A04, A05): the trust_admin uploads a rotation key");
    t.command(
        "trust::validate_upload({\"keys\": [P-256 key \"signing-b\" with its private \"d\"]})",
    );
    let before = ledger(pool).await;
    let mut private = key_set("signing-b", SIGNING_B);
    private["keys"][0]["d"] = json!(PRIVATE_D);
    let shown = match upload(private).await {
        Err(KeysetWriteError::Upload(JwkSetError::Key {
            index: 0,
            error: JwkError::PrivateMember("d"),
        })) => {
            "refused at upload: KeysetWriteError::Upload(Key { index: 0, PrivateMember(\"d\") })"
        }
        Err(other) => panic!("the private upload: {other:?}"),
        Ok(_) => panic!("the private upload was accepted"),
    };
    t.output(&[
        shown.to_owned(),
        "  (Stage A, before any transaction)".to_owned(),
        unchanged_line(pool, "the private upload", &before).await,
    ]);

    let second_version = new_id(&ids, IdKind::TrustKeysetVersion);
    t.command(
        "trust::validate_upload, submit_create_version(the trust_admin's key, \"signing-b\", \
         \"use\": \"sig\", from day 20, enabled)",
    );
    let before = ledger(pool).await;
    // A member the upload accepts and the projection drops: the plan's
    // members below are the projection's, not the upload's.
    let mut rotation_set = key_set("signing-b", SIGNING_B);
    rotation_set["keys"][0]["use"] = json!("sig");
    let keys = upload(rotation_set).await.unwrap();
    let rotation = pending(
        "the rotation key",
        create_version(
            pool,
            &ids,
            &tenant,
            &keyset,
            &second_version,
            &keys,
            (at(20 * DAY), None),
            100,
        )
        .await,
        OperationKind::TrustKeysetVersionCreate,
        0,
    );
    assert!(matches!(
        registry::get_trust_keyset_version(pool, &tenant, &second_version).await,
        Err(RegistryError::NotFound)
    ));
    let listed = versions(pool, &tenant, &keyset).await;
    assert!(listed == [written.clone()], "the keyset's versions moved");
    let mut lines = vec![
        pending_line(&rotation),
        format!("version {second_version}: not found; the keyset has one version, {first_version}"),
    ];
    lines.extend(delta(pool, "the rotation key", &before, &PENDING_TABLES).await);
    t.output(&lines);

    let rotation_uri = TENANT_OPERATION
        .replace("{tenant}", &tenant)
        .replace("{operation}", &rotation.id);
    t.command(format!("GET {rotation_uri}, the trust_admin"));
    let body = read(&router, &trust_key, &rotation_uri).await;
    let plan: Value = serde_json::from_str(body["plan"].as_str().expect("a plan")).unwrap();
    let projection: Value =
        serde_json::from_str(plan["public_jwks"].as_str().expect("a projection")).unwrap();
    assert!(
        plan["public_jwks"] == keys.public_json() && plan["version_id"] == second_version.as_str(),
        "the plan is not the upload's projection"
    );
    let members: Vec<&str> = projection["keys"][0]
        .as_object()
        .expect("a key")
        .keys()
        .map(String::as_str)
        .collect();
    assert!(
        members == ["crv", "kid", "kty", "x", "y"],
        "the projection's members: {members:?}"
    );
    let mut lines = operation_lines(&body, &rotation, &trust_admin, "pending").to_vec();
    lines.push(format!(
        "  plan: version {second_version}, public_jwks: kid signing-b, members {}",
        members.join(", ")
    ));
    lines.push(
        "  (the public projection the upload validated to, without its \"use\"; never the raw \
         upload)"
            .into(),
    );
    t.output(&lines);

    t.caption(
        "The trust_admin cannot approve its own upload; the first security_admin approves it",
    );
    let tenant_scope = ApprovalScope::Tenant(&tenant);
    t.command(format!(
        "operation::prepare_approval(the trust_admin's key, the tenant's path, {})",
        rotation.id
    ));
    let before = ledger(pool).await;
    let mut lines = refusal(
        "the trust_admin's own approval",
        prepare(pool, &trust_key, tenant_scope, &rotation.id, 110).await,
        "Unauthorized",
    );
    lines.push(unchanged_line(pool, "the trust_admin's own approval", &before).await);
    t.output(&lines);

    t.command(format!(
        "operation::prepare_approval, approve_operation(the first security_admin's key, {})",
        rotation.id
    ));
    let applied = approve(pool, &ids, &first_key, tenant_scope, &rotation, 120)
        .await
        .unwrap();
    let rotated = registry::get_trust_keyset_version(pool, &tenant, &second_version)
        .await
        .unwrap();
    assert!(applied == Applied::KeysetVersion(rotated.clone()));
    assert!(
        rotated.public_jwks == object(serde_json::from_str(keys.public_json()).unwrap())
            && rotated.fingerprint == keys.fingerprint().as_str()
            && rotated.effective_at == at(20 * DAY)
            && rotated.expires_at.is_none()
            && rotated.status == Status::Enabled,
        "the version is not the upload"
    );
    let listed = versions(pool, &tenant, &keyset).await;
    let mut expected = vec![written.clone(), rotated.clone()];
    expected.sort_by(|a, b| a.id.cmp(&b.id));
    assert!(listed == expected, "the keyset's versions");
    assert!(
        registry::get_trust_keyset(pool, &tenant, &keyset)
            .await
            .unwrap()
            .id
            == keyset
    );
    // A04's overlap: the first window ends after the second begins.
    assert!(
        written.expires_at == Some(at(30 * DAY)) && rotated.effective_at == at(20 * DAY),
        "the windows do not overlap from day 20 to day 30"
    );
    let body = read(&router, &trust_key, &rotation_uri).await;
    operation_lines(&body, &rotation, &trust_admin, "applied");
    let mut lines = vec![
        format!("applied: version {second_version} as uploaded, enabled, from day 20"),
        format!("  operation {}: outcome applied", rotation.id),
    ];
    lines.extend(
        event_lines(
            pool,
            before.head,
            &[
                (
                    "administrative_operation.approve",
                    &first,
                    &rotation.id,
                    "success",
                ),
                (
                    "trust_keyset_version.create",
                    &trust_admin,
                    &second_version,
                    "success",
                ),
            ],
        )
        .await,
    );
    lines.extend(
        delta(
            pool,
            "the rotation's approval",
            &before,
            &[
                "administrative_operation",
                "audit_chain_head",
                "audit_event",
                "trust_keyset_version",
            ],
        )
        .await,
    );
    lines.push(format!("keyset {keyset}, its ID unchanged, two versions:"));
    lines.extend(
        listed
            .iter()
            .map(|version| format!("  {}", version_line(version))),
    );
    lines.push(
        "  the windows overlap from day 20 to day 30: both keys live there; signing-a untouched"
            .into(),
    );
    t.output(&lines);

    // 4. A gated trust source.
    t.caption("A gated trust source (A05): the trust_admin asks for a partner CI source");
    let partner = new_id(&ids, IdKind::TrustSource);
    t.command(
        "trust::submit_create_source(the trust_admin's key, \"partner-ci\", discovery on \
         ci.partner.example)",
    );
    let before = ledger(pool).await;
    let partner_request = pending(
        "the partner source",
        create_source(
            pool,
            &ids,
            &source(
                &tenant,
                partner.clone(),
                "partner-ci",
                PARTNER_ISSUER,
                PARTNER_DISCOVERY,
            ),
            200,
        )
        .await,
        OperationKind::TrustSourceCreate,
        0,
    );
    assert!(matches!(
        registry::get_trust_source(pool, &tenant, &partner).await,
        Err(RegistryError::NotFound)
    ));
    let mut lines = vec![
        pending_line(&partner_request),
        format!("source {partner}: not found"),
    ];
    lines.extend(delta(pool, "the partner source", &before, &PENDING_TABLES).await);
    t.output(&lines);

    t.caption("Its egress entry is disabled before the approval: the approval writes nothing");
    t.command(format!(
        "admin::disable_egress_entry(the first security_admin's key, {}, revision 1)",
        partner_entry.row.id
    ));
    let mut transaction = pool.begin().await.unwrap();
    let disabled = admin::disable_egress_entry(
        &mut transaction,
        &AdminRequest {
            public_identity: &first_key,
            ids: &ids,
            now: at(210),
        },
        &partner_entry.row.id,
        1,
    )
    .await
    .unwrap();
    transaction.commit().await.unwrap();
    assert!(disabled.row.status == Status::Disabled && disabled.row.revision == 2);
    t.output(&[
        format!("egress entry {}: disabled, revision 2", disabled.row.id),
        format!("{} (not widening: applied at once)", event_line(&disabled)),
    ]);
    t.command(format!(
        "operation::prepare_approval, approve_operation(the second security_admin's key, {})",
        partner_request.id
    ));
    let before = ledger(pool).await;
    let mut lines = refusal(
        "the partner source's approval",
        approve(pool, &ids, &second_key, tenant_scope, &partner_request, 220).await,
        "Source(EgressNotAllowed { member: \"discovery_url\" })",
    );
    lines.push(unchanged_line(pool, "the partner source's approval", &before).await);
    let partner_uri = TENANT_OPERATION
        .replace("{tenant}", &tenant)
        .replace("{operation}", &partner_request.id);
    let body = read(&router, &trust_key, &partner_uri).await;
    lines.push("its read on the wire, the trust_admin:".into());
    lines.extend(operation_lines(
        &body,
        &partner_request,
        &trust_admin,
        "pending",
    ));
    t.output(&lines);

    t.command(format!(
        "operation::cancel_operation(the trust_admin's key, the tenant's path, {})",
        partner_request.id
    ));
    let before = ledger(pool).await;
    let (revoking, event) = revoke_ids(&ids);
    let mut transaction = pool.begin().await.unwrap();
    cancel_operation(
        &mut transaction,
        &trust_key,
        tenant_scope,
        &partner_request.id,
        &RevokeIds {
            revoking_operation_id: &revoking,
            event_id: &event,
        },
        at(230),
    )
    .await
    .unwrap();
    transaction.commit().await.unwrap();
    let body = read(&router, &trust_key, &partner_uri).await;
    let mut lines = vec!["its read on the wire, the trust_admin:".to_owned()];
    lines.extend(operation_lines(
        &body,
        &partner_request,
        &trust_admin,
        "cancelled",
    ));
    lines.extend(
        event_lines(
            pool,
            before.head,
            &[(
                "administrative_operation.cancel",
                &trust_admin,
                &partner_request.id,
                "success",
            )],
        )
        .await,
    );
    lines.extend(delta(pool, "the cancel", &before, &PENDING_TABLES).await);
    assert!(matches!(
        registry::get_trust_source(pool, &tenant, &partner).await,
        Err(RegistryError::NotFound)
    ));
    t.output(&lines);

    t.caption("A source on a listed destination: a distinct security_admin's approval writes it");
    let release = new_id(&ids, IdKind::TrustSource);
    t.command(
        "trust::submit_create_source(the trust_admin's key, \"release-ci\", discovery on \
         ci.release.example)",
    );
    let release_new = source(
        &tenant,
        release.clone(),
        "release-ci",
        RELEASE_ISSUER,
        RELEASE_DISCOVERY,
    );
    let before = ledger(pool).await;
    let release_request = pending(
        "the release source",
        create_source(pool, &ids, &release_new, 300).await,
        OperationKind::TrustSourceCreate,
        0,
    );
    assert!(matches!(
        registry::get_trust_source(pool, &tenant, &release).await,
        Err(RegistryError::NotFound)
    ));
    let mut lines = vec![
        pending_line(&release_request),
        format!("source {release}: not found"),
    ];
    lines.extend(delta(pool, "the release source", &before, &PENDING_TABLES).await);
    t.output(&lines);
    t.command(format!(
        "operation::prepare_approval, approve_operation(the second security_admin's key, {})",
        release_request.id
    ));
    let before = ledger(pool).await;
    let applied = approve(pool, &ids, &second_key, tenant_scope, &release_request, 310)
        .await
        .unwrap();
    let stored = registry::get_trust_source(pool, &tenant, &release)
        .await
        .unwrap();
    assert!(applied == Applied::Source(stored.clone()));
    // Every column, the policy's included (audiences, algorithms, proof
    // bounds, assertion profile, replay mode): the request as stored.
    assert!(
        stored == source_rows::stored(&release_new, 1),
        "the stored source is not the request's row"
    );
    assert!(
        (
            stored.name.as_str(),
            stored.exact_issuer.as_str(),
            stored.discovery_url.as_deref(),
            stored.status,
            stored.revision,
        ) == (
            "release-ci",
            RELEASE_ISSUER,
            Some(RELEASE_DISCOVERY),
            Status::Enabled,
            1
        ),
        "the source is not the request's"
    );
    let release_uri = TENANT_OPERATION
        .replace("{tenant}", &tenant)
        .replace("{operation}", &release_request.id);
    let body = read(&router, &trust_key, &release_uri).await;
    operation_lines(&body, &release_request, &trust_admin, "applied");
    let mut lines = vec![
        format!(
            "source {release} (release-ci): {}, enabled, revision 1",
            stored.kind.as_str()
        ),
        format!("  operation {}: outcome applied", release_request.id),
    ];
    lines.extend(
        event_lines(
            pool,
            before.head,
            &[
                (
                    "administrative_operation.approve",
                    &second,
                    &release_request.id,
                    "success",
                ),
                ("trust_source.create", &trust_admin, &release, "success"),
            ],
        )
        .await,
    );
    lines.extend(
        delta(
            pool,
            "the release source's approval",
            &before,
            &[
                "administrative_operation",
                "audit_chain_head",
                "audit_event",
                "trust_source",
            ],
        )
        .await,
    );
    t.output(&lines);

    t.note(
        "Not shown: single_actor_mode, a deployment setting under which one security_admin acts \
         alone;\nthe operators come from the bare writers, and so does the keyset (no writer \
         exists for it yet);\nthe approve, cancel and reject routes exist on the admin router \
         (S4), which no listener serves yet (S7b)",
    );
    t.caption(
        "Gated requests left their targets unchanged until a distinct approver approved them",
    );
    t
}

/// The journey on a fresh test database, with the secrets of that run: the
/// database's and the placeholder private member the refused upload
/// carried.
async fn run() -> (Transcript, Secrets) {
    let db = TestDb::create().await;
    let pool = db.pool().await;
    let mut secrets = Secrets::for_database(&db);
    secrets.add("the refused upload's placeholder d", PRIVATE_D);
    let transcript = journey(&pool).await;
    db.drop([pool]).await;
    (transcript, secrets)
}

/// The journey's transcript passes the format and redaction checks, is
/// written to `SKYOAUTH_DEMO_OUT` when that is set, and equals the
/// committed golden `tests/demo/golden/m1a/m1a-4.jsonl` (or is written as
/// it with `SKYOAUTH_DEMO_BLESS=1`).
#[tokio::test]
async fn the_transcript_matches_its_golden() {
    let (transcript, secrets) = run().await;
    runner::finish(&transcript, &secrets);
}

/// Two runs on two fresh databases give byte-identical transcripts (§6.6).
#[tokio::test]
async fn two_runs_give_byte_identical_transcripts() {
    let (first, first_secrets) = run().await;
    let (second, second_secrets) = run().await;
    runner::assert_identical(&first, &second, &[&first_secrets, &second_secrets]);
}
