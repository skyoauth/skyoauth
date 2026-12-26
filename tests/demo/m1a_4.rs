//! Demo journey M1a-4 (docs/proposals/demo-walkthroughs.md §1, M1a): a
//! widening write needs a second approver, over the wire. The viewer sees
//! the toggle (`widening_second_approver`), a gated keyset version and a
//! gated trust source each go pending at the first actor's request and
//! change no target, approvals refused to the requester and to the
//! `trust_admin`, and a distinct `security_admin`'s approval apply the
//! change. It maps to A48, A04 and A05 (not A37, the predicate row),
//! partially, as `security::a48`, `security::a04` and `security::a05` test
//! them. It is a walk-through, not evidence: these tests are not scenario
//! tests, no name in them matches `a\d\d_` and no stage lists them; those
//! modules' tests stay the proof. A refusal over the wire is one of the
//! codes `forbidden`, `invalid_request`, `conflict`, `not_approvable` and
//! `not_found` and names no rule, so the journey does not show which rule
//! refused: `security::a48` and `security::a05` assert each by its type.
//!
//! Against a fresh test database, served as the server serves it
//! ([`Installation`]). Every row but the keyset parent comes from the built
//! `skyoauth-operator` (its `bootstrap` and `remote` commands) or from the
//! service's start; no `psql` and no SQL writes. The keyset parent has no
//! writer or route, so the bare writer makes it, and the transcript says
//! so. The commands are shown shortened and the binary as `operator`, as in
//! `demo::m1a_1`.
//!
//! 1. the setup, with `widening_second_approver` off: the start, the
//!    bootstrapped `security_admin`, a tenant, a second instance
//!    `security_admin` and the tenant's `trust_admin`, two egress allowlist
//!    entries and the tenant's keyset with its first version (`signing-a`,
//!    day 0 to day 30), each applied at once;
//! 2. the toggle (A48): the first `security_admin` asks to turn it on,
//!    which goes pending and changes no table but the operation, its event
//!    and the chain's head; the requester's own approve is `forbidden`; the
//!    `trust_admin`'s is refused `forbidden` at the CLI's read of the
//!    operation, so no approve is sent; the second `security_admin`'s
//!    applies it, with the approve event and the policy's update event;
//! 3. a second approve: the CLI reads the operation as applied and sends
//!    nothing; the service's own refusal of an applied operation is shown
//!    by a `reject` of it, `not_approvable`. Turning the setting off
//!    (widening, acknowledged) goes pending as well and the second
//!    `security_admin` rejects it, so it stays on;
//! 4. and 5. the gated keyset version and trust source of
//!    [`super::m1a_4_gated`].
//!
//! Each gated request, decision and refused write is compared with the
//! ledger taken before it ([`crate::security::ledger`]): a pending request, a
//! cancel and a reject change only `administrative_operation`,
//! `audit_event` and `audit_chain_head`, an approval those and its
//! target's table, and a refusal nothing. The journey asserts every outcome
//! as it goes, so it fails, whatever its golden says, if a request applies
//! at once, a refusal turns into another, or a command appends other audit
//! events than its own.
//!
//! The IDs are the service's, from `SequentialIds` given to the mirror, the
//! socket and the listener, and their clocks are fixed, so two runs give
//! the same transcript ([`two_runs_give_byte_identical_transcripts`]); the
//! one random value, the `instance_id` the start generates, is shown as
//! `ID`, and no digest, key coordinate, fingerprint, time, path or address
//! is printed. The golden test ([`the_transcript_matches_its_golden`])
//! compares with `tests/demo/golden/m1a/m1a-4.jsonl` (`runner::finish`).
//!
//! That another connection sees nothing of an approve until its transaction
//! commits cannot be seen through the CLI: the library-level test
//! [`an_open_toggle_approval_is_invisible_to_another_connection`] asserts
//! it, apart from the transcript.
//!
//! Not shown: `single_actor_mode` (a deployment setting mirrored at start,
//! under which one `security_admin` acts alone; `security::a48`), an audited
//! operator write under the gate, and the egress allowlist writes' own gate
//! (with the gate on, a create or an enable goes pending; the journey adds
//! its entries with the gate off).

use std::time::SystemTime;

use serde_json::json;
use skyoauth_scenarios::pg::TestDb;
use skyoauth_service::ids::{IdKind, test_support::SequentialIds};
use skyoauth_service::jwk::DEFAULT_ALLOWED_ALGORITHMS;
use skyoauth_service::operation::{
    ApprovalEcho, ApprovalIds, ApprovalScope, Clock, Gated, Submission, approve_operation,
    prepare_approval, submit_widening_toggle,
};
use skyoauth_service::persistence::registry::{
    self, AdminRole, BootstrapRequest, bootstrap_instance,
};

use super::helpers::{TRUST_ANCHOR, new_id, operator, unchanged_line};
use super::installation::{
    Installation, SECURITY_ADMIN, TRUST_ADMIN, assert_written, security_admin_actor, text,
};
use super::m1a_4_gated::{self, PARTNER_DISCOVERY, PRIVATE_D, RELEASE_DISCOVERY};
use super::m1a_4_wire::{
    Operator, PENDING_TABLES, decide, delta, events, operation, operation_lines, pending, plan,
};
use super::m1a_9::test_recovery_public_key;
use super::redaction::Secrets;
use super::runner::{self, Journey, Transcript, count};
use crate::security::ledger::{audit_head, ledger};
use crate::security::tls_fixture::{CLIENT_CA_2_REF, CLIENT_CA_REF};
use crate::security::wire_fixture::{at, key};

/// The journey's ids and title (§6.1, §6.2).
pub(super) static JOURNEY: Journey = Journey {
    milestone: "M1a",
    id: "M1a-4",
    title: "A widening write needs a second approver: toggle, keyset, trust source",
};

/// The TLS fixture leaf of the second `security_admin`, under `client_ca`
/// (the first's is [`SECURITY_ADMIN`], the `trust_admin`'s [`TRUST_ADMIN`]).
const SECOND_ADMIN: &str = "client_p256";

/// The policy as the CLI reads it, after asserting its values.
fn policy(installation: &Installation, by: &Operator, on: bool, revision: i64) -> String {
    let body = installation.read(by.leaf, ["instance-security-policy", "get"], &[]);
    assert!(
        body["widening_second_approver"] == on
            && body["single_actor_mode"] == false
            && body["revision"] == revision,
        "the policy read: {body}"
    );
    format!(
        "policy: widening_second_approver {}, revision {}",
        if on { "on" } else { "off" },
        count(revision)
    )
}

/// An operator enrolled with `leaf`'s key, holding `role` (in `tenant`, if
/// any), by the `security_admin` `by`, the gate off.
async fn enroll(
    installation: &mut Installation,
    by: &Operator,
    (leaf, anchor): (&'static str, &str),
    role: &str,
    tenant: Option<&str>,
) -> Operator {
    let key_file = installation.key_file(leaf);
    let enrolled = installation
        .created(
            by.leaf,
            ["operators", "enroll"],
            &[
                "--public-key",
                &key_file,
                "--trust-anchor-ref",
                anchor,
                "--acknowledge-widening",
            ],
            &by.actor,
            &[
                ("admin_identity.create", "success_widening"),
                ("admin_credential.create", "success_widening"),
            ],
        )
        .await;
    let id = text(&enrolled["operator"], "id").to_owned();
    assert_eq!(
        text(&enrolled["credential"], "public_identity"),
        installation.identity(leaf)
    );
    let mut flags = vec!["--operator", id.as_str(), "--role", role];
    if let Some(tenant) = tenant {
        flags.extend(["--tenant", tenant]);
    }
    flags.push("--acknowledge-widening");
    let binding = installation
        .created(
            by.leaf,
            ["operator-roles", "create"],
            &flags,
            &by.actor,
            &[("admin_role_binding.create", "success_widening")],
        )
        .await;
    assert_written(
        "the role binding",
        &binding,
        &json!({"admin_id": id, "role": role, "tenant_id": tenant, "status": "enabled"}),
    );
    Operator {
        leaf,
        actor: security_admin_actor(&id),
        id,
    }
}

/// What the setup made.
struct Setup {
    first: Operator,
    second: Operator,
    trust: Operator,
    /// The bootstrapped operator's credential, which the toggle's plan holds.
    credential: String,
    tenant: String,
    partner_entry: String,
}

/// Step 1, the setup but the keyset.
async fn provision(installation: &mut Installation, t: &mut Transcript) -> Setup {
    t.caption("Setup: the service starts, a tenant, three operators, egress entries and a keyset");
    t.command("registry::mirror::sync(deployment), the call the server makes at start");
    installation.start().await;
    let at_start = installation.policy().await;
    assert!(!at_start.widening_second_approver && !at_start.single_actor_mode);
    t.output(&[
        "instance_id: a new UUIDv7, random, so shown as ID",
        "widening_second_approver: off: a widening write, acknowledged, applies at once",
    ]);

    t.note("The recovery key is the public key of the committed TEST-ONLY recovery.test-key.json");
    t.command(format!(
        "operator bootstrap --instance-id ID --credential-spki sec.der --trust-anchor {CLIENT_CA_REF} --recovery-key HEX"
    ));
    let bootstrapped = installation.bootstrap().await;
    let first = Operator {
        leaf: SECURITY_ADMIN,
        actor: security_admin_actor(&bootstrapped.admin),
        id: bootstrapped.admin,
    };
    t.output(&[format!("security_admin: {} (the first)", first.id)]);

    t.command("operator remote tenants create --name example --status enabled");
    let tenant = installation
        .created(
            first.leaf,
            ["tenants", "create"],
            &["--name", "example", "--status", "enabled"],
            &first.actor,
            &[("tenant.create", "success")],
        )
        .await;
    let tenant = text(&tenant, "id").to_owned();
    t.output(&[format!("tenant: {tenant}")]);

    t.command(
        "operator remote operators enroll, then operator-roles create, each --acknowledge-widening",
    );
    let second = enroll(
        installation,
        &first,
        (SECOND_ADMIN, CLIENT_CA_REF),
        "security_admin",
        None,
    )
    .await;
    let trust = enroll(
        installation,
        &first,
        (TRUST_ADMIN, CLIENT_CA_2_REF),
        "trust_admin",
        Some(&tenant),
    )
    .await;
    t.output(&[
        format!("security_admin: {} (the second)", second.id),
        format!("trust_admin: {}, of tenant {tenant}", trust.id),
    ]);

    let mut entries = Vec::new();
    for destination in [PARTNER_DISCOVERY, RELEASE_DISCOVERY] {
        t.note(format!("--exact-destination {destination}"));
        t.command(
            "operator remote egress-allowlist create --purpose oidc_discovery --status enabled --acknowledge-widening",
        );
        let entry = installation
            .created(
                first.leaf,
                ["egress-allowlist", "create"],
                &[
                    "--purpose",
                    "oidc_discovery",
                    "--exact-destination",
                    destination,
                    "--status",
                    "enabled",
                    "--acknowledge-widening",
                ],
                &first.actor,
                &[("egress_allowlist_entry.create", "success_widening")],
            )
            .await;
        entries.push(text(&entry, "id").to_owned());
        t.output(&[format!("egress entry: {}, enabled", text(&entry, "id"))]);
    }
    assert_eq!(
        audit_head(installation.pool()).await,
        installation.asserted_events()
    );
    Setup {
        first,
        second,
        trust,
        credential: bootstrapped.credential,
        tenant,
        partner_entry: entries.swap_remove(0),
    }
}

/// An instance decision, as the transcript shows it.
const APPROVE: &str = "operator remote operations approve --operation ID --request-digest=DIGEST --expected-revision 1";

/// Steps 2 and 3, the toggle.
async fn toggle(installation: &mut Installation, t: &mut Transcript, setup: &Setup) {
    let Setup {
        first,
        second,
        trust,
        credential,
        ..
    } = setup;
    t.caption(
        "The toggle (A48): the first security_admin asks to turn widening_second_approver on",
    );
    t.command(
        "operator remote instance-security-policy update --widening-second-approver true --expected-revision 1",
    );
    let before = ledger(installation.pool()).await;
    let on = pending(
        installation,
        first,
        ["instance-security-policy", "update"],
        &[
            "--widening-second-approver",
            "true",
            "--expected-revision",
            "1",
        ],
    );
    assert_eq!(on.expected_revision, 1);
    let mut lines = vec![format!(
        "result: pending, not applied: operation {}, expected revision 1",
        on.id
    )];
    lines.extend(
        events(
            installation,
            &[("administrative_operation.create", first, &on.id, "success")],
        )
        .await,
    );
    lines.extend(
        delta(
            installation.pool(),
            "the toggle on",
            &before,
            &PENDING_TABLES,
        )
        .await,
    );
    lines.push(policy(installation, first, false, 1));
    t.output(&lines);

    t.command("operator remote operations get --operation ID, the second security_admin");
    let read = operation(
        installation,
        second,
        None,
        &on,
        first,
        "instance_security_policy_update",
        "pending",
    );
    assert_eq!(
        plan(&read),
        json!({"widening_second_approver": true, "requester_credential_id": credential}),
        "the toggle's plan"
    );
    let mut lines = operation_lines(&read).to_vec();
    lines.push("  plan: widening_second_approver true, and the requester's credential".into());
    lines.push("  its request_digest and expected_revision: what an approve echoes".into());
    t.output(&lines);

    t.caption("The requester may not approve it, and the trust_admin may not even read it");
    t.note("The first security_admin, the requester: the CLI reads the operation and sends the approve");
    t.command(APPROVE);
    let before = ledger(installation.pool()).await;
    let mut lines = decide(installation, first, "approve", None, &on).refused(
        "approve",
        true,
        "refused by the server: forbidden",
    );
    let unchanged =
        unchanged_line(installation.pool(), "the requester's own approve", &before).await;
    lines.push(unchanged);
    t.output(&lines);
    t.note("The trust_admin: the CLI's read of the operation is refused, so no approve is sent");
    t.command(APPROVE);
    let mut lines = decide(installation, trust, "approve", None, &on).refused(
        "approve",
        false,
        "refused by the server: forbidden",
    );
    let unchanged = unchanged_line(installation.pool(), "the trust_admin's approve", &before).await;
    lines.push(unchanged);
    t.output(&lines);

    t.caption("A distinct security_admin approves: the change and its events are applied");
    t.command(APPROVE);
    let before = ledger(installation.pool()).await;
    let answer = decide(installation, second, "approve", None, &on).applied();
    assert!(
        answer["operation_id"] == on.id.as_str()
            && answer["object"]["widening_second_approver"] == true
            && answer["object"]["revision"] == 2,
        "{answer}"
    );
    let instance_id = text(&answer["object"], "instance_id").to_owned();
    let mut lines = vec!["result: applied: widening_second_approver on, revision 2".to_owned()];
    lines.extend(
        events(
            installation,
            &[
                (
                    "administrative_operation.approve",
                    second,
                    &on.id,
                    "success",
                ),
                (
                    "instance_security_policy.update",
                    first,
                    &instance_id,
                    "success",
                ),
            ],
        )
        .await,
    );
    lines.extend(
        delta(
            installation.pool(),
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
    let read = operation(
        installation,
        first,
        None,
        &on,
        first,
        "instance_security_policy_update",
        "applied",
    );
    lines.push(format!("the operation is {}", text(&read, "outcome")));
    lines.push(policy(installation, first, true, 2));
    t.output(&lines);

    t.caption("An applied operation cannot be decided again");
    t.note("The CLI reads the operation as applied and sends no approve");
    t.command(APPROVE);
    let before = ledger(installation.pool()).await;
    let mut lines = decide(installation, second, "approve", None, &on).refused(
        "approve",
        true,
        "the decision was not sent: the operation is not pending",
    );
    let unchanged = unchanged_line(installation.pool(), "the second approve", &before).await;
    lines.push(unchanged);
    t.output(&lines);
    t.note("A reject is sent whatever the operation's outcome: the service refuses it");
    t.command("operator remote operations reject --operation ID, the second security_admin");
    let mut lines = decide(installation, second, "reject", None, &on).refused(
        "reject",
        true,
        "refused by the server: not_approvable",
    );
    let unchanged = unchanged_line(installation.pool(), "the late reject", &before).await;
    lines.push(unchanged);
    t.output(&lines);

    t.caption("Turning it off is widening too: it waits, and the second security_admin rejects it");
    t.note("Turning it off is widening, so the command also takes --acknowledge-widening");
    t.command(
        "operator remote instance-security-policy update --widening-second-approver false --expected-revision 2",
    );
    let before = ledger(installation.pool()).await;
    let off = pending(
        installation,
        first,
        ["instance-security-policy", "update"],
        &[
            "--widening-second-approver",
            "false",
            "--expected-revision",
            "2",
            "--acknowledge-widening",
        ],
    );
    assert_eq!(off.expected_revision, 2);
    let mut lines = vec![format!(
        "result: pending, not applied: operation {}, expected revision 2",
        off.id
    )];
    lines.extend(
        events(
            installation,
            &[("administrative_operation.create", first, &off.id, "success")],
        )
        .await,
    );
    lines.extend(
        delta(
            installation.pool(),
            "the toggle off",
            &before,
            &PENDING_TABLES,
        )
        .await,
    );
    t.output(&lines);
    t.command("operator remote operations reject --operation ID, the second security_admin");
    let before = ledger(installation.pool()).await;
    let answer = decide(installation, second, "reject", None, &off).applied();
    assert!(answer["id"] == off.id.as_str() && answer["outcome"] == "rejected");
    let read = operation(
        installation,
        first,
        None,
        &off,
        first,
        "instance_security_policy_update",
        "rejected",
    );
    let mut lines = operation_lines(&read).to_vec();
    lines.extend(
        events(
            installation,
            &[(
                "administrative_operation.reject",
                second,
                &off.id,
                "success",
            )],
        )
        .await,
    );
    lines.extend(delta(installation.pool(), "the reject", &before, &PENDING_TABLES).await);
    lines.push(policy(installation, first, true, 2));
    t.output(&lines);
}

/// Runs the journey on `installation` and returns its transcript. Panics on
/// any outcome the journey does not expect.
async fn journey(installation: &mut Installation) -> Transcript {
    let mut t = Transcript::new(&JOURNEY);
    t.caption("A widening write waits for a second approver: pending first, applied by another");
    let setup = provision(installation, &mut t).await;
    let (keyset, written) =
        m1a_4_gated::first_version(installation, &mut t, &setup.trust, &setup.tenant).await;
    t.note("widening_second_approver is off: each widening write so far applied at once");
    toggle(installation, &mut t, &setup).await;
    m1a_4_gated::keyset_version(
        installation,
        &mut t,
        &setup.first,
        &setup.trust,
        &setup.tenant,
        &keyset,
        &written,
    )
    .await;
    m1a_4_gated::trust_source(
        installation,
        &mut t,
        &setup.first,
        &setup.second,
        &setup.trust,
        &setup.tenant,
        &setup.partner_entry,
    )
    .await;

    let head = audit_head(installation.pool()).await;
    assert_eq!(head, installation.asserted_events());
    let mut connection = installation.pool().acquire().await.unwrap();
    registry::verify_audit_chain(&mut connection)
        .await
        .expect("an intact audit chain");
    drop(connection);
    t.note(
        "Not shown: single_actor_mode, a deployment setting under which one security_admin acts \
         alone;\nan audited operator write and an egress create or enable under the gate",
    );
    t.caption(
        "Gated requests left their targets unchanged until a distinct approver approved them",
    );
    t
}

/// The journey on a fresh installation, with the secrets of that run: the
/// database's and the placeholder private member the refused upload
/// carried.
async fn run() -> (Transcript, Secrets) {
    let mut installation = Installation::new().await;
    let transcript = journey(&mut installation).await;
    let mut secrets = installation.finish().await;
    secrets.add("the refused upload's placeholder d", PRIVATE_D);
    (transcript, secrets)
}

/// The journey's transcript passes the format and redaction checks, is
/// written to `SKYOAUTH_DEMO_OUT` when that is set, and equals the
/// committed golden `tests/demo/golden/m1a/m1a-4.jsonl` (or is written as
/// it with `SKYOAUTH_DEMO_BLESS=1`).
#[tokio::test(flavor = "multi_thread")]
async fn the_transcript_matches_its_golden() {
    let (transcript, secrets) = run().await;
    runner::finish(&transcript, &secrets);
}

/// Two runs on two fresh databases give byte-identical transcripts (§6.6).
#[tokio::test(flavor = "multi_thread")]
async fn two_runs_give_byte_identical_transcripts() {
    let (first, first_secrets) = run().await;
    let (second, second_secrets) = run().await;
    runner::assert_identical(&first, &second, &[&first_secrets, &second_secrets]);
}

// ---------------------------------------------------------------------------
// What the CLI cannot show

/// The seeds of the operators' keys ([`key`]) of the library-level test.
const FIRST: u8 = 0x41;
const SECOND: u8 = 0x42;
/// The instance's ID of that test, a UUIDv7 (IR-057).
const INSTANCE_ID: &str = "019a9f3c-5b2e-7c41-9d8e-000000000004";

/// The approve's clock (D28), set by the journey.
struct ApproveClock(SystemTime);

impl Clock for ApproveClock {
    fn now(&self) -> SystemTime {
        self.0
    }
}

/// Until the approve's transaction commits, another connection reads the
/// old policy and every table row for row as before it; after it, the new
/// policy. Called at library level: the listener holds its own transaction.
#[tokio::test]
async fn an_open_toggle_approval_is_invisible_to_another_connection() {
    let db = TestDb::create().await;
    let pool = db.pool().await;
    let ids = SequentialIds::new();
    let (first_key, second_key) = (key(FIRST), key(SECOND));
    let (admin, credential, binding, event) = (
        new_id(&ids, IdKind::AdminIdentity),
        new_id(&ids, IdKind::AdminCredential),
        new_id(&ids, IdKind::AdminRoleBinding),
        new_id(&ids, IdKind::AuditEvent),
    );
    let mut transaction = pool.begin().await.unwrap();
    bootstrap_instance(
        &mut transaction,
        &BootstrapRequest {
            instance_id: INSTANCE_ID,
            admin_id: &admin,
            credential_id: &credential,
            public_identity: &first_key,
            trust_anchor_ref: TRUST_ANCHOR,
            binding_id: &binding,
            recovery_public_key: &test_recovery_public_key(),
            audit_event_id: &event,
            now: at(0),
        },
    )
    .await
    .unwrap();
    transaction.commit().await.unwrap();
    operator(&pool, &ids, SECOND, AdminRole::SecurityAdmin, None).await;

    let operation_id = new_id(&ids, IdKind::AdministrativeOperation);
    let event_id = new_id(&ids, IdKind::AuditEvent);
    let mut transaction = pool.begin().await.unwrap();
    let outcome = submit_widening_toggle(
        &mut transaction,
        &Submission {
            public_identity: &first_key,
            acknowledge_widening: false,
            operation_id: &operation_id,
            event_id: &event_id,
            now: at(10),
        },
        1,
        true,
    )
    .await
    .unwrap();
    transaction.commit().await.unwrap();
    let Gated::Pending(request) = outcome else {
        panic!("the toggle is not pending: {outcome:?}");
    };

    let prepared = prepare_approval(
        &pool,
        &second_key,
        ApprovalScope::Instance,
        &request.id,
        DEFAULT_ALLOWED_ALGORITHMS,
        at(30),
    )
    .await
    .unwrap();
    let before = ledger(&pool).await;
    let (approve_operation_id, approve_event_id, write_event_id) = (
        new_id(&ids, IdKind::AdministrativeOperation),
        new_id(&ids, IdKind::AuditEvent),
        new_id(&ids, IdKind::AuditEvent),
    );
    let mut transaction = pool.begin().await.unwrap();
    approve_operation(
        &mut transaction,
        &second_key,
        ApprovalScope::Instance,
        &prepared,
        &ApprovalEcho {
            request_digest: request.request_digest,
            expected_revision: request.expected_revision,
        },
        &ApprovalIds {
            approve_operation_id: &approve_operation_id,
            approve_event_id: &approve_event_id,
            write_event_id: &write_event_id,
        },
        &ApproveClock(at(30)),
    )
    .await
    .unwrap();
    let outside = registry::get_instance_security_policy(&pool).await.unwrap();
    assert!(!outside.widening_second_approver && outside.revision == 1);
    assert!(
        ledger(&pool).await == before,
        "the approve is visible before its commit"
    );
    transaction.commit().await.unwrap();
    let committed = registry::get_instance_security_policy(&pool).await.unwrap();
    assert!(committed.widening_second_approver && committed.revision == 2);
    db.drop([pool]).await;
}
