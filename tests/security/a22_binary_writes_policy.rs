//! A22 with the built `skyoauth-operator` binary against the real admin
//! listener: `remote instance-security-policy get` and `update` of
//! `docs/proposals/operator-cli-remote.md` ("S9b PR 3, the instance
//! security policy commands, as built") in each mode of the deployment's
//! `single_actor_mode`, on the stage of [`super::binary_tenant_fixture`]
//! ([`untoggled`]: the policy as bootstrapped, revision 1, the gate and the
//! mode off; `OTHER` and `SECOND` instance `security_admin`s, `REQUESTER`
//! `ten_a`'s `trust_admin`). The task row "Operator remote
//! instance-security-policy: a real-router test for get and update" asks
//! for these. The toggle pending and approved with the mode off and
//! `get --json` are here too, from the gate turned on through the binaries
//! ([`tenancy`]).
//!
//! **The mode.** `single_actor_mode` is a read-only mirror of deployment
//! configuration, never an online write (public-api, the policy row;
//! identity-registry IR-053). A start writes it through the startup mirror
//! (`registry::mirror::sync`, as `serve()` calls it), so [`mirror`] runs
//! that mirror on the stage's database as a restart with the mode given
//! would, while the listener serves: every toggle reads the row it locks,
//! so the next request sees the mode. The mirror keeps the revision.
//!
//! **What is asserted.** Under `single_actor_mode` a `security_admin`'s
//! toggle applies at once (public-api: "it answers 200 ... when the one
//! actor applies it under `single_actor_mode`, and 202 ... otherwise"):
//! exit 0, nothing on standard error, standard output the policy as the
//! listener then serves its read (text: its six members in the contract's
//! order and `result: applied`; `--json`: its members and
//! `"result":"applied"`), its revision `--expected-revision` plus one; the
//! policy and audit tables changed, no operation, one
//! `instance_security_policy.update` event `success_single_actor`. Once the
//! mode is off again the same request is pending and a second admin's
//! approve applies it, the operation's outcome `applied`. A toggle at a
//! revision the policy has left is 409 `stale_revision` in either mode, and
//! a caller without an enabled instance `security_admin` binding is 403
//! `forbidden` for both commands, under `single_actor_mode` too (API-156:
//! the one actor "holds `security_admin`"), each exit 1 with the ledger
//! unchanged and a positive control.
//!
//! **What is not claimed.** The exits 5 and 6, the answers the service
//! never gives (a 202 to the unacknowledged toggle off, an applied policy
//! of another instance) and the 503 before bootstrap are the operator's
//! and the wire tests'; the audit sink's mirrored members are not set here
//! (no sink is configured: both stay `null`).
//!
//! **A22 partial: no claim.** Like the other A22 tests, these are
//! registered on A22's planned M1a stage and count for nothing until it
//! says otherwise.

use std::time::{Duration, SystemTime};

use serde_json::{Value, json};
use skyoauth_service::{
    admin_http::INSTANCE_SECURITY_POLICY,
    ids::test_support::SequentialIds,
    persistence::registry::{
        self, AdminRole, AdminRoleBindingChanges, NewAdminRoleBinding, Status,
        mirror::{self, Deployment, MirroredSink},
    },
};

use super::{
    a22_binary::{Run, refused},
    a22_binary_operators::{printed, refused_with},
    a22_tls_writes::{INSTANCE_ID, SECOND},
    binary_tenant_fixture::{
        OTHER, Tenancy, appended, event_of, plan, printed_json, tenancy, unacknowledged, untoggled,
    },
    ledger::{assert_unchanged, changed_tables, ledger},
};

/// The policy's members, in the contract's order (public-api, the policy
/// row: exactly `{"instance_id","widening_second_approver",
/// "single_actor_mode","audit_sink_config_digest","audit_sink_validated_at",
/// "revision"}`).
const POLICY_MEMBERS: [&str; 6] = [
    "instance_id",
    "widening_second_approver",
    "single_actor_mode",
    "audit_sink_config_digest",
    "audit_sink_validated_at",
    "revision",
];

/// The hint of a toggle refused `stale_revision` (the proposal's PR 3,
/// "Messages").
const STALE: &str = "if an earlier attempt of this write may have committed, read the policy \
                     and compare its revision and widening_second_approver before writing \
                     again (remote instance-security-policy get)";

const UPDATE: [&str; 2] = ["instance-security-policy", "update"];
const GET: [&str; 2] = ["instance-security-policy", "get"];

/// The bound of the mirror's transaction (the server passes its acquire
/// timeout); nothing here waits for it.
const BOUND: Duration = Duration::from_secs(30);

/// The startup mirror of a deployment with `single_actor_mode` and no
/// audit sink, on the stage's database, with the audit event IDs of
/// `SequentialIds` of `seed` (one seed per call): it finds the
/// bootstrapped row, changes the mode, keeps the revision and the
/// instance ID.
async fn mirror(tenancy: &Tenancy, single_actor_mode: bool, seed: u64) {
    let deployment = Deployment {
        single_actor_mode,
        sink: MirroredSink::Absent,
    };
    let ids = SequentialIds::with_seed(seed);
    let outcome = mirror::sync(
        &tenancy.stage.pool,
        &deployment,
        &ids,
        SystemTime::now(),
        BOUND,
    )
    .await
    .expect("the startup mirror");
    assert!(
        !outcome.created && outcome.single_actor_mode_changed,
        "{outcome:?}"
    );
    assert_eq!(outcome.instance_id, INSTANCE_ID, "{outcome:?}");
}

/// The policy's body as `SECOND` reads it, and its value.
async fn policy(tenancy: &Tenancy) -> (String, Value) {
    let body = tenancy.raw(SECOND, INSTANCE_SECURITY_POLICY).await;
    let value = serde_json::from_str(&body).unwrap();
    (body, value)
}

/// `(widening_second_approver, single_actor_mode, revision)` of `policy`.
fn state(policy: &Value) -> (Value, Value, Value) {
    (
        policy["widening_second_approver"].clone(),
        policy["single_actor_mode"].clone(),
        policy["revision"].clone(),
    )
}

/// The flags of a toggle to `on` at `revision`, then `more`.
fn toggle<'a>(on: &'a str, revision: &'a str, more: &[&'a str]) -> Vec<&'a str> {
    let mut flags = vec![
        "--widening-second-approver",
        on,
        "--expected-revision",
        revision,
    ];
    flags.extend(more);
    flags
}

/// `adm_<OTHER>`'s one `instance_security_policy.update` event on the
/// instance, `success_single_actor`.
fn single_actor_event() -> [(String, String, String, String); 1] {
    [event_of(
        "instance_security_policy.update",
        OTHER,
        INSTANCE_ID,
        "success_single_actor",
    )]
}

/// The tables a toggle applied at once changes.
fn applied_tables() -> [String; 3] {
    [
        "audit_chain_head",
        "audit_event",
        "instance_security_policy",
    ]
    .map(str::to_owned)
}

/// `run`, made with `--verbose`, is `remote COMMAND` refused `forbidden` at
/// its own request: the instance read answered 200, then the command's
/// request answered 403 (the step lines, `operator`'s `Step`), and apart
/// from the step lines the output is the refusal's.
#[track_caller]
fn assert_refused_at_the_request(run: Run, command: &str, who: &str) {
    const STEP: &str = "skyoauth-operator: step: ";
    let (steps, rest): (Vec<&str>, Vec<&str>) = run
        .stderr
        .split_inclusive('\n')
        .partition(|line| line.starts_with(STEP));
    let steps: Vec<&str> = steps
        .iter()
        .map(|line| line[STEP.len()..].trim_end())
        .skip_while(|step| *step != "instance read")
        .collect();
    assert_eq!(
        steps,
        ["instance read", "response 200", "request", "response 403"],
        "{who}: {run:?}"
    );
    let without = Run {
        stderr: rest.concat(),
        ..run
    };
    assert_eq!(without, refused(command, "forbidden"), "{who}");
}

/// Exit 0, `stdout`, nothing on standard error.
fn ok(stdout: String) -> Run {
    Run {
        code: 0,
        stdout,
        stderr: String::new(),
    }
}

/// `adm_<OTHER>`'s instance binding is disabled and it is given an
/// enabled instance `auditor` binding instead.
async fn other_as_auditor(tenancy: &Tenancy) {
    let pool = &tenancy.stage.pool;
    let off = AdminRoleBindingChanges {
        status: Status::Disabled,
    };
    let binding = format!("rb_{OTHER}");
    registry::test_support::update_admin_role_binding(pool, &binding, 1, &off)
        .await
        .unwrap();
    registry::test_support::create_admin_role_binding(
        pool,
        &NewAdminRoleBinding {
            id: format!("rb_{OTHER}_auditor"),
            admin_id: format!("adm_{OTHER}"),
            role: AdminRole::Auditor,
            tenant_id: None,
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
}

// ---------------------------------------------------------------------------
// The tests

/// Under `single_actor_mode` (mirrored on: the policy still at revision 1,
/// the gate off), `OTHER`'s toggle on at 1 applies at once (200): the text
/// output is the policy's six members as its read then serves them and
/// `result: applied`, the gate on at revision 2, the mode on; the policy
/// and audit tables changed, one event `success_single_actor`, no
/// operation. The toggle off without `--acknowledge-widening` is still exit
/// 1 `widening_not_acknowledged` with the hint (API-156: never "turn it off
/// without `acknowledge_widening` ... under `single_actor_mode` too"), the
/// ledger unchanged; acknowledged, at 2, it applies at once, `--json`
/// printing the policy as read, the gate off at 3. Then the mode is
/// mirrored off: the same request (on, at 3) is pending, an
/// `instance_security_policy_update` operation at expected revision 3 whose
/// plan holds the value sent, and `SECOND`'s binary approves it, the
/// operation `applied` and the policy on at 4 (`Tenancy::toggle`); the
/// approval changed the operation, audit and policy tables.
#[tokio::test(flavor = "multi_thread")]
async fn a22_pos_the_binary_toggle_applies_at_once_under_single_actor_mode_and_is_pending_once_it_is_off()
 {
    let tenancy = untoggled().await;
    let stage = &tenancy.stage;
    mirror(&tenancy, true, 1).await;
    let (_, mirrored) = policy(&tenancy).await;
    assert_eq!(state(&mirrored), (json!(false), json!(true), json!(1)));

    let before = ledger(&stage.pool).await;
    let run = tenancy.other.run(&UPDATE, &toggle("true", "1", &[]));
    let (body, applied) = policy(&tenancy).await;
    assert_eq!(run, ok(printed(&body, &POLICY_MEMBERS, "applied")));
    assert_eq!(state(&applied), (json!(true), json!(true), json!(2)));
    assert_eq!(applied["instance_id"], INSTANCE_ID, "{body}");
    assert_eq!(
        changed_tables(&before, &ledger(&stage.pool).await),
        applied_tables()
    );
    assert_eq!(appended(stage, before.head).await, single_actor_event());

    let before = ledger(&stage.pool).await;
    let run = tenancy.other.run(&UPDATE, &toggle("false", "2", &[]));
    assert_eq!(run, unacknowledged("instance-security-policy update"));
    assert_unchanged(
        "the unacknowledged toggle off",
        &before,
        &ledger(&stage.pool).await,
    );
    let more = ["--acknowledge-widening", "--json"];
    let run = tenancy.other.run(&UPDATE, &toggle("false", "2", &more));
    let (body, applied) = policy(&tenancy).await;
    assert_eq!(run, ok(printed_json(&body)));
    assert_eq!(state(&applied), (json!(false), json!(true), json!(3)));
    assert_eq!(
        changed_tables(&before, &ledger(&stage.pool).await),
        applied_tables()
    );
    assert_eq!(appended(stage, before.head).await, single_actor_event());

    mirror(&tenancy, false, 2).await;
    let (_, mirrored) = policy(&tenancy).await;
    assert_eq!(state(&mirrored), (json!(false), json!(false), json!(3)));
    let before = ledger(&stage.pool).await;
    tenancy.toggle(true, 3).await;
    let (_, approved) = policy(&tenancy).await;
    assert_eq!(state(&approved), (json!(true), json!(false), json!(4)));
    assert_eq!(
        changed_tables(&before, &ledger(&stage.pool).await),
        [
            "administrative_operation",
            "audit_chain_head",
            "audit_event",
            "instance_security_policy"
        ]
    );
    tenancy.finish().await;
}

/// A toggle at a revision the policy is not at is the service's 409
/// `stale_revision` in either mode, exit 1 with the stale hint, nothing on
/// standard output, the ledger and the policy unchanged: with the mode off,
/// `OTHER`'s toggle on at 2 (the policy at 1), whose control at 1 is
/// pending (its operation at expected revision 1, plan `true`); under
/// `single_actor_mode`, the toggle on at 1 applies (the policy at 2), and
/// its repeat at 1 and the toggle off at 1 (acknowledged) are stale.
#[tokio::test(flavor = "multi_thread")]
async fn a22_neg_the_binary_toggle_at_a_stale_revision_is_refused_in_either_mode() {
    let tenancy = untoggled().await;
    let stage = &tenancy.stage;
    let stale = || refused_with("instance-security-policy update", "stale_revision", STALE);
    let (bootstrapped, _) = policy(&tenancy).await;
    let before = ledger(&stage.pool).await;
    let run = tenancy.other.run(&UPDATE, &toggle("true", "2", &[]));
    assert_eq!(run, stale());
    assert_unchanged(
        "the stale pending toggle",
        &before,
        &ledger(&stage.pool).await,
    );
    assert_eq!(policy(&tenancy).await.0, bootstrapped);
    let run = tenancy.other.run(&UPDATE, &toggle("true", "1", &[]));
    let kind = "instance_security_policy_update";
    let operation = tenancy.pending(&run, None, (OTHER, kind, 1)).await;
    assert_eq!(plan(&operation)["widening_second_approver"], true);

    mirror(&tenancy, true, 1).await;
    let run = tenancy.other.run(&UPDATE, &toggle("true", "1", &[]));
    let (body, applied) = policy(&tenancy).await;
    assert_eq!(run, ok(printed(&body, &POLICY_MEMBERS, "applied")));
    assert_eq!(state(&applied), (json!(true), json!(true), json!(2)));
    let before = ledger(&stage.pool).await;
    let ack = ["--acknowledge-widening"];
    for flags in [toggle("true", "1", &[]), toggle("false", "1", &ack)] {
        let run = tenancy.other.run(&UPDATE, &flags);
        assert_eq!(run, stale(), "{flags:?}");
    }
    assert_unchanged(
        "the stale applied toggles",
        &before,
        &ledger(&stage.pool).await,
    );
    assert_eq!(policy(&tenancy).await.0, body);
    tenancy.finish().await;
}

/// The policy's commands without an enabled instance `security_admin`
/// binding are 403 `forbidden` (public-api, the policy row: "403
/// `forbidden` for a usable credential without an enabled instance
/// `security_admin` binding (any other role, a tenant role's binding, an
/// instance `auditor`'s ...)"): `ten_a`'s `trust_admin` (`REQUESTER`, whose
/// instance read succeeds: any binding counts) and an instance `auditor`
/// (`OTHER`, rebound), each `get` and `update` exit 1 `forbidden`, nothing
/// on standard output, the `--verbose` steps showing the instance read
/// answered 200 and the command's own request 403, with the mode off and again under
/// `single_actor_mode`, which lets one actor act only if it holds
/// `security_admin`; the ledger unchanged across both. The controls:
/// `SECOND`'s `get --json` prints the policy as read, and its toggle under
/// `single_actor_mode` applies at once.
#[tokio::test(flavor = "multi_thread")]
async fn a22_neg_the_binary_policy_get_and_update_without_the_instance_security_admin_role_are_forbidden()
 {
    let tenancy = untoggled().await;
    let stage = &tenancy.stage;
    other_as_auditor(&tenancy).await;
    let refusals = async || {
        for (who, workstation) in [
            ("the trust_admin", &tenancy.requester),
            ("the auditor", &tenancy.other),
        ] {
            let run = workstation.run(&GET, &["--verbose"]);
            assert_refused_at_the_request(run, "instance-security-policy get", who);
            let run = workstation.run(&UPDATE, &toggle("true", "1", &["--verbose"]));
            assert_refused_at_the_request(run, "instance-security-policy update", who);
        }
    };
    let before = ledger(&stage.pool).await;
    refusals().await;
    assert_unchanged(
        "the refusals with the mode off",
        &before,
        &ledger(&stage.pool).await,
    );
    mirror(&tenancy, true, 1).await;
    let before = ledger(&stage.pool).await;
    refusals().await;
    assert_unchanged(
        "the refusals under single_actor_mode",
        &before,
        &ledger(&stage.pool).await,
    );

    let (body, _) = policy(&tenancy).await;
    let run = tenancy.approver.run(&GET, &["--json"]);
    let head = body.strip_suffix('}').unwrap();
    assert_eq!(run, ok(format!("{head},\"result\":\"ok\"}}\n")));
    let run = tenancy.approver.run(&UPDATE, &toggle("true", "1", &[]));
    let (body, applied) = policy(&tenancy).await;
    assert_eq!(run, ok(printed(&body, &POLICY_MEMBERS, "applied")));
    assert_eq!(state(&applied), (json!(true), json!(true), json!(2)));
    tenancy.finish().await;
}

/// The instance security policy through the binary. `get --json` prints
/// the policy read's body byte for byte and `"result":"ok"` (the gate on at
/// revision 2, from the stage's toggle through the binaries). The toggle
/// off without `--acknowledge-widening` is exit 1 `widening_not_acknowledged`
/// with the hint (public-api, the policy row: never "turn it off without
/// `acknowledge_widening`"; the proposal's PR 3), the ledger unchanged;
/// acknowledged, `OTHER`'s request is pending at revision 2 and `SECOND`'s
/// approve prints the policy as read, the gate off at 3, changing the
/// operation, audit and policy tables only. The toggle on again at 3 is
/// pending and approved the same way (revision 4), and `get` reads it.
#[tokio::test(flavor = "multi_thread")]
async fn a22_pos_the_binary_reads_and_toggles_the_instance_security_policy() {
    let tenancy = tenancy().await;
    let stage = &tenancy.stage;
    let get = ["instance-security-policy", "get"];
    let read = |run: Run, body: &str| {
        let head = body.strip_suffix('}').unwrap();
        let expected = format!("{head},\"result\":\"ok\"}}\n");
        assert_eq!(
            (run.code, run.stdout, run.stderr),
            (0, expected, String::new())
        );
    };
    let body = tenancy.raw(SECOND, INSTANCE_SECURITY_POLICY).await;
    assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["revision"], 2);
    read(tenancy.other.run(&get, &["--json"]), &body);

    let before = ledger(&stage.pool).await;
    let run = tenancy.other.run(
        &["instance-security-policy", "update"],
        &[
            "--widening-second-approver",
            "false",
            "--expected-revision",
            "2",
        ],
    );
    assert_eq!(run, unacknowledged("instance-security-policy update"));
    assert_unchanged(
        "the unacknowledged toggle off",
        &before,
        &ledger(&stage.pool).await,
    );

    for (on, revision) in [(false, 2), (true, 3)] {
        let before = ledger(&stage.pool).await;
        tenancy.toggle(on, revision).await;
        let body = tenancy.raw(SECOND, INSTANCE_SECURITY_POLICY).await;
        assert_eq!(
            changed_tables(&before, &ledger(&stage.pool).await),
            [
                "administrative_operation",
                "audit_chain_head",
                "audit_event",
                "instance_security_policy"
            ]
        );
        read(tenancy.approver.run(&get, &["--json"]), &body);
    }
    tenancy.finish().await;
}
