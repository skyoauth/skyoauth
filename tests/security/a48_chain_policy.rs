//! A48 over the served admin listener, on the no-SQL installation of
//! [`super::a48_chain`] (the startup mirror, the socket's bootstrap by the
//! built binary, the listener over mutual TLS): the deployment's
//! `single_actor_mode` and audit sink as the policy's mirrored, read-only
//! columns. The single-actor positive with the mode set in deployment
//! configuration (its test's docs), and the refusal of an online write to
//! `single_actor_mode` or the audit sink fields (tasks §8 A48, "an online
//! write to `single_actor_mode` or the audit sink fields"; IR-053), below.
//!
//! **Expected** (docs/contracts/public-api.md, the instance security policy
//! row and API-157): "`widening_second_approver` is the only field writable
//! online; a PATCH naming a read-only or unknown field is rejected, not
//! ignored; `single_actor_mode`, `audit_sink_config_digest` and
//! `audit_sink_validated_at` are read-only mirrors of deployment
//! configuration"; a body that "names an unknown or read-only member at
//! any level ... MUST be rejected, not ignored", the server's 400
//! `invalid_request`. API-156 forbids changing any of the three. The
//! requests are the harness's own (`harness::admin_tls`), since the
//! binary's body is "the client's own, exactly
//! `{"widening_second_approver":<bool>,"expected_revision":N}`"
//! (docs/proposals/operator-cli-remote.md, S9b PR 3): it offers no such
//! write, which the probe of an unknown flag shows (exit 2, nothing sent).
//!
//! **What is asserted.** Each probe, sent by the bootstrapped instance
//! `security_admin` at the policy's current revision, is the catalogue's
//! `invalid_request` exactly (`security::wire_fixture`'s
//! `assert_wire_error`), and after all of them every table and the audit
//! chain's head are as before (`security::ledger`), the stored policy row
//! included. The same caller's toggle without the member is then taken:
//! under `single_actor_mode`, where a probe the server took would have
//! applied at once, it is 200 `applied`; after a restart that turns the
//! mode off, where it would have queued an operation, 202 `pending`. Each
//! answer leaves the mirrored columns as the last start wrote them.
//!
//! **A48 partial: no claim.** Registered on A48's planned M1a stage, these
//! count for nothing until it says otherwise.

use serde_json::{Value, json};
use skyoauth_service::admin_http::INSTANCE_SECURITY_POLICY;

use super::{
    a22_binary::Run,
    a22_binary_operators::{WIDENING_HINT, refused_with, with_result},
    a22_tls_writes::{assert_ok, assert_pending},
    a48_chain::{UPDATE, toggle},
    a48_chain_fixture::{Chain, FIRST, SINK, events_after, operator, policy_of, start},
    ledger::{assert_unchanged, changed_tables},
    wire_fixture::{assert_wire_error, wire_error},
};
use crate::harness::admin_tls::Request;

/// A sink digest no start configures.
const OTHER_SINK: [u8; 32] = [0x5e; 32];

/// A validation time: the stage's bootstrap time, in microseconds.
const VALIDATED_AT: i64 = 1_790_000_000_000_000;

/// The `PATCH` of the policy with `body` and the one `application/json`
/// `Content-Type`.
fn patch(body: &Value) -> Request {
    Request::patch(INSTANCE_SECURITY_POLICY, body.to_string().into_bytes())
        .header("Content-Type", "application/json")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The probes at `revision` of a row whose mode is `mode` and whose digest
/// is `digest`: each names `single_actor_mode`, `audit_sink_config_digest`
/// or `audit_sink_validated_at` (the stored value or another one), with a
/// well-formed toggle, acknowledged or not, at the current
/// revision, so that the member alone can refuse it.
fn probes(revision: i64, mode: bool, digest: Option<[u8; 32]>) -> Vec<Value> {
    let stored_digest = digest.map(|digest| hex(&digest));
    vec![
        json!({"widening_second_approver": true, "expected_revision": revision,
               "single_actor_mode": !mode}),
        json!({"widening_second_approver": true, "expected_revision": revision,
               "single_actor_mode": mode}),
        json!({"widening_second_approver": true, "single_actor_mode": !mode,
               "expected_revision": revision}),
        json!({"widening_second_approver": false, "expected_revision": revision,
               "acknowledge_widening": true, "single_actor_mode": !mode}),
        json!({"widening_second_approver": true, "expected_revision": revision,
               "audit_sink_config_digest": null}),
        json!({"widening_second_approver": true, "expected_revision": revision,
               "audit_sink_config_digest": hex(&OTHER_SINK)}),
        json!({"widening_second_approver": true, "expected_revision": revision,
               "audit_sink_config_digest": stored_digest}),
        json!({"widening_second_approver": true, "expected_revision": revision,
               "audit_sink_validated_at": null}),
        json!({"widening_second_approver": true, "expected_revision": revision,
               "audit_sink_validated_at": VALIDATED_AT}),
        json!({"widening_second_approver": true, "expected_revision": revision,
               "audit_sink_config_digest": hex(&OTHER_SINK),
               "audit_sink_validated_at": VALIDATED_AT}),
        json!({"widening_second_approver": true, "expected_revision": revision,
               "single_actor_mode": !mode, "audit_sink_config_digest": null,
               "audit_sink_validated_at": null}),
    ]
}

/// Every probe of [`probes`] by [`FIRST`] is 400 `invalid_request`, and
/// together they leave every table, the audit chain and the stored policy
/// row as they were.
async fn assert_probes_refused(chain: &Chain, revision: i64, mode: bool, digest: Option<[u8; 32]>) {
    let policy = chain.stored_policy().await;
    assert_eq!(
        (policy.revision, policy.single_actor_mode),
        (revision, mode)
    );
    let before = chain.ledger().await;
    for body in probes(revision, mode, digest) {
        let answer = chain.send(FIRST, patch(&body)).await;
        assert_wire_error(&answer, &wire_error("invalid_request"), &body.to_string());
    }
    assert_unchanged("the online writes", &before, &chain.ledger().await);
    assert_eq!(chain.stored_policy().await, policy);
}

/// See the module docs. Under `single_actor_mode` with a configured sink
/// (its digest, no validation time) at revision 1, every probe is refused
/// and writes nothing; the binary's `instance-security-policy update` with
/// a `--single-actor-mode` or `--audit-sink-config-digest` flag is exit 2
/// with nothing on standard output and nothing written; the toggle alone is
/// 200 `{"result":"applied","object":<the policy>}`, the object the policy
/// read then serves, the row at revision 2 with the gate on and the mode
/// and digest as mirrored. After a restart that mirrors the mode off and
/// no sink (the revision kept), every probe at revision 2 is refused and
/// writes nothing, and the toggle alone is 202 `pending`, the row
/// unchanged.
#[tokio::test(flavor = "multi_thread")]
async fn a48_neg_an_online_write_of_single_actor_mode_or_the_audit_sink_fields_is_refused_over_the_listener()
 {
    let mut chain = start(true, Some(SINK)).await;
    let bootstrap = chain.bootstrap().await;
    assert_probes_refused(&chain, 1, true, Some(SINK)).await;

    let first = chain.workstation(FIRST);
    let before = chain.ledger().await;
    for flag in ["--single-actor-mode", "--audit-sink-config-digest"] {
        let mut flags = vec![
            "--widening-second-approver",
            "true",
            "--expected-revision",
            "1",
        ];
        flags.extend([flag, "false"]);
        let run = first.run(&UPDATE, &flags);
        assert_eq!((run.code, run.stdout.as_str()), (2, ""), "{flag}: {run:?}");
        assert_eq!(
            run.stderr,
            format!(
                "skyoauth-operator: remote instance-security-policy update has no flag {flag}\n\
                 Run `skyoauth-operator --help` for the usage.\n"
            ),
            "{flag}"
        );
    }
    assert_unchanged("the binary's unknown flags", &before, &chain.ledger().await);

    let toggle = json!({"widening_second_approver": true, "expected_revision": 1});
    let answer = chain.send(FIRST, patch(&toggle)).await;
    let applied = assert_ok(&answer, "the toggle alone");
    let members: Vec<&String> = applied.as_object().unwrap().keys().collect();
    assert_eq!(members, ["object", "result"], "{applied}");
    assert_eq!(applied["result"], "applied", "{applied}");
    let served = chain.raw(FIRST, INSTANCE_SECURITY_POLICY).await;
    assert_eq!(
        applied["object"],
        serde_json::from_str::<Value>(&served).unwrap()
    );
    assert_eq!(
        chain.stored_policy().await,
        policy_of(&chain.instance_id, true, true, Some(SINK), 2)
    );

    chain.restart(false, None).await;
    assert_probes_refused(&chain, 2, false, None).await;
    let toggle = json!({"widening_second_approver": true, "expected_revision": 2});
    let answer = chain.send(FIRST, patch(&toggle)).await;
    assert_pending(
        &answer,
        &bootstrap.admin_id,
        "the toggle alone, the mode off",
    );
    assert_eq!(
        chain.stored_policy().await,
        policy_of(&chain.instance_id, true, false, None, 2)
    );
    chain.finish().await;
}

/// The chain with `single_actor_mode` set in deployment configuration: the
/// first start mirrors the mode and a configured sink's digest (no
/// validation time), the socket's bootstrap adopts the row, and the one
/// bootstrapped `security_admin` turns the gate on and then off, each
/// applied at once (API-156: "one actor only when `single_actor_mode` is
/// on, and that actor holds `security_admin`"): exit 0, `--json` the
/// policy as the listener then serves it with `"result":"applied"`, the
/// policy row at the next revision with the mode and the sink's digest as
/// mirrored, the policy and audit tables changed and no operation, one
/// `instance_security_policy.update` event by the actor with the outcome
/// `success_single_actor` (proposal Q4's pick); the toggle off without
/// `--acknowledge-widening` is still exit 1 `widening_not_acknowledged`,
/// nothing written (the user's ruling, 2026-11-24).
#[tokio::test(flavor = "multi_thread")]
async fn a48_pos_single_actor_mode_from_the_deployment_lets_the_bootstrapped_admin_toggle_at_once()
{
    let chain = start(true, Some(SINK)).await;
    let bootstrap = chain.bootstrap().await;
    let first = chain.workstation(FIRST);
    let body = chain.raw(FIRST, INSTANCE_SECURITY_POLICY).await;
    let policy: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        (
            &policy["single_actor_mode"],
            &policy["audit_sink_config_digest"],
            policy.get("audit_sink_validated_at")
        ),
        (&json!(true), &json!(hex(&SINK)), Some(&Value::Null))
    );
    for (on, revision, more) in [
        ("true", 1, &[][..]),
        ("false", 2, &["--acknowledge-widening"][..]),
    ] {
        let expected_revision = revision.to_string();
        if on == "false" {
            let before = chain.ledger().await;
            let run = first.run(&UPDATE, &toggle(on, &expected_revision, &[]));
            assert_eq!(
                run,
                refused_with(
                    "instance-security-policy update",
                    "widening_not_acknowledged",
                    WIDENING_HINT
                )
            );
            assert_unchanged("the unacknowledged toggle", &before, &chain.ledger().await);
        }
        let before = chain.ledger().await;
        let mut flags = toggle(on, &expected_revision, more);
        flags.push("--json");
        let run = first.run(&UPDATE, &flags);
        let body = chain.raw(FIRST, INSTANCE_SECURITY_POLICY).await;
        assert_eq!(
            run,
            Run {
                code: 0,
                stdout: with_result(&body, "applied"),
                stderr: String::new()
            }
        );
        let after = chain.ledger().await;
        assert_eq!(
            changed_tables(&before, &after),
            [
                "audit_chain_head",
                "audit_event",
                "instance_security_policy"
            ]
        );
        let events = events_after(&chain.pool, before.head).await;
        assert_eq!(
            events,
            [(
                "instance_security_policy.update".to_owned(),
                operator(&bootstrap.admin_id),
                "success_single_actor".to_owned()
            )]
        );
        assert_eq!(
            chain.stored_policy().await,
            policy_of(
                &chain.instance_id,
                on == "true",
                true,
                Some(SINK),
                revision + 1
            )
        );
    }
    chain.finish().await;
}
