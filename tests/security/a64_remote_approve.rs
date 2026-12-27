//! A64's remote approval against the Linux service (tasks §8 row A64,
//! "scoped remote writes"; T13.3, T13.10): a pending gated write requested
//! by one instance `security_admin` is approved by another with the built
//! `skyoauth-operator` (`remote operations approve`) over mutual TLS, on the
//! built `skyoauth-service` run as a separate server process.
//!
//! **Evidence for A64's M1a stage**, on its `scenarios-pg/x86_64` leg. The
//! stage is [`super::a64_remote`]'s. Its bootstrapped `security_admin`
//! enrolls a second key and binds it `security_admin`; then it requests the
//! toggle of `widening_second_approver`, the one write that is pending
//! whatever the gate is.
//!
//! **The binaries.** `SKYOAUTH_SERVICE_BIN` and `SKYOAUTH_OPERATOR_BIN`
//! must both be set, so this test fails, never skips, without them.

use serde_json::{Value, json};

use super::{
    a22_binary::Workstation,
    a22_binary_writes::{approve, refusal, review},
    a48_chain::{UPDATE, toggle},
    a48_chain_fixture::operator,
    a64_remote::{Remote, SECURITY_ADMIN, credentials_of, events_after, file, remote, text},
    ledger::{assert_unchanged, ledger},
    tls_fixture::CLIENT_CA_REF,
};
use crate::harness::admin_tls::{credential_identity, spki};

/// The second instance `security_admin`'s key, under `client_ca`.
const APPROVER: &str = "client_p256";

/// A second instance `security_admin`, enrolled and bound by the first
/// while the gate is off: its operator ID and workstation.
fn approver(remote: &Remote) -> (String, Workstation) {
    let tls = &remote.installation.tls;
    let key = file(
        &remote.installation,
        "approver.der",
        spki(tls, APPROVER).as_ref(),
    );
    let enrolled = remote.applied(
        &remote.security_admin,
        &["operators", "enroll"],
        &[
            "--public-key",
            &key,
            "--trust-anchor-ref",
            CLIENT_CA_REF,
            "--acknowledge-widening",
        ],
    );
    let id = text(&enrolled["operator"], "id").to_owned();
    remote.applied(
        &remote.security_admin,
        &["operator-roles", "create"],
        &[
            "--operator",
            &id,
            "--role",
            "security_admin",
            "--acknowledge-widening",
        ],
    );
    let workstation = Workstation::at(tls, &remote.address, &remote.instance_id, APPROVER);
    (id, workstation)
}

/// `remote WORDS` with `flags` and `--json` by `who`, a read: the object.
fn read(remote: &Remote, who: &Workstation, words: &[&str], flags: &[&str]) -> Value {
    let flags = [flags, &["--json"]].concat();
    let run = remote.run(who, words, &flags);
    assert_eq!(
        (run.code, run.stderr.as_str()),
        (0, ""),
        "{words:?}: {run:?}"
    );
    let mut object: Value = serde_json::from_str(&run.stdout).unwrap();
    object.as_object_mut().unwrap().remove("result");
    object
}

/// The toggle on is pending, refused to its requester with nothing written,
/// and applied by the other `security_admin`'s approve: the policy the
/// server then serves has the gate on at revision 2, and the events name
/// the requester and the approver.
#[tokio::test(flavor = "multi_thread")]
async fn a64_pos_an_approve_sent_by_the_operator_applies_on_the_served_binary() {
    let remote = remote().await;
    let identity = credential_identity(&remote.installation.tls, SECURITY_ADMIN);
    let requester = credentials_of(remote.pool(), &identity).await[0].0.clone();
    let (approver_id, approver) = approver(&remote);
    let get = ["instance-security-policy", "get"];
    let before = read(&remote, &remote.security_admin, &get, &[]);
    assert_eq!(before["widening_second_approver"], json!(false), "{before}");

    let head = ledger(remote.pool()).await.head;
    let run = remote.run(&remote.security_admin, &UPDATE, &toggle("true", "1", &[]));
    assert_eq!((run.code, run.stderr.as_str()), (0, ""), "{run:?}");
    assert!(run.stdout.starts_with("result: pending"), "{run:?}");
    let id = run
        .stdout
        .lines()
        .find_map(|line| line.strip_prefix("operation_id: "))
        .unwrap_or_else(|| panic!("no operation ID: {run:?}"))
        .trim_matches('"')
        .to_owned();
    let operation = read(
        &remote,
        &remote.security_admin,
        &["operations", "get"],
        &["--operation", &id],
    );
    assert_eq!(
        (&operation["actor_id"], &operation["outcome"]),
        (&json!(requester), &json!("pending")),
        "{operation}"
    );

    let requested = ledger(remote.pool()).await;
    let own = approve(&remote.security_admin, &operation, &[]);
    assert_eq!(
        (own.code, own.stdout.as_str()),
        (1, ""),
        "the requester's approve: {own:?}"
    );
    assert_eq!(
        own.stderr,
        format!(
            "{}{}",
            review(&operation),
            refusal("operations approve", "forbidden")
        )
    );
    assert_unchanged(
        "the requester's approve",
        &requested,
        &ledger(remote.pool()).await,
    );

    let run = approve(&approver, &operation, &[]);
    assert_eq!((run.code, &run.stderr), (0, &review(&operation)), "{run:?}");
    let object = run
        .stdout
        .strip_prefix(&format!("operation_id: {}\nobject: ", operation["id"]))
        .and_then(|rest| rest.strip_suffix("\nresult: applied\n"))
        .unwrap_or_else(|| panic!("not applied: {run:?}"));
    let object: Value = serde_json::from_str(object).unwrap();
    let after = read(&remote, &approver, &get, &[]);
    assert_eq!(after, object);
    assert_eq!(
        (&after["widening_second_approver"], &after["revision"]),
        (&json!(true), &json!(2)),
        "{after}"
    );

    let events = events_after(remote.pool(), head).await;
    let events: Vec<(&str, &str)> = events
        .iter()
        .map(|(_, actor, action, _, _)| (actor.as_str(), action.as_str()))
        .collect();
    let (requester, approver_actor) = (operator(&requester), operator(&approver_id));
    assert_eq!(
        events,
        [
            (requester.as_str(), "administrative_operation.create"),
            (approver_actor.as_str(), "administrative_operation.approve"),
            (requester.as_str(), "instance_security_policy.update"),
        ]
    );
    remote.finish().await;
}
