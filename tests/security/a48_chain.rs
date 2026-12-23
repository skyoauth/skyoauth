//! A48 through the served surfaces only: from an empty installation to the
//! `widening_second_approver` toggle with the built `skyoauth-operator`
//! binary, over the service's deployment-local socket and its admin
//! listener, with no SQL write anywhere (tasks §8 A48: "portable
//! operator/local verifier, no SQL or M4 dependency; missing roles deny";
//! T13.3, T13.8, T13.10).
//!
//! **The served installation** ([`start`], in [`super::a48_chain_fixture`]), one fresh database per test,
//! holding only the migrations: what the server's `serve()` does at start
//! (`service/src/main.rs`), mirroring before it serves (the server binds
//! its listeners before the mirror, so that a bind failure writes nothing;
//! bind failures are outside these tests), on pools of the database's
//! runtime login (`TestDb::runtime_pool`, the server's role). First the
//! startup mirror of deployment configuration (`registry::mirror::sync`,
//! S8; IR-053), which inserts the instance security policy row with a
//! generated `instance_id`, the configured `single_actor_mode` and audit
//! sink digest, and its `instance_security_policy.create` event; then the
//! deployment-local transport on a Unix socket (`security::local_fixture`,
//! T13.3's service-local transport, the local verifier) and the admin
//! listener over mutual TLS (`security::tls_fixture`, S7b). `sync` mirrors
//! the default signature algorithm policy where the server mirrors the
//! configured one (`sync_with_algorithms`); nothing here depends on it.
//! The mirror is the server's own write, not the test's: this module
//! writes no row itself and reads with read-only SQL only ([`events_after`],
//! as `security::a48`'s `events`; and the shared ledger).
//!
//! **The chain** ([`Chain::bootstrap`](super::a48_chain_fixture::Chain::bootstrap) and the tests): the binary's
//! `status` over the socket prints the mirrored `instance_id`, which the
//! binary's `bootstrap` then names (docs/proposals/operator-cli-online.md,
//! "`bootstrap`": "the `--instance-id` to give is the one `status` prints
//! before the bootstrap: bootstrap adopts that row"), enrolling
//! `client_ed25519`'s key as the first instance `security_admin`
//! ([`FIRST`]). Every later step is a `remote` command of the binary
//! against the admin listener (docs/proposals/operator-cli-remote.md), as
//! the operator presenting a fixture leaf: an enrollment, a role binding,
//! the toggle and the approve of a pending operation. The binary runs as in
//! `security::a22_binary` (`SKYOAUTH_OPERATOR_BIN`, which must be set: the
//! tests fail otherwise).
//!
//! **What is asserted.** Each binary output is the one the proposals
//! document, compared byte for byte with the object the listener then
//! serves; and the stored state after each step: the registry's own reads
//! (`get_instance_security_policy`, `authorize_operator`,
//! `get_admin_credential`, `get_administrative_operation`), the tables a
//! step changed (`security::ledger`) and, for the toggle, its audit events
//! (`administrative_operation.create`, `.approve`,
//! `instance_security_policy.update`, docs/contracts/identity-registry.md).
//! A refusal leaves every table and the audit chain's head as they were.
//! The installation, its restart ([`Chain::restart`](super::a48_chain_fixture::Chain::restart), the mirror again
//! while the listener serves) and the bootstrap are shared with
//! [`super::a48_chain_policy`].
//!
//! **Not covered here.** The service binary itself does not run: the
//! start is library calls that `serve()` makes, the mirror before anything
//! is served, so the
//! deployment's variables (`SKYOAUTH_SINGLE_ACTOR_MODE`, the sink's) are not
//! read here, the audit sink task that `serve()` spawns is not run, and the
//! mirror's IDs are `SequentialIds`, not the server's `RandomIds` (the variables' reading is the service's own tests'). The
//! socket's clock is fixed at the wire tests' bootstrap time and the
//! listener's an hour later (`wire_fixture::FixedClock`); the operator
//! binary reads the system clock for the certificates only. The human
//! chain (M1b) and the tenant, audience, origin, client, principal, source
//! and grant writes of the row's chain are not driven here.
//!
//! **A48 partial: no claim.** Registered on A48's planned M1a stage, these
//! count for nothing until it says otherwise; layout §2 "Second-approver
//! flow coverage" says what of the row stays open.

use serde_json::{Value, json};
use skyoauth_service::{
    admin_http::INSTANCE_SECURITY_POLICY,
    persistence::registry::{AdminRole, AuthorizedOperator, RegistryError, get_admin_identity},
};

use super::{
    a22_binary::{Run, refused},
    a22_binary_operators::{WIDENING_HINT, binding_uri, plan, refused_with, with_result},
    a22_binary_writes::{approve, refusal, review},
    a48_chain_fixture::{
        AUDITOR, FIRST, REQUESTED, SECOND, THIRD, actions, events_after, operator, policy_of, start,
    },
    ledger::{assert_unchanged, changed_tables},
    tls_fixture::{CLIENT_CA_2_REF, CLIENT_CA_REF},
};

/// The flags of `remote operators enroll` of the key in `file` under
/// `reference`, acknowledged, then `more`.
fn enrollment<'a>(file: &'a str, reference: &'a str, more: &[&'a str]) -> Vec<&'a str> {
    let mut flags = vec![
        "--public-key",
        file,
        "--trust-anchor-ref",
        reference,
        "--acknowledge-widening",
    ];
    flags.extend(more);
    flags
}

/// The flags of `remote operator-roles create` of `role` on the instance
/// for `operator`, acknowledged, then `more`.
fn binding<'a>(operator: &'a str, role: &'a str, more: &[&'a str]) -> Vec<&'a str> {
    let mut flags = vec![
        "--operator",
        operator,
        "--role",
        role,
        "--acknowledge-widening",
    ];
    flags.extend(more);
    flags
}

/// The flags of a toggle to `on` at `revision`, then `more`.
pub(super) fn toggle<'a>(on: &'a str, revision: &'a str, more: &[&'a str]) -> Vec<&'a str> {
    let mut flags = vec![
        "--widening-second-approver",
        on,
        "--expected-revision",
        revision,
    ];
    flags.extend(more);
    flags
}

pub(super) const UPDATE: [&str; 2] = ["instance-security-policy", "update"];
const GET: [&str; 2] = ["instance-security-policy", "get"];
const ENROLL: [&str; 2] = ["operators", "enroll"];
const BIND: [&str; 2] = ["operator-roles", "create"];

// ---------------------------------------------------------------------------
// The tests

/// The connection's setup steps, in their order, before the instance read
/// (the proposal's "Output and redaction").
const SETUP_STEPS: [&str; 4] = ["resolve", "connect", "handshake", "checks"];

/// `run`, made with `--verbose`, is `command`'s exit 1 `forbidden` after
/// exactly the steps `expected`.
/// The setup steps are skipped only as the first connection's prefix, so a
/// request before the instance read is in the sequence compared, and the
/// rest of the run is the refusal alone.
fn assert_forbidden_at(run: &Run, command: &str, expected: &[&str]) {
    const STEP: &str = "skyoauth-operator: step: ";
    let (steps, rest): (Vec<&str>, Vec<&str>) = run
        .stderr
        .split_inclusive('\n')
        .partition(|line| line.starts_with(STEP));
    let steps: Vec<&str> = steps
        .iter()
        .map(|line| line[STEP.len()..].trim_end())
        .collect();
    assert_eq!(steps.get(..4), Some(&SETUP_STEPS[..]), "{command}: {run:?}");
    assert_eq!(&steps[4..], expected, "{command}: {run:?}");
    let rest = Run {
        code: run.code,
        stdout: run.stdout.clone(),
        stderr: rest.concat(),
    };
    assert_eq!(rest, refused(command, "forbidden"), "{command}: {run:?}");
}

/// The steps of a refusal at the instance identity read.
const AT_THE_IDENTITY_READ: [&str; 2] = ["instance read", "response 403"];
/// The steps of a request sent past the identity read and refused.
const AT_THE_REQUEST: [&str; 4] = ["instance read", "response 200", "request", "response 403"];
/// The steps of an approve refused at its operation read, before the
/// approve itself is sent.
const AT_THE_OPERATION_READ: [&str; 4] =
    ["instance read", "response 200", "request", "response 403"];

/// The workload chain with no SQL, `single_actor_mode` off as configured:
/// an empty installation started (the mirror's row, revision 1); before
/// any operator exists, [`FIRST`]'s policy read is `unauthenticated`; the
/// socket's `status` and `bootstrap` make `FIRST` the instance
/// `security_admin` ([`Chain::bootstrap`](super::a48_chain_fixture::Chain::bootstrap)), whose policy read then prints
/// the row as served. With the gate off, `FIRST` enrolls [`SECOND`]'s key
/// (`remote operators enroll`, applied at once: public-api, "201 ... when
/// `widening_second_approver` is off"), its operator and credential
/// stored; `SECOND`, authenticated without a role, is `forbidden` to read
/// the policy, to bind itself and to enroll (refused at the identity read,
/// so those requests are never sent; writing nothing); `FIRST` binds it `security_admin` (applied at once),
/// which the registry then authorizes. `FIRST`'s toggle on is pending
/// (API-156: a distinct second `security_admin` approver), its own
/// approve `forbidden` and writing nothing, and `SECOND`'s approve applies
/// it: the policy at revision 2 with the gate on, the mode and sink as
/// mirrored, the operation `applied`, the events the request's
/// `administrative_operation.create` by `FIRST`, then the approver's
/// `administrative_operation.approve` and the requester's
/// `instance_security_policy.update`. With the gate on, `FIRST`'s
/// enrollment of [`AUDITOR`]'s key and its `auditor` binding are pending
/// operations (`operator_enroll`, `operator_role_binding_create`) that
/// `SECOND` approves; the bound `auditor` is `forbidden` to read the
/// policy, to bind and to enroll (each request sent and refused), to toggle
/// and to approve (refused at the operation read, before its approve is
/// sent); `FIRST`'s toggle off needs `--acknowledge-widening` (exit 1
/// `widening_not_acknowledged` without it, nothing written), is pending
/// with it, and `SECOND` applies it at revision 3.
#[tokio::test(flavor = "multi_thread")]
async fn a48_pos_the_workload_chain_runs_from_an_empty_installation_through_the_served_surfaces() {
    let chain = start(false, None).await;
    let first = chain.workstation(FIRST);
    let second = chain.workstation(SECOND);
    let before = chain.ledger().await;
    let run = first.run(&GET, &[]);
    assert_eq!(
        run,
        refused("instance-security-policy get", "unauthenticated")
    );
    assert_unchanged("a read before bootstrap", &before, &chain.ledger().await);

    let bootstrap = chain.bootstrap().await;
    let first_admin = bootstrap.admin_id.as_str();
    let body = chain.raw(FIRST, INSTANCE_SECURITY_POLICY).await;
    assert_eq!(
        first.run(&GET, &["--json"]),
        Run {
            code: 0,
            stdout: with_result(&body, "ok"),
            stderr: String::new()
        }
    );
    let policy: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        (&policy["instance_id"], &policy["revision"]),
        (&json!(chain.instance_id), &json!(1))
    );

    // Enroll SECOND with the gate off: applied at once.
    let key = chain.key_file(SECOND);
    let before = chain.ledger().await;
    let run = first.run(&ENROLL, &enrollment(&key, CLIENT_CA_2_REF, &["--json"]));
    assert_eq!((run.code, run.stderr.as_str()), (0, ""), "{run:?}");
    let shown: Value = serde_json::from_str(&run.stdout).unwrap();
    let second_admin = shown["operator"]["id"].as_str().unwrap().to_owned();
    let second_credential = shown["credential"]["id"].as_str().unwrap().to_owned();
    let object = chain.enrolled(&second_admin, &second_credential).await;
    assert_eq!(run.stdout, with_result(&object, "applied"));
    chain
        .assert_enrolled(SECOND, &second_admin, &second_credential, CLIENT_CA_2_REF)
        .await;
    assert_eq!(
        chain.authorized(SECOND, AdminRole::SecurityAdmin).await,
        None
    );
    let enrolled = chain.ledger().await;
    assert_eq!(
        changed_tables(&before, &enrolled),
        [
            "admin_credential",
            "admin_identity",
            "audit_chain_head",
            "audit_event"
        ]
    );

    // SECOND without a role: each step refused, nothing written.
    let run = second.run(&GET, &["--verbose"]);
    let command = "instance-security-policy get";
    assert_forbidden_at(&run, command, &AT_THE_IDENTITY_READ);
    let run = second.run(
        &BIND,
        &binding(&second_admin, "security_admin", &["--verbose"]),
    );
    assert_forbidden_at(&run, "operator-roles create", &AT_THE_IDENTITY_READ);
    let auditor_key = chain.key_file(AUDITOR);
    let run = second.run(
        &ENROLL,
        &enrollment(&auditor_key, CLIENT_CA_REF, &["--verbose"]),
    );
    assert_forbidden_at(&run, "operators enroll", &AT_THE_IDENTITY_READ);
    assert_unchanged("SECOND without a role", &enrolled, &chain.ledger().await);

    // FIRST binds SECOND security_admin, at once.
    let run = first.run(
        &BIND,
        &binding(&second_admin, "security_admin", &["--json"]),
    );
    assert_eq!((run.code, run.stderr.as_str()), (0, ""), "{run:?}");
    let bound: Value = serde_json::from_str(&run.stdout).unwrap();
    let binding_id = bound["id"].as_str().unwrap();
    let body = chain.raw(FIRST, &binding_uri(binding_id)).await;
    assert_eq!(run.stdout, with_result(&body, "applied"));
    assert_eq!(
        chain.authorized(SECOND, AdminRole::SecurityAdmin).await,
        Some(AuthorizedOperator {
            admin_id: second_admin.clone(),
            credential_id: second_credential.clone(),
            binding_id: binding_id.to_owned(),
            role: AdminRole::SecurityAdmin,
        })
    );

    // The toggle on: pending, refused to its requester, applied by SECOND.
    let before = chain.ledger().await;
    let run = first.run(&UPDATE, &toggle("true", "1", &[]));
    let kind = "instance_security_policy_update";
    let operation = chain.pending(&run, kind, first_admin, 1).await;
    let requested = chain.ledger().await;
    assert_eq!(changed_tables(&before, &requested), REQUESTED);
    assert_eq!(
        actions(&events_after(&chain.pool, before.head).await),
        [(
            "administrative_operation.create",
            operator(first_admin).as_str()
        )]
    );
    assert_eq!(
        chain.stored_policy().await,
        policy_of(&chain.instance_id, false, false, None, 1)
    );
    let run = approve(&first, &operation, &[]);
    let refused_own = Run {
        code: 1,
        stdout: String::new(),
        stderr: format!(
            "{}{}",
            review(&operation),
            refusal("operations approve", "forbidden")
        ),
    };
    assert_eq!(run, refused_own);
    assert_unchanged("the requester's approve", &requested, &chain.ledger().await);
    let run = approve(&second, &operation, &[]);
    let body = chain.raw(FIRST, INSTANCE_SECURITY_POLICY).await;
    chain.assert_approved(&run, &operation, &body).await;
    assert_eq!(
        chain.stored_policy().await,
        policy_of(&chain.instance_id, true, false, None, 2)
    );
    assert_eq!(
        actions(&events_after(&chain.pool, requested.head).await),
        [
            (
                "administrative_operation.approve",
                operator(&second_admin).as_str()
            ),
            (
                "instance_security_policy.update",
                operator(first_admin).as_str()
            ),
        ]
    );

    // With the gate on: the auditor's enrollment and binding, approved.
    let run = first.run(&ENROLL, &enrollment(&auditor_key, CLIENT_CA_REF, &[]));
    let operation = chain.pending(&run, "operator_enroll", first_admin, 0).await;
    let planned = plan(&operation);
    let auditor_admin = planned["admin_id"].as_str().unwrap().to_owned();
    let auditor_credential = planned["credential_id"].as_str().unwrap().to_owned();
    assert!(matches!(
        get_admin_identity(&chain.pool, &auditor_admin).await,
        Err(RegistryError::NotFound)
    ));
    let run = approve(&second, &operation, &[]);
    let object = chain.enrolled(&auditor_admin, &auditor_credential).await;
    chain.assert_approved(&run, &operation, &object).await;
    chain
        .assert_enrolled(AUDITOR, &auditor_admin, &auditor_credential, CLIENT_CA_REF)
        .await;
    let run = first.run(&BIND, &binding(&auditor_admin, "auditor", &[]));
    let kind = "operator_role_binding_create";
    let operation = chain.pending(&run, kind, first_admin, 0).await;
    assert_eq!(chain.authorized(AUDITOR, AdminRole::Auditor).await, None);
    let run = approve(&second, &operation, &[]);
    let binding_id = plan(&operation)["binding_id"].as_str().unwrap().to_owned();
    let body = chain.raw(FIRST, &binding_uri(&binding_id)).await;
    chain.assert_approved(&run, &operation, &body).await;
    let authorized = chain.authorized(AUDITOR, AdminRole::Auditor).await;
    assert_eq!(authorized.map(|rows| rows.binding_id), Some(binding_id));
    assert_eq!(
        chain.authorized(AUDITOR, AdminRole::SecurityAdmin).await,
        None
    );

    // The bound auditor passes the identity read, so each step's own request
    // is sent and refused, nothing written.
    let auditor = chain.workstation(AUDITOR);
    let before = chain.ledger().await;
    let third_key = chain.key_file(THIRD);
    let binding_of_second = binding(&second_admin, "auditor", &["--verbose"]);
    let enrollment_of_third = enrollment(&third_key, CLIENT_CA_REF, &["--verbose"]);
    for (words, more) in [
        (GET, vec!["--verbose"]),
        (BIND, binding_of_second),
        (ENROLL, enrollment_of_third),
    ] {
        let command = words.join(" ");
        let run = auditor.run(&words, &more);
        assert_forbidden_at(&run, &command, &AT_THE_REQUEST);
    }
    assert_unchanged("the auditor's requests", &before, &chain.ledger().await);

    // The toggle off: the auditor refused, then acknowledged and approved.
    let before = chain.ledger().await;
    let run = auditor.run(
        &UPDATE,
        &toggle("false", "2", &["--acknowledge-widening", "--verbose"]),
    );
    assert_forbidden_at(&run, "instance-security-policy update", &AT_THE_REQUEST);
    let run = first.run(&UPDATE, &toggle("false", "2", &[]));
    assert_eq!(
        run,
        refused_with(
            "instance-security-policy update",
            "widening_not_acknowledged",
            WIDENING_HINT
        )
    );
    assert_unchanged("the refused toggles off", &before, &chain.ledger().await);
    let run = first.run(&UPDATE, &toggle("false", "2", &["--acknowledge-widening"]));
    let kind = "instance_security_policy_update";
    let operation = chain.pending(&run, kind, first_admin, 2).await;
    let requested = chain.ledger().await;
    // Pending, not applied: the gate stays on until the second approves.
    assert_eq!(changed_tables(&before, &requested), REQUESTED);
    assert_eq!(
        chain.stored_policy().await,
        policy_of(&chain.instance_id, true, false, None, 2)
    );
    let run = approve(&auditor, &operation, &["--verbose"]);
    assert_forbidden_at(&run, "operations approve", &AT_THE_OPERATION_READ);
    assert_unchanged("the auditor's approve", &requested, &chain.ledger().await);
    let run = approve(&second, &operation, &[]);
    let body = chain.raw(FIRST, INSTANCE_SECURITY_POLICY).await;
    chain.assert_approved(&run, &operation, &body).await;
    assert_eq!(
        chain.stored_policy().await,
        policy_of(&chain.instance_id, false, false, None, 3)
    );
    chain.finish().await;
}
