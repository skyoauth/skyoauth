//! A22 with the built `skyoauth-operator` binary against the real admin
//! listener: the operator and credential narrowings of
//! `docs/proposals/operator-cli-remote.md` ("S9b PR 5c, the operator and
//! credential narrowings, as built"), `remote operators disable` and
//! `remote credentials revoke`, run as a process over real mutual TLS on
//! the stage of [`super::a22_binary_operators`], answered by the service's
//! `PATCH` routes (`service/src/admin_http/operators.rs`, `disable` and
//! `revoke`). The operator's own tests (`operator/tests/cli/
//! remote_operator_writes.rs`) answer scripted bytes; the "S9b closing" row
//! of the tasks names this real-listener test as held by no other row.
//!
//! **What is asserted.** An applied narrowing prints the row as `get`
//! prints it, the row as the listener then serves it, and `result:
//! applied` (`--json`: its members and `"result":"applied"`); it changes
//! the row's table and the audit tables only. A repeat is the service's
//! 409 `stale_revision` (the row has no revision: its status moved), on
//! which the binary re-reads the row once, on a second connection, and
//! reports it `already_disabled` (`already_revoked`), exit 0, nothing on
//! standard error, the ledger unchanged (the proposal: "`stale_revision`
//! re-reads the row"). Every refusal is exit 1 with the service's code and
//! the proposal's hint (`conflict` only; the texts are the binary's,
//! `cmd_remote_status.rs`, `operator_written`), the ledger unchanged, each
//! with a positive control.
//!
//! **What is not claimed.** The re-read that finds the row still enabled
//! (`result: unexpected_state`, exit 1) and the 202 contradiction (exit 5)
//! are the operator's own tests': the service never answers either
//! (`stale_revision` only once the row is narrowed; never 202).
//!
//! **A22 partial: no claim.** Like the other A22 tests, these are
//! registered on A22's planned M1a stage and count for nothing until it
//! says otherwise.

use serde_json::{Value, json};
use skyoauth_service::persistence::registry::{self, AdminRole, AdminRoleBindingChanges, Status};

use super::{
    a22_binary::{Run, refused},
    a22_binary_operators::{
        Admins, CREDENTIAL_MEMBERS, FIRST, OPERATOR_MEMBERS, SECOND, admins, credential,
        credential_uri, identity_of, operator, operator_uri, printed, raw_as, refused_with,
        with_result,
    },
    a22_binary_writes::workstation,
    a22_tls_writes::stage,
    ledger::{assert_unchanged, changed_tables, ledger},
    tls_fixture::{CLIENT_CA_2_REF, CLIENT_CA_REF},
};

/// The hint of an operator disable refused `conflict`.
const LAST_ADMIN_HINT: &str = "the write would leave no active instance security_admin, which \
                               the service refuses: give that role to another operator first";
/// The hint of a credential revocation refused `conflict`.
const LAST_CREDENTIAL_HINT: &str = "the write would leave no active instance security_admin, \
                                    which the service refuses: give that role to another \
                                    operator, or another credential to this one, first";

/// `adm_target`, with the enabled credentials `crd_t1` and `crd_t2`.
async fn target(admins: &Admins) {
    let stage = &admins.stage;
    operator(stage, "adm_target", 1).await;
    for (n, id) in [(1, "crd_t1"), (2, "crd_t2")] {
        credential(stage, id, "adm_target", &identity_of(n), CLIENT_CA_REF).await;
    }
}

/// The flags of a revocation of `credential` of `operator`, then `more`.
fn revocation<'a>(operator: &'a str, credential: &'a str, more: &[&'a str]) -> Vec<&'a str> {
    let mut flags = vec!["--operator", operator, "--credential", credential];
    flags.extend(more);
    flags
}

/// Exit 0, `stdout`, nothing on standard error.
fn ok(stdout: String) -> Run {
    Run {
        code: 0,
        stdout,
        stderr: String::new(),
    }
}

/// The revocation of `crd_t1` through the binary: exit 0, the credential
/// printed as the listener then serves it (`disabled`, `revoked_at` a
/// time) and `result: applied`, the credential and audit tables changed,
/// `crd_t2` still enabled. Its repeat, text and `--json`, is the service's
/// `stale_revision` and the re-read: exit 0, the credential as served and
/// `result: already_revoked`, nothing on standard error, the ledger
/// unchanged. Then the disable of `adm_target`, `--json`: the operator as
/// served, `disabled`, with `"result":"applied"`, the identity and audit
/// tables changed; its repeat, `already_disabled` in text and `--json`,
/// the ledger unchanged.
#[tokio::test(flavor = "multi_thread")]
async fn a22_pos_the_binary_narrows_an_operator_and_a_credential_then_finds_them_already_so() {
    let admins = admins().await;
    let stage = &admins.stage;
    target(&admins).await;
    let revoke = ["credentials", "revoke"];
    let before = ledger(&stage.pool).await;
    let run = admins
        .first
        .run(&revoke, &revocation("adm_target", "crd_t1", &[]));
    let body = admins.raw(&credential_uri("adm_target", "crd_t1")).await;
    assert_eq!(run, ok(printed(&body, &CREDENTIAL_MEMBERS, "applied")));
    let revoked: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        (&revoked["status"], revoked["revoked_at"].is_i64()),
        (&json!("disabled"), true),
        "{body}"
    );
    let applied = ledger(&stage.pool).await;
    assert_eq!(
        changed_tables(&before, &applied),
        ["admin_credential", "audit_chain_head", "audit_event"]
    );
    let other = admins.object(&credential_uri("adm_target", "crd_t2")).await;
    assert_eq!(
        (&other["status"], &other["revoked_at"]),
        (&json!("enabled"), &Value::Null)
    );

    let run = admins
        .first
        .run(&revoke, &revocation("adm_target", "crd_t1", &[]));
    assert_eq!(
        run,
        ok(printed(&body, &CREDENTIAL_MEMBERS, "already_revoked"))
    );
    let run = admins
        .first
        .run(&revoke, &revocation("adm_target", "crd_t1", &["--json"]));
    assert_eq!(run, ok(with_result(&body, "already_revoked")));
    assert_unchanged(
        "the repeated revocation",
        &applied,
        &ledger(&stage.pool).await,
    );

    let disable = ["operators", "disable"];
    let flags = ["--operator", "adm_target", "--json"];
    let run = admins.first.run(&disable, &flags);
    let body = admins.raw(&operator_uri("adm_target")).await;
    assert_eq!(run, ok(with_result(&body, "applied")));
    let disabled: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(disabled["status"], "disabled", "{body}");
    let applied_again = ledger(&stage.pool).await;
    assert_eq!(
        changed_tables(&applied, &applied_again),
        ["admin_identity", "audit_chain_head", "audit_event"]
    );
    let run = admins.first.run(&disable, &flags[..2]);
    assert_eq!(
        run,
        ok(printed(&body, &OPERATOR_MEMBERS, "already_disabled"))
    );
    let run = admins.first.run(&disable, &flags);
    assert_eq!(run, ok(with_result(&body, "already_disabled")));
    assert_unchanged(
        "the repeated disable",
        &applied_again,
        &ledger(&stage.pool).await,
    );
    admins.finish().await;
}

/// The service's refusals of a narrowing reach the operator as the
/// proposal documents them, each exit 1 with no hint, nothing on standard
/// output, the ledger unchanged: a credential of another operator
/// (`crd_t1` on `adm_other`'s path) and a missing credential or operator
/// are `not_found` (public-api: "a missing operator, or a credential that
/// is not the path operator's, is 404 `not_found`"); an instance `auditor`
/// (`client_p256`) is `forbidden` for both writes. The controls: the
/// revocation of `crd_t1` on its own operator's path and the disable of
/// `adm_target` by `FIRST`, each exit 0.
#[tokio::test(flavor = "multi_thread")]
async fn a22_neg_the_binary_narrowings_the_listener_refuses_write_nothing() {
    const AUDITOR: &str = "client_p256";
    let admins = admins().await;
    let stage = &admins.stage;
    target(&admins).await;
    operator(stage, "adm_other", 2).await;
    credential(stage, "crd_o1", "adm_other", &identity_of(3), CLIENT_CA_REF).await;
    stage
        .enroll(AUDITOR, CLIENT_CA_REF, AdminRole::Auditor)
        .await;
    let auditor = workstation(stage, AUDITOR);
    let before = ledger(&stage.pool).await;
    let revoke = ["credentials", "revoke"];
    let disable = ["operators", "disable"];
    for flags in [
        revocation("adm_other", "crd_t1", &[]),
        revocation("adm_target", "crd_zzz", &[]),
        revocation("adm_zzz", "crd_t1", &[]),
    ] {
        let run = admins.first.run(&revoke, &flags);
        assert_eq!(run, refused("credentials revoke", "not_found"), "{flags:?}");
    }
    let run = admins.first.run(&disable, &["--operator", "adm_zzz"]);
    assert_eq!(run, refused("operators disable", "not_found"));
    let run = auditor.run(&revoke, &revocation("adm_target", "crd_t1", &[]));
    assert_eq!(run, refused("credentials revoke", "forbidden"));
    let run = auditor.run(&disable, &["--operator", "adm_target"]);
    assert_eq!(run, refused("operators disable", "forbidden"));
    assert_unchanged(
        "the refused narrowings",
        &before,
        &ledger(&stage.pool).await,
    );

    let run = admins
        .first
        .run(&revoke, &revocation("adm_target", "crd_t1", &["--json"]));
    let body = admins.raw(&credential_uri("adm_target", "crd_t1")).await;
    assert_eq!(run, ok(with_result(&body, "applied")));
    let run = admins
        .first
        .run(&disable, &["--operator", "adm_target", "--json"]);
    let body = admins.raw(&operator_uri("adm_target")).await;
    assert_eq!(run, ok(with_result(&body, "applied")));
    let kept = admins.object(&credential_uri("adm_other", "crd_o1")).await;
    assert_eq!(kept["status"], "enabled", "{kept}");
    admins.finish().await;
}

/// A narrowing that would leave no active instance `security_admin` is the
/// service's 409 `conflict` (public-api: "one that would leave no active
/// instance `security_admin` is 409 `conflict`"), with the proposal's hint
/// for each write, the ledger unchanged: with the bootstrap's `rb_first`
/// disabled, `FIRST` is the one active instance `security_admin`, and its
/// disable of its own operator and its revocation of its own credential
/// are refused. Once `SECOND` is also an instance `security_admin`,
/// `FIRST`'s revocation of its own credential applies (exit 0, printed as
/// `SECOND` then reads it); `FIRST`'s repeat is then refused
/// `unauthenticated` at the instance read, before any `PATCH` (the
/// proposal: "A caller whose own `--cert` credential the row disables ...
/// is refused `unauthenticated` at the instance read before any `PATCH`
/// once the write applied"), not reported revoked, the ledger unchanged;
/// `SECOND`'s repeat is `already_revoked` (exit 0).
#[tokio::test(flavor = "multi_thread")]
async fn a22_neg_the_binary_narrowing_of_the_last_active_instance_security_admin_is_conflict() {
    let stage = stage().await;
    stage
        .enroll(FIRST, CLIENT_CA_REF, AdminRole::SecurityAdmin)
        .await;
    let off = AdminRoleBindingChanges {
        status: Status::Disabled,
    };
    registry::test_support::update_admin_role_binding(&stage.pool, "rb_first", 1, &off)
        .await
        .unwrap();
    let first = workstation(&stage, FIRST);
    let (own, crd) = (format!("adm_{FIRST}"), format!("crd_{FIRST}"));
    let revoke = ["credentials", "revoke"];
    let before = ledger(&stage.pool).await;
    let run = first.run(&["operators", "disable"], &["--operator", &own]);
    assert_eq!(
        run,
        refused_with("operators disable", "conflict", LAST_ADMIN_HINT)
    );
    let run = first.run(&revoke, &revocation(&own, &crd, &[]));
    assert_eq!(
        run,
        refused_with("credentials revoke", "conflict", LAST_CREDENTIAL_HINT)
    );
    assert_unchanged(
        "the last admin's narrowings",
        &before,
        &ledger(&stage.pool).await,
    );

    stage
        .enroll(SECOND, CLIENT_CA_2_REF, AdminRole::SecurityAdmin)
        .await;
    let second = workstation(&stage, SECOND);
    let run = first.run(&revoke, &revocation(&own, &crd, &[]));
    let body = raw_as(&stage, SECOND, &credential_uri(&own, &crd)).await;
    assert_eq!(run, ok(printed(&body, &CREDENTIAL_MEMBERS, "applied")));
    let revoked = ledger(&stage.pool).await;
    let run = first.run(&revoke, &revocation(&own, &crd, &[]));
    assert_eq!(run, refused("credentials revoke", "unauthenticated"));
    assert_unchanged(
        "the revoked caller's repeat",
        &revoked,
        &ledger(&stage.pool).await,
    );
    let run = second.run(&revoke, &revocation(&own, &crd, &[]));
    assert_eq!(
        run,
        ok(printed(&body, &CREDENTIAL_MEMBERS, "already_revoked"))
    );
    stage.finish().await;
}
