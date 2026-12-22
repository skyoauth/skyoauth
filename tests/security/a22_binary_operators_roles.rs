//! A22 with the built `skyoauth-operator` binary against the real admin
//! listener: the role binding writes of `docs/proposals/operator-cli-remote.md`
//! ("S9b PR 5b, the role binding writes, as built"), `remote operator-roles
//! create`, `enable` and `disable`, and the approve of their pending
//! operations (`operator_role_binding_create` and `_enable`) with `remote
//! operations approve`, run as a process over real mutual TLS on the stage
//! of [`super::a22_binary_operators`]. The operator's own tests
//! (`operator/tests/remote/role_writes.rs`,
//! `operator/tests/cli/remote_role_writes.rs`,
//! `operator/tests/cli/remote_decisions.rs`) answer scripted bytes; here the
//! service's routes answer (`service/src/admin_http/operators.rs`,
//! `service/src/admin/operator.rs`). The tasks row "Operator remote
//! operator, credential and role binding reads: a drift check and a
//! real-listener test", part (c).
//!
//! **The stage**: `FIRST` and `SECOND`, instance `security_admin`s;
//! `FIRST` writes, `SECOND` approves. `adm_target`, an operator with no
//! credential, is the bindings' operator; `ten_a` is an enabled tenant.
//! With `widening_second_approver` off every write applies at once; turned
//! on through the binaries ([`Admins::gate_on`]) every create and enable is
//! pending (public-api, `/admin/v1/operator-roles`: "201 ... when
//! `widening_second_approver` is off ..., otherwise 202"), a disable never.
//!
//! **What is asserted.** An applied write's output is the binding as the
//! listener serves its read afterwards, byte for byte with
//! `"result":"applied"` (`--json`), or its members' lines and `result:
//! applied`, at the revision of the proposal's answer matrix (a create 1,
//! an enable or a disable `--expected-revision` plus one); a pending
//! write's is the pending lines of the operation `SECOND` then reads, its
//! plan the five members of the matrix; an approve prints the binding as
//! served. Every refusal is exit 1 with the service's code and the hint the
//! proposal's "Refusals" gives it (the texts are the binary's,
//! `cmd_remote_status.rs`, `role_written`), the ledger unchanged, each with
//! a positive control. The approve of a create whose binding exists is
//! `not_approvable` (public-api: "a binding that exists already 409
//! `conflict` (at the approve when pending: 409 `not_approvable`)").
//!
//! **A22 partial: no claim.** Like the other A22 tests, these are
//! registered on A22's planned M1a stage and count for nothing until it
//! says otherwise.

use serde_json::{Value, json};
use skyoauth_service::persistence::registry::{
    self, AdminRole, AdminRoleBindingChanges, Status, TenantPatch,
};

use super::{
    a22_binary::{Run, refused},
    a22_binary_operators::{
        Admins, BINDING_MEMBERS, FIRST, SECOND, WIDENING_HINT, admins, assert_approved, binding,
        binding_uri, operator, plan, printed, raw_as, refused_with, tenant, with_result,
    },
    a22_binary_writes::{approve, refusal, review},
    ledger::{assert_unchanged, changed_tables, ledger},
};

/// The tables an applied binding write changes.
const BOUND: [&str; 3] = ["admin_role_binding", "audit_chain_head", "audit_event"];
/// The tables a pending request changes: its operation and its audit event.
const REQUESTED: [&str; 3] = [
    "administrative_operation",
    "audit_chain_head",
    "audit_event",
];
/// The tables an approval of a binding write changes.
const APPROVED: [&str; 4] = [
    "admin_role_binding",
    "administrative_operation",
    "audit_chain_head",
    "audit_event",
];

/// The hint of a create refused `conflict` (the proposal's PR 5b,
/// "Refusals": the operator holds the role in that scope already, and how
/// to find it).
const CONFLICT_HINT: &str = "the operator holds this role in this scope already, enabled or not \
                             (a disabled binding is enabled, not created again); if an earlier \
                             create may have committed, find it by its operator, role and scope \
                             (remote operator-roles list)";
/// The hint of an enable or a disable refused `stale_revision`.
const STALE_HINT: &str = "if an earlier attempt of this write may have committed, read the \
                          binding and compare its revision and status before writing again \
                          (remote operator-roles get)";
/// The hint of a disable refused `conflict`.
const LAST_ADMIN_HINT: &str = "the write would leave no active instance security_admin, which \
                               the service refuses: give that role to another operator first";

/// The two scopes the writes are run in: a role and its tenant (`None`, the
/// instance).
const SCOPES: [(&str, Option<&str>); 2] = [("auditor", None), ("trust_admin", Some("ten_a"))];

/// The stage of the module docs.
async fn bench() -> Admins {
    let admins = admins().await;
    tenant(&admins.stage, "ten_a", Status::Enabled).await;
    operator(&admins.stage, "adm_target", 1).await;
    admins
}

/// The flags of a create of `role` on `tenant` for `adm_target`, then
/// `more`.
fn create<'a>(role: &'a str, tenant: Option<&'a str>, more: &[&'a str]) -> Vec<&'a str> {
    let mut flags = vec!["--operator", "adm_target", "--role", role];
    if let Some(tenant) = tenant {
        flags.extend(["--tenant", tenant]);
    }
    flags.extend(more);
    flags
}

/// `FIRST`'s `remote operator-roles COMMAND` with `flags`.
fn run(admins: &Admins, command: &str, flags: &[&str]) -> Run {
    admins.first.run(&["operator-roles", command], flags)
}

/// The flags of an enable or disable of `id` at `revision`, then `more`.
fn at_revision<'a>(id: &'a str, revision: &'a str, more: &[&'a str]) -> Vec<&'a str> {
    let mut flags = vec!["--binding", id, "--expected-revision", revision];
    flags.extend(more);
    flags
}

/// `run` is an applied write printed with `--json`: exit 0, the binding as
/// the listener now serves it with `"result":"applied"`. The binding.
async fn applied_json(admins: &Admins, run: &Run) -> Value {
    assert_eq!((run.code, run.stderr.as_str()), (0, ""), "{run:?}");
    let shown: Value = serde_json::from_str(&run.stdout).unwrap();
    let id = shown["id"].as_str().unwrap();
    let body = admins.raw(&binding_uri(id)).await;
    assert_eq!(run.stdout, with_result(&body, "applied"));
    serde_json::from_str(&body).unwrap()
}

/// The binding's `(admin_id, role, tenant_id, status, revision)`.
fn state(binding: &Value) -> Value {
    json!([
        binding["admin_id"],
        binding["role"],
        binding["tenant_id"],
        binding["status"],
        binding["revision"]
    ])
}

/// With the gate off, each write of both scopes applies at once. For an
/// instance `auditor` and a `ten_a` `trust_admin` binding of `adm_target`:
/// the create (201, revision 1, enabled, the scope sent), then the same
/// create again (409 `conflict` with its hint, the ledger unchanged), the
/// disable at 1 (200, revision 2, printed as `get` prints the row and
/// `result: applied`), the same disable at 1 again (409 `stale_revision`
/// with its hint, the ledger unchanged), the enable at 2 (200, revision 3).
/// A create and an enable without `--acknowledge-widening` are 422
/// `widening_not_acknowledged` with the widening hint, gate off or on (the
/// proposal's PR 5b: "without `acknowledge_widening` every create and every
/// enable is refused 422 before any row is read"), the ledger unchanged.
/// Each applied write changes the binding and the audit tables only.
#[tokio::test(flavor = "multi_thread")]
async fn a22_pos_the_binary_creates_disables_and_enables_bindings_of_both_scopes_at_once() {
    let admins = bench().await;
    let stage = &admins.stage;
    for (role, tenant) in SCOPES {
        let before = ledger(&stage.pool).await;
        let run_ = run(&admins, "create", &create(role, tenant, &[]));
        assert_eq!(
            run_,
            refused_with(
                "operator-roles create",
                "widening_not_acknowledged",
                WIDENING_HINT
            )
        );
        assert_unchanged(
            "the unacknowledged create",
            &before,
            &ledger(&stage.pool).await,
        );

        let ack = ["--acknowledge-widening", "--json"];
        let run_ = run(&admins, "create", &create(role, tenant, &ack));
        let bound = applied_json(&admins, &run_).await;
        assert_eq!(
            state(&bound),
            json!(["adm_target", role, tenant, "enabled", 1])
        );
        let created = ledger(&stage.pool).await;
        assert_eq!(changed_tables(&before, &created), BOUND, "{role}");
        let id = bound["id"].as_str().unwrap().to_owned();

        let run_ = run(&admins, "create", &create(role, tenant, &ack));
        assert_eq!(
            run_,
            refused_with("operator-roles create", "conflict", CONFLICT_HINT)
        );
        assert_unchanged("the repeated create", &created, &ledger(&stage.pool).await);

        let run_ = run(&admins, "disable", &at_revision(&id, "1", &[]));
        let body = admins.raw(&binding_uri(&id)).await;
        assert_eq!(
            run_,
            Run {
                code: 0,
                stdout: printed(&body, &BINDING_MEMBERS, "applied"),
                stderr: String::new(),
            }
        );
        let disabled: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            state(&disabled),
            json!(["adm_target", role, tenant, "disabled", 2])
        );
        let written = ledger(&stage.pool).await;
        assert_eq!(changed_tables(&created, &written), BOUND, "{role}");

        let run_ = run(&admins, "disable", &at_revision(&id, "1", &[]));
        assert_eq!(
            run_,
            refused_with("operator-roles disable", "stale_revision", STALE_HINT)
        );
        let run_ = run(&admins, "enable", &at_revision(&id, "2", &[]));
        assert_eq!(
            run_,
            refused_with(
                "operator-roles enable",
                "widening_not_acknowledged",
                WIDENING_HINT
            )
        );
        assert_unchanged("the stale disable", &written, &ledger(&stage.pool).await);

        let run_ = run(&admins, "enable", &at_revision(&id, "2", &ack));
        let enabled = applied_json(&admins, &run_).await;
        assert_eq!(
            state(&enabled),
            json!(["adm_target", role, tenant, "enabled", 3])
        );
        assert_eq!(enabled["id"], json!(id));
        assert_eq!(
            changed_tables(&written, &ledger(&stage.pool).await),
            BOUND,
            "{role}"
        );
    }
    admins.finish().await;
}

/// With the gate on, each create and enable of both scopes is pending and
/// `SECOND`'s binary approves it; a disable still applies at once. For each
/// scope: the acknowledged create is pending (`operator_role_binding_create`
/// of the instance at `expected_revision` 0, its plan exactly `admin_id`,
/// `binding_id`, `requester_credential_id`, `role` and `tenant_id`, those
/// sent, the binding not yet readable), changing the operation and audit
/// tables only; the approve prints the binding as served (enabled, revision
/// 1, the plan's `binding_id`). The disable at 1 applies (200, revision 2);
/// the acknowledged enable at 2 is pending (`operator_role_binding_enable`
/// at 2, its plan's `binding_id` the binding), and its approve prints the
/// binding enabled at 3. The same create once more is pending too (the
/// service queues a create without reading the bindings), and its approve
/// is exit 1 `not_approvable` with the hint, after the review, the ledger
/// unchanged and the operation still pending.
#[tokio::test(flavor = "multi_thread")]
async fn a22_pos_the_binary_queues_binding_writes_of_both_scopes_and_approves_them() {
    let admins = bench().await;
    let stage = &admins.stage;
    admins.gate_on().await;
    let ack = ["--acknowledge-widening"];
    for (role, tenant) in SCOPES {
        let before = ledger(&stage.pool).await;
        let run_ = run(&admins, "create", &create(role, tenant, &ack));
        let operation = admins
            .pending(&run_, "operator_role_binding_create", 0)
            .await;
        assert_eq!(
            changed_tables(&before, &ledger(&stage.pool).await),
            REQUESTED
        );
        let created = plan(&operation);
        let members: Vec<&String> = created.as_object().unwrap().keys().collect();
        assert_eq!(
            members,
            [
                "admin_id",
                "binding_id",
                "requester_credential_id",
                "role",
                "tenant_id"
            ],
            "{created}"
        );
        assert_eq!(
            (
                &created["admin_id"],
                &created["role"],
                &created["tenant_id"]
            ),
            (&json!("adm_target"), &json!(role), &json!(tenant))
        );
        let id = created["binding_id"].as_str().unwrap().to_owned();
        let missing = admins
            .stage
            .once(
                SECOND,
                crate::harness::admin_tls::Request::get(&binding_uri(&id)),
            )
            .await;
        assert_eq!(missing.status, axum::http::StatusCode::NOT_FOUND);

        let requested = ledger(&stage.pool).await;
        let approval = approve(&admins.second, &operation, &[]);
        let body = admins.raw(&binding_uri(&id)).await;
        assert_approved(stage, &approval, &operation, &body).await;
        let bound: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            state(&bound),
            json!(["adm_target", role, tenant, "enabled", 1])
        );
        assert_eq!(
            changed_tables(&requested, &ledger(&stage.pool).await),
            APPROVED
        );

        let before = ledger(&stage.pool).await;
        let run_ = run(&admins, "disable", &at_revision(&id, "1", &["--json"]));
        let disabled = applied_json(&admins, &run_).await;
        assert_eq!(
            state(&disabled),
            json!(["adm_target", role, tenant, "disabled", 2])
        );
        assert_eq!(changed_tables(&before, &ledger(&stage.pool).await), BOUND);

        let run_ = run(&admins, "enable", &at_revision(&id, "2", &ack));
        let operation = admins
            .pending(&run_, "operator_role_binding_enable", 2)
            .await;
        assert_eq!(plan(&operation)["binding_id"], json!(id));
        let approval = approve(&admins.second, &operation, &[]);
        let body = admins.raw(&binding_uri(&id)).await;
        assert_approved(stage, &approval, &operation, &body).await;
        let enabled: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            state(&enabled),
            json!(["adm_target", role, tenant, "enabled", 3])
        );
    }

    let (role, tenant) = SCOPES[1];
    let run_ = run(&admins, "create", &create(role, tenant, &ack));
    let again = admins
        .pending(&run_, "operator_role_binding_create", 0)
        .await;
    let before = ledger(&stage.pool).await;
    let approval = approve(&admins.second, &again, &[]);
    assert_eq!(
        approval,
        Run {
            code: 1,
            stdout: String::new(),
            stderr: format!(
                "{}{}if an earlier approve of this operation may have committed, read the \
                 operation's outcome (remote operations get)\n",
                review(&again),
                refusal("operations approve", "not_approvable")
            ),
        }
    );
    assert_unchanged(
        "the approve of a bound create",
        &before,
        &ledger(&stage.pool).await,
    );
    let id = again["id"].as_str().unwrap();
    let uri = skyoauth_service::admin_http::INSTANCE_OPERATION.replace("{operation}", id);
    assert_eq!(admins.object(&uri).await, again);
    admins.finish().await;
}

/// A scope the role does not take is the service's 400 (the proposal's PR
/// 5b: "The client does not check that the role takes the scope ... before
/// it sends: the service's 400 is exit 1"; `security_admin` the instance's
/// only, `trust_admin`, `client_admin` and `provider_admin` a tenant's
/// only): `security_admin` on `ten_a` and each tenant role without
/// `--tenant` are exit 1 `invalid_request`, no hint, gate off (applied
/// order) and on (pending order, the scope checked before the operation is
/// queued), the ledger unchanged each time. The controls: `trust_admin` on
/// `ten_a` and `security_admin` of the instance are exit 0, applied with
/// the gate off and pending with it on.
#[tokio::test(flavor = "multi_thread")]
async fn a22_neg_the_binary_binding_create_in_a_scope_its_role_does_not_take_is_invalid() {
    let admins = bench().await;
    let stage = &admins.stage;
    let refusals = [
        ("security_admin", Some("ten_a")),
        ("trust_admin", None),
        ("client_admin", None),
        ("provider_admin", None),
    ];
    for gate in [false, true] {
        if gate {
            admins.gate_on().await;
        }
        let before = ledger(&stage.pool).await;
        for (role, tenant) in refusals {
            let run_ = run(
                &admins,
                "create",
                &create(role, tenant, &["--acknowledge-widening"]),
            );
            assert_eq!(
                run_,
                refused("operator-roles create", "invalid_request"),
                "{role} on {tenant:?}, gate {gate}"
            );
        }
        assert_unchanged(
            "the creates out of scope",
            &before,
            &ledger(&stage.pool).await,
        );
        for (role, tenant) in [("trust_admin", Some("ten_a")), ("security_admin", None)] {
            let more = if gate {
                vec!["--acknowledge-widening"]
            } else {
                vec!["--acknowledge-widening", "--json"]
            };
            let run_ = run(&admins, "create", &create(role, tenant, &more));
            if gate {
                let operation = admins
                    .pending(&run_, "operator_role_binding_create", 0)
                    .await;
                assert_eq!(plan(&operation)["tenant_id"], json!(tenant));
            } else {
                let bound = applied_json(&admins, &run_).await;
                assert_eq!(
                    state(&bound),
                    json!(["adm_target", role, tenant, "enabled", 1])
                );
            }
        }
    }
    admins.finish().await;
}

/// A create or an enable in a disabled tenant is the service's 409
/// `tenant_disabled` (public-api: "a create or enable in a disabled tenant
/// 409 `tenant_disabled`"; the proposal's PR 5b: it adds nothing): a
/// `trust_admin` create on `ten_off`, created disabled, and the enable of a
/// disabled `trust_admin` binding of `ten_b` once `ten_b` is disabled, each
/// exit 1 with no hint, the ledger unchanged. The controls: the same
/// create on `ten_a` and the enable of a disabled binding of `ten_a` are
/// exit 0, applied.
#[tokio::test(flavor = "multi_thread")]
async fn a22_neg_the_binary_binding_writes_in_a_disabled_tenant_are_tenant_disabled() {
    let admins = bench().await;
    let stage = &admins.stage;
    tenant(stage, "ten_off", Status::Disabled).await;
    tenant(stage, "ten_b", Status::Enabled).await;
    let off = AdminRoleBindingChanges {
        status: Status::Disabled,
    };
    for (id, tenant) in [("rb_target_b", "ten_b"), ("rb_target_a", "ten_a")] {
        binding(stage, id, "adm_target", AdminRole::TrustAdmin, Some(tenant)).await;
        registry::test_support::update_admin_role_binding(&stage.pool, id, 1, &off)
            .await
            .unwrap();
    }
    let patch = TenantPatch {
        name: None,
        status: Some(Status::Disabled),
    };
    registry::test_support::update_tenant(&stage.pool, "ten_b", 1, &patch)
        .await
        .unwrap();
    let ack = ["--acknowledge-widening", "--json"];
    let before = ledger(&stage.pool).await;
    let run_ = run(
        &admins,
        "create",
        &create("trust_admin", Some("ten_off"), &ack),
    );
    assert_eq!(run_, refused("operator-roles create", "tenant_disabled"));
    let run_ = run(&admins, "enable", &at_revision("rb_target_b", "2", &ack));
    assert_eq!(run_, refused("operator-roles enable", "tenant_disabled"));
    assert_unchanged(
        "the writes in a disabled tenant",
        &before,
        &ledger(&stage.pool).await,
    );

    let run_ = run(
        &admins,
        "create",
        &create("client_admin", Some("ten_a"), &ack),
    );
    let bound = applied_json(&admins, &run_).await;
    assert_eq!(
        state(&bound),
        json!(["adm_target", "client_admin", "ten_a", "enabled", 1])
    );
    let run_ = run(&admins, "enable", &at_revision("rb_target_a", "2", &ack));
    let enabled = applied_json(&admins, &run_).await;
    assert_eq!(
        state(&enabled),
        json!(["adm_target", "trust_admin", "ten_a", "enabled", 3])
    );
    admins.finish().await;
}

/// The disable of the last active instance `security_admin` binding is the
/// service's 409 `conflict` (public-api: "a disable that would leave no
/// active instance `security_admin` 409 `conflict`"), exit 1 with its hint,
/// the ledger and the binding unchanged. The stage's bootstrap binding
/// `rb_first` is disabled first; `FIRST`'s disable of `SECOND`'s binding is
/// the control (exit 0: `FIRST`'s own binding is still active), which
/// leaves `FIRST`'s the last, whose disable by `FIRST` is then refused.
#[tokio::test(flavor = "multi_thread")]
async fn a22_neg_the_binary_disable_of_the_last_active_instance_security_admin_is_conflict() {
    let admins = bench().await;
    let stage = &admins.stage;
    let off = AdminRoleBindingChanges {
        status: Status::Disabled,
    };
    registry::test_support::update_admin_role_binding(&stage.pool, "rb_first", 1, &off)
        .await
        .unwrap();
    let (own, other) = (format!("rb_{FIRST}"), format!("rb_{SECOND}"));
    let run_ = run(&admins, "disable", &at_revision(&other, "1", &["--json"]));
    assert_eq!((run_.code, run_.stderr.as_str()), (0, ""), "{run_:?}");
    let shown: Value = serde_json::from_str(&run_.stdout).unwrap();
    assert_eq!(
        (&shown["status"], &shown["revision"]),
        (&json!("disabled"), &json!(2))
    );

    let before = ledger(&stage.pool).await;
    let run_ = run(&admins, "disable", &at_revision(&own, "1", &[]));
    assert_eq!(
        run_,
        refused_with("operator-roles disable", "conflict", LAST_ADMIN_HINT)
    );
    assert_unchanged(
        "the last admin's disable",
        &before,
        &ledger(&stage.pool).await,
    );
    let kept: Value =
        serde_json::from_str(&raw_as(stage, FIRST, &binding_uri(&own)).await).unwrap();
    assert_eq!(
        state(&kept),
        json!([format!("adm_{FIRST}"), "security_admin", null, "enabled", 1])
    );
    admins.finish().await;
}
