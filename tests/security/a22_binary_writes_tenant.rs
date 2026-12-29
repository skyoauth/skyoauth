//! A22 with the built `skyoauth-operator` binary against the real admin
//! listener: a tenant's remote trust source writes of
//! `docs/proposals/operator-cli-remote.md` ("S9b PR 1b-b, the trust-source
//! writes, as built") and their approval with `remote operations approve
//! --tenant`, run as a process over real mutual TLS on the stage of
//! [`super::binary_tenant_fixture`] ([`tenancy`]). [`super::a22_binary_writes`]
//! has the instance's decisions; this module has the tenant's, where the
//! requester is a tenant `trust_admin` and the approver an instance
//! `security_admin`. On the same stage the keyset version writes ("S9b PR
//! 2b, the keyset-version writes, as built") are
//! [`super::a22_binary_writes_tenant_keysets`]'s and the instance security
//! policy's read and toggle ("S9b PR 3, the instance security policy
//! commands, as built") [`super::a22_binary_writes_policy`]'s.
//!
//! **What is asserted.** A pending write's standard output is the
//! documented pending lines, each value the operation's as `SECOND` reads it
//! from the listener, whose digest the contract's preimage reproduces
//! ([`super::a22_binary_writes`]'s recomputation). An approve's standard
//! error is the ten review lines; its standard output the operation's ID,
//! the applied object byte for byte as the listener serves the object's own
//! read afterwards, and `result: applied`, at the revision of #424: 1 for a
//! create (the operation's `expected_revision` 0), `expected_revision` plus
//! one for an update. Applied writes change the tables they
//! write and no other; every refusal leaves the tables and the audit chain
//! as they were (`super::ledger`), each with a positive control. The
//! approver's role is the contract's (`docs/contracts/public-api.md`, the
//! row `POST /admin/v1/tenants/{tenant}/operations/{operation}/approve`: "A
//! distinct second operator holding the approver role ... (`security_admin`
//! for a widening trust write ...)"; a moved source is 409
//! `not_approvable`, "not the direct write's `stale_revision`"); the
//! operation read of a `trust_admin` holds only its own operations (the row
//! `GET /admin/v1/tenants/{tenant}/operations/{operation}`), so another
//! `trust_admin`'s approve stops at that read with `not_found`.
//!
//! **What is not claimed.** The exits 5 and 6 of the writes and decisions
//! (an answer lost, a contradiction, a second connection to another
//! server) are the operator's own tests' (`operator/tests/cli/`); a real
//! listener does not give them. A tenant disabled before the approve
//! (`tenant_disabled`) and `single_actor_mode` are
//! [`super::a22_binary_writes_tenant_modes`]'s, the trust source create's
//! conflicts and egress refusals [`super::a22_binary_writes_conflicts`]'s.
//!
//! **A22 M1a.** Registered on A22's M1a stage (scope `operator`), which is
//! `implemented`: these tests are part of its evidence.

use serde_json::{Value, json};
use skyoauth_service::{
    admin_http::{INSTANCE_OPERATION, TENANT_OPERATION},
    persistence::registry::AdminRole,
};

use super::{
    a22_binary::{Run, refused},
    a22_binary_writes::{approve, outcome, refusal, review},
    a22_tls_writes::SECOND,
    binary_tenant_fixture::{
        OTHER, REQUESTED, REQUESTER, TENANT, appended, event, plan, printed_json, rebind,
        source_text, source_uri, tenancy, unacknowledged,
    },
    ledger::{assert_unchanged, changed_tables, ledger},
    wire_fixture::{assert_wire_error, wire_error},
};
use crate::harness::admin_tls::Request;

// ---------------------------------------------------------------------------
// The tests

/// A trust source create through the binary, approved through the binary.
/// Without `--acknowledge-widening` it is exit 1 `widening_not_acknowledged`
/// with the widening hint (the proposal's PR 1b-b "Messages"), the ledger
/// unchanged; with it, pending (`expected_revision` 0), the request's own
/// three tables changed. Another `trust_admin` of `ten_a` (`OTHER`, its
/// `security_admin` binding disabled) does not see the operation: its
/// approve is exit 1 `not_found` with no review (public-api, the tenant
/// operation read: "to a `trust_admin` another operator's operation ... the
/// same 404 `not_found`"), the ledger unchanged. `SECOND`'s approve with
/// `--tenant ten_a` applies it: the source at revision 1, printed byte for
/// byte as its read; the approval row is `SECOND`'s, the events appended
/// are the approve's (by `SECOND`) and the source's create (by the
/// requester), and the approval changed the operation, audit and source
/// tables only.
#[tokio::test(flavor = "multi_thread")]
async fn a22_pos_the_binary_approves_a_tenant_trust_source_create_as_a_security_admin() {
    let tenancy = tenancy().await;
    let stage = &tenancy.stage;
    let before = ledger(&stage.pool).await;
    let body = tenancy.body(&source_text("a22-created"));
    let create = ["trust-sources", "create"];
    let run = tenancy
        .requester
        .run(&create, &["--tenant", TENANT, "--body", &body]);
    assert_eq!(run, unacknowledged("trust-sources create"));
    assert_unchanged(
        "the unacknowledged create",
        &before,
        &ledger(&stage.pool).await,
    );

    let operation = tenancy
        .create_pending(&tenancy.requester, REQUESTER, "a22-created")
        .await;
    let requested = ledger(&stage.pool).await;
    assert_eq!(changed_tables(&before, &requested), REQUESTED);
    let id = operation["id"].as_str().unwrap();
    let source_id = plan(&operation)["id"].as_str().unwrap().to_owned();

    rebind(stage, OTHER, AdminRole::TrustAdmin, TENANT, true).await;
    let rebound = ledger(&stage.pool).await;
    let run = approve(&tenancy.other, &operation, &["--tenant", TENANT]);
    assert_eq!(run, refused("operations approve", "not_found"));
    assert_unchanged(
        "another trust_admin's approve",
        &rebound,
        &ledger(&stage.pool).await,
    );
    assert_eq!(tenancy.operation(Some(TENANT), id).await, operation);

    let source = tenancy
        .approved(&operation, Some(TENANT), &source_uri(&source_id))
        .await;
    assert_eq!(source["revision"], 1, "{source}");
    assert_eq!(source["tenant_id"], TENANT, "{source}");
    assert_eq!(source["name"], "a22-created", "{source}");
    let approvals: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT kind, actor_id, outcome FROM administrative_operation \
         WHERE approves_operation_id = $1",
    )
    .bind(id)
    .fetch_all(&stage.pool)
    .await
    .unwrap();
    assert_eq!(
        approvals,
        [(
            "approve".to_owned(),
            format!("adm_{SECOND}"),
            "success".to_owned()
        )]
    );
    let approved = ledger(&stage.pool).await;
    assert_eq!(
        appended(stage, rebound.head).await,
        [
            event("administrative_operation.approve", SECOND, id),
            event("trust_source.create", REQUESTER, &source_id),
        ]
    );
    assert_eq!(
        changed_tables(&rebound, &approved),
        [
            "administrative_operation",
            "audit_chain_head",
            "audit_event",
            "trust_source"
        ]
    );
    tenancy.finish().await;
}

/// The approve of an update at a source revision other than 1 (#424: the
/// approve's object is one past the operation's `expected_revision`, never
/// a fixed 2): a source created at 1 is updated through an approval to 2,
/// then an update requested at 2 (its operation's `expected_revision` 2)
/// is approved to 3, printed byte for byte as the source's read, the name
/// the update's. Each approval changed the operation, audit and source
/// tables only.
#[tokio::test(flavor = "multi_thread")]
async fn a22_pos_the_binary_approves_a_trust_source_update_past_revision_one() {
    let tenancy = tenancy().await;
    let stage = &tenancy.stage;
    let mut source = tenancy.source("a22-updated").await;
    let uri = source_uri(source["id"].as_str().unwrap());
    for (revision, name) in [(1, "a22-updated-2"), (2, "a22-updated-3")] {
        let operation = tenancy.update_pending(&source, name, revision).await;
        let requested = ledger(&stage.pool).await;
        source = tenancy.approved(&operation, Some(TENANT), &uri).await;
        assert_eq!(source["revision"], revision + 1, "{source}");
        assert_eq!(source["name"], name, "{source}");
        assert_eq!(
            changed_tables(&requested, &ledger(&stage.pool).await),
            [
                "administrative_operation",
                "audit_chain_head",
                "audit_event",
                "trust_source"
            ]
        );
    }
    tenancy.finish().await;
}

/// Two updates requested at one source revision: `SECOND` approves the
/// first (exit 0), and the approve of the second, whose review matches, is
/// the server's 409 `not_approvable` (public-api, the tenant approve row:
/// a moved source is `not_approvable`, "not the direct write's
/// `stale_revision`"), exit 1 with the review and the `not_approvable`
/// hint, nothing on standard output, the ledger unchanged and the operation
/// still pending. The requester's cancel of it still works: exit 0,
/// `cancelled`.
#[tokio::test(flavor = "multi_thread")]
async fn a22_neg_the_binary_approve_of_an_update_of_a_moved_source_is_not_approvable() {
    let tenancy = tenancy().await;
    let stage = &tenancy.stage;
    let source = tenancy.source("a22-moved").await;
    let uri = source_uri(source["id"].as_str().unwrap());
    let first = tenancy.update_pending(&source, "a22-moved-a", 1).await;
    let second = tenancy.update_pending(&source, "a22-moved-b", 1).await;
    let moved = tenancy.approved(&first, Some(TENANT), &uri).await;
    assert_eq!(moved["revision"], 2, "{moved}");

    let id = second["id"].as_str().unwrap();
    let before = ledger(&stage.pool).await;
    let run = approve(&tenancy.approver, &second, &["--tenant", TENANT]);
    assert_eq!(
        run,
        Run {
            code: 1,
            stdout: String::new(),
            stderr: format!(
                "{}{}if an earlier approve of this operation may have committed, read the \
                 operation's outcome (remote operations get)\n",
                review(&second),
                refusal("operations approve", "not_approvable")
            ),
        }
    );
    assert_unchanged(
        "the moved source's approve",
        &before,
        &ledger(&stage.pool).await,
    );
    assert_eq!(tenancy.operation(Some(TENANT), id).await, second);
    let read: Value = serde_json::from_str(&tenancy.raw(REQUESTER, &uri).await).unwrap();
    assert_eq!(read, moved, "the source is as the first update left it");

    let run = tenancy.requester.run(
        &["operations", "cancel"],
        &["--operation", id, "--tenant", TENANT],
    );
    assert_eq!(
        run,
        Run {
            code: 0,
            stdout: format!(
                "id: {}\noutcome: \"cancelled\"\nresult: applied\n",
                json!(id)
            ),
            stderr: review(&second),
        }
    );
    assert_eq!(outcome(stage, id).await, "cancelled");
    tenancy.finish().await;
}

/// With the gate on, a narrowing write is never pending (public-api, the
/// trust source row: "a disable-only update is never gated"):
/// `trust-sources disable` and an `update` whose body file is exactly
/// `{"status":"disabled"}` (without `--acknowledge-widening`) each apply at
/// once, exit 0, `--json` printing the source as its read serves it and
/// `"result":"applied"`, at revision 2, `disabled`; no operation is
/// written.
#[tokio::test(flavor = "multi_thread")]
async fn a22_pos_the_binary_disables_a_trust_source_at_once_with_the_gate_on() {
    let tenancy = tenancy().await;
    let stage = &tenancy.stage;
    let disabled = tenancy.body(r#"{"status":"disabled"}"#);
    for (verb, name) in [("disable", "a22-disabled"), ("update", "a22-disabled-only")] {
        let source = tenancy.source(name).await;
        let id = source["id"].as_str().unwrap();
        let mut more = vec![
            "--tenant",
            TENANT,
            "--source",
            id,
            "--expected-revision",
            "1",
        ];
        if verb == "update" {
            more.extend(["--body", disabled.as_str()]);
        }
        more.push("--json");
        let before = ledger(&stage.pool).await;
        let run = tenancy.requester.run(&["trust-sources", verb], &more);
        let body = tenancy.raw(REQUESTER, &source_uri(id)).await;
        let object: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            (&object["status"], &object["revision"]),
            (&json!("disabled"), &json!(2))
        );
        assert_eq!(
            run,
            Run {
                code: 0,
                stdout: printed_json(&body),
                stderr: String::new(),
            },
            "{verb}"
        );
        assert_eq!(
            changed_tables(&before, &ledger(&stage.pool).await),
            ["audit_chain_head", "audit_event", "trust_source"],
            "{verb}"
        );
    }
    tenancy.finish().await;
}

/// The requester's own approve reaches the server and is refused there
/// (public-api, the tenant approve row: "a caller without the approver role
/// is 403 `forbidden`", "the requesting actor 403 `forbidden`"): the
/// `trust_admin`'s approve of its own create, and the approve of `OTHER`,
/// which also holds instance `security_admin` (a `trust_admin` binding of
/// `ten_a` added), of its own create: each exit 1 after its review,
/// `refused by the server: forbidden`, nothing on standard output, the
/// ledger and the operation unchanged. The controls: `SECOND` approves
/// both (exit 0).
#[tokio::test(flavor = "multi_thread")]
async fn a22_neg_the_binary_of_a_tenant_requester_is_refused_its_own_approve() {
    let tenancy = tenancy().await;
    let stage = &tenancy.stage;
    rebind(stage, OTHER, AdminRole::TrustAdmin, TENANT, false).await;
    let own = tenancy
        .create_pending(&tenancy.requester, REQUESTER, "a22-own")
        .await;
    let dual = tenancy
        .create_pending(&tenancy.other, OTHER, "a22-own-dual")
        .await;
    let before = ledger(&stage.pool).await;
    for (workstation, operation) in [(&tenancy.requester, &own), (&tenancy.other, &dual)] {
        let run = approve(workstation, operation, &["--tenant", TENANT]);
        assert_eq!(
            run,
            Run {
                code: 1,
                stdout: String::new(),
                stderr: format!(
                    "{}{}",
                    review(operation),
                    refusal("operations approve", "forbidden")
                ),
            },
            "{}",
            operation["actor_id"]
        );
    }
    assert_unchanged(
        "the requesters' approves",
        &before,
        &ledger(&stage.pool).await,
    );
    for operation in [&own, &dual] {
        let id = operation["id"].as_str().unwrap();
        assert_eq!(tenancy.operation(Some(TENANT), id).await, *operation);
        let source = plan(operation)["id"].as_str().unwrap().to_owned();
        let object = tenancy
            .approved(operation, Some(TENANT), &source_uri(&source))
            .await;
        assert_eq!(object["revision"], 1, "{object}");
    }
    tenancy.finish().await;
}

/// The approve on a path that is not the operation's tenant's, by the
/// binary through the real router, each with the ledger unchanged and the
/// operation pending: a `trust_admin` of `ten_b` only (`OTHER`, rebound)
/// with `--tenant ten_a` is `forbidden` (the operation read's "a role of
/// another tenant") and with `--tenant ten_b` `not_found`; the requester
/// with `--tenant ten_zzz`, a tenant that does not exist, `forbidden`;
/// `SECOND` with `--tenant ten_b`, with `ten_zzz` and without `--tenant`
/// (the instance path) `not_found`, each before any review. The approve
/// route itself, sent by `SECOND`'s harness client with the operation's own
/// digest and revision on `ten_b`'s and `ten_zzz`'s paths and on the
/// instance path, is the 404 `not_found` of the catalogue (public-api:
/// "an operation of the instance or of another tenant is 404 `not_found`
/// here"). The control: `SECOND`'s binary with `--tenant ten_a` (exit 0).
#[tokio::test(flavor = "multi_thread")]
async fn a22_neg_the_binary_approve_on_another_or_an_unknown_tenant_is_refused() {
    let tenancy = tenancy().await;
    let stage = &tenancy.stage;
    let operation = tenancy
        .create_pending(&tenancy.requester, REQUESTER, "a22-scoped")
        .await;
    let id = operation["id"].as_str().unwrap();
    rebind(stage, OTHER, AdminRole::TrustAdmin, "ten_b", true).await;
    let before = ledger(&stage.pool).await;
    let tenants = |tenant: &'static str| vec!["--tenant", tenant];
    for (who, workstation, more, code) in [
        (
            "ten_b's trust_admin",
            &tenancy.other,
            tenants("ten_a"),
            "forbidden",
        ),
        (
            "ten_b's trust_admin",
            &tenancy.other,
            tenants("ten_b"),
            "not_found",
        ),
        (
            "the requester",
            &tenancy.requester,
            tenants("ten_zzz"),
            "forbidden",
        ),
        (
            "the approver",
            &tenancy.approver,
            tenants("ten_b"),
            "not_found",
        ),
        (
            "the approver",
            &tenancy.approver,
            tenants("ten_zzz"),
            "not_found",
        ),
        ("the approver", &tenancy.approver, vec![], "not_found"),
    ] {
        let run = approve(workstation, &operation, &more);
        assert_eq!(run, refused("operations approve", code), "{who} {more:?}");
    }
    let echo = json!({
        "request_digest": operation["request_digest"],
        "expected_revision": operation["expected_revision"],
    });
    for path in [
        TENANT_OPERATION.replace("{tenant}", "ten_b"),
        TENANT_OPERATION.replace("{tenant}", "ten_zzz"),
        INSTANCE_OPERATION.to_owned(),
    ] {
        let uri = format!("{}/approve", path.replace("{operation}", id));
        let request = Request::post(&uri, echo.to_string().into_bytes())
            .header("Content-Type", "application/json");
        let answer = stage.once(SECOND, request).await;
        assert_wire_error(&answer, &wire_error("not_found"), &uri);
    }
    assert_unchanged(
        "the approves off its path",
        &before,
        &ledger(&stage.pool).await,
    );
    assert_eq!(tenancy.operation(Some(TENANT), id).await, operation);

    let source = plan(&operation)["id"].as_str().unwrap().to_owned();
    tenancy
        .approved(&operation, Some(TENANT), &source_uri(&source))
        .await;
    tenancy.finish().await;
}
