//! A22 with the built `skyoauth-operator` binary against the real admin
//! listener: a tenant's trust source and keyset version creates in a
//! disabled tenant, before and at the approve, and under
//! `single_actor_mode`, on the stage of [`super::binary_tenant_fixture`].
//! [`super::a22_binary_writes_tenant`] and
//! [`super::a22_binary_writes_tenant_keysets`] have the same creates in an
//! enabled tenant with the mode off.
//!
//! **What is asserted**, from `docs/contracts/public-api.md`:
//!
//! - A create in a disabled tenant (the trust source and keyset version
//!   rows): "409 `tenant_disabled`, applied or pending alike, and writes
//!   nothing, checked after the authorization, the acknowledgement and the
//!   gate's policy step and before ... the egress entries", so "a
//!   destination with no enabled egress entry (409 `conflict`) [is]
//!   reported only in an enabled tenant". The binary reads the instance
//!   identity first, which needs "a usable credential with any enabled
//!   role binding, instance or tenant; a binding on a disabled tenant does
//!   not count" (the `/admin/v1/instance-identity` row): a requester whose
//!   only binding is on the disabled tenant is 403 `forbidden` there, and
//!   the write is never sent (`--verbose`: the instance read, `response
//!   403`); with another enabled binding the write is sent and refused
//!   (`request`, `response 409`).
//! - The approve (`.../operations/{operation}/approve`): "the approve of a
//!   pending keyset version create ... of a pending trust source create
//!   ... whose tenant was disabled after the request is 409
//!   `tenant_disabled` ... Nothing is applied and the operation stays
//!   pending ... (after a `tenant_disabled` it is approvable again once the
//!   tenant is enabled ...)".
//! - `single_actor_mode` (identity-registry IR-052, IR-053; the rows'
//!   "201 ... when `widening_second_approver` is off or the one actor
//!   applies it under `single_actor_mode`"): with the gate on, a widening
//!   write takes effect without a second approver only when the one actor
//!   "MUST also hold instance `security_admin` (otherwise the write stays
//!   pending for a `security_admin` to approve)"; applied, its event's
//!   outcome is `success_single_actor`
//!   (`docs/proposals/second-approver-gated-writes.md`, the audit table)
//!   and no operation is written.
//!
//! The binary's side is the proposal's "Hints": `tenant_disabled` adds no
//! sentence; an approve's refusal follows its ten review lines; a refusal
//! is exit 1 with nothing on standard output. Every refusal leaves the
//! tables and the audit chain as they were (`super::ledger`).
//!
//! **A22 M1a.** Registered on A22's M1a stage (scope `operator`).

use serde_json::{Value, json};
use skyoauth_service::persistence::registry::{
    self, AdminRole, NewAdminRoleBinding, Status, TenantPatch,
};

use super::{
    a22_binary::{Run, refused, without_steps},
    a22_binary_writes::{approve, outcome, refusal, review},
    a22_binary_writes_policy::mirror,
    a22_tls_writes::Stage,
    binary_tenant_fixture::{
        KEYSET, REQUESTED, REQUESTER, TENANT, Tenancy, appended, event_of, plan, printed_json,
        rebind, source_text, source_uri, tenancy, untoggled, version_text, version_uri,
    },
    ledger::{Ledger, assert_unchanged, changed_tables, ledger},
};

/// A destination no egress allowlist entry names.
const UNLISTED: &str = "https://unlisted.example/.well-known/openid-configuration";

/// Sets `ten_a`'s status at its `revision`.
async fn set_tenant(stage: &Stage, status: Status, revision: i64) {
    let patch = TenantPatch {
        name: None,
        status: Some(status),
    };
    registry::test_support::update_tenant(&stage.pool, TENANT, revision, &patch)
        .await
        .unwrap();
}

/// The requester's acknowledged `--verbose` creates: the trust source of
/// `text`, and the keyset version of [`version_text`] in `ks_a1`, with
/// `more`. `(command, run)` each.
fn creates(tenancy: &Tenancy, text: &str, more: &[&str]) -> [(&'static str, Run); 2] {
    let source = tenancy.body(text);
    let version = tenancy.body(&version_text());
    let ack = ["--acknowledge-widening"];
    let source_flags = [&["--tenant", TENANT, "--body", &source], &ack[..], more].concat();
    let version_flags = [
        &["--tenant", TENANT, "--keyset", KEYSET, "--body", &version],
        &ack[..],
        more,
    ]
    .concat();
    [
        (
            "trust-sources create",
            tenancy
                .requester
                .run(&["trust-sources", "create"], &source_flags),
        ),
        (
            "keyset-versions create",
            tenancy
                .requester
                .run(&["keyset-versions", "create"], &version_flags),
        ),
    ]
}

/// Each of `runs` is exit 1 refused `code` with no hint, nothing on
/// standard output, after the steps `steps`.
fn assert_refused(runs: [(&str, Run); 2], code: &str, steps: &[&str], what: &str) {
    for (command, run) in runs {
        let (seen, run) = without_steps(run);
        assert_eq!(seen, steps, "{what}: {command}: {run:?}");
        assert_eq!(run, refused(command, code), "{what}: {command}");
    }
}

/// `SECOND`'s approve of `operation` is exit 1 with its review and the
/// refusal `tenant_disabled`, no hint, nothing on standard output; the
/// ledger unchanged and the operation pending.
async fn assert_approve_disabled(tenancy: &Tenancy, operation: &Value) {
    let stage = &tenancy.stage;
    let before = ledger(&stage.pool).await;
    let run = approve(&tenancy.approver, operation, &["--tenant", TENANT]);
    assert_eq!(
        run,
        Run {
            code: 1,
            stdout: String::new(),
            stderr: format!(
                "{}{}",
                review(operation),
                refusal("operations approve", "tenant_disabled")
            ),
        },
        "{operation}"
    );
    assert_unchanged(
        "the approve in a disabled tenant",
        &before,
        &ledger(&stage.pool).await,
    );
    assert_eq!(
        outcome(stage, operation["id"].as_str().unwrap()).await,
        "pending"
    );
}

/// `run` is a create applied at once under `single_actor_mode`: exit 0,
/// `--json` the object as `REQUESTER` then reads it at `uri(id)`, at
/// revision 1; the object's `table` and the audit tables changed, one
/// `action` event by the requester `success_single_actor`, no operation.
async fn assert_single_actor(
    tenancy: &Tenancy,
    run: &Run,
    before: &Ledger,
    (action, table): (&str, &str),
    uri: fn(&str) -> String,
) {
    let stage = &tenancy.stage;
    let printed: Value = serde_json::from_str(&run.stdout).unwrap_or_else(|_| panic!("{run:?}"));
    let id = printed["id"].as_str().unwrap_or_else(|| panic!("{run:?}"));
    let read = tenancy.raw(REQUESTER, &uri(id)).await;
    assert_eq!(
        run,
        &Run {
            code: 0,
            stdout: printed_json(&read),
            stderr: String::new(),
        }
    );
    assert_eq!(printed["revision"], 1, "{read}");
    assert_eq!(
        changed_tables(before, &ledger(&stage.pool).await),
        ["audit_chain_head", "audit_event", table]
    );
    assert_eq!(
        appended(stage, before.head).await,
        [event_of(action, REQUESTER, id, "success_single_actor")]
    );
}

// ---------------------------------------------------------------------------
// The tests

/// A create in a disabled tenant through the binary, with the gate off.
/// `ten_a` is disabled. The requester, whose only binding is `ten_a`'s
/// `trust_admin`, is refused at the instance read: its trust source and
/// keyset version creates are each exit 1 `forbidden` (`--verbose`:
/// `instance read`, `response 403`, no request). Given an enabled binding
/// on `ten_b` as well, its instance read succeeds and each create is sent
/// and refused 409: exit 1 `tenant_disabled` with no hint (`request`,
/// `response 409`), a trust source of a destination no egress entry names
/// included (the tenant is checked first). Each leaves the ledger
/// unchanged. The control: with `ten_a` enabled again the same creates
/// apply at once (exit 0).
#[tokio::test(flavor = "multi_thread")]
async fn a22_neg_the_binary_create_in_a_disabled_tenant_is_refused() {
    let tenancy = untoggled().await;
    let stage = &tenancy.stage;
    set_tenant(stage, Status::Disabled, 1).await;
    let verbose = ["--verbose"];
    let before = ledger(&stage.pool).await;
    assert_refused(
        creates(&tenancy, &source_text("a22-held"), &verbose),
        "forbidden",
        &["instance read", "response 403"],
        "only a disabled tenant's binding",
    );
    assert_unchanged(
        "the creates refused at the instance read",
        &before,
        &ledger(&stage.pool).await,
    );

    rebind(stage, REQUESTER, AdminRole::TrustAdmin, "ten_b", false).await;
    let before = ledger(&stage.pool).await;
    let sent = ["instance read", "response 200", "request", "response 409"];
    let unlisted = {
        let mut body: Value = serde_json::from_str(&source_text("a22-unlisted")).unwrap();
        body["discovery_url"] = json!(UNLISTED);
        body.to_string()
    };
    for (what, text) in [
        ("a listed destination", source_text("a22-held")),
        ("an unlisted destination", unlisted),
    ] {
        let runs = creates(&tenancy, &text, &verbose);
        assert_refused(runs, "tenant_disabled", &sent, what);
        assert_unchanged(what, &before, &ledger(&stage.pool).await);
    }

    set_tenant(stage, Status::Enabled, 2).await;
    for (command, run) in creates(&tenancy, &source_text("a22-held"), &["--json"]) {
        assert_eq!(
            (run.code, run.stderr.as_str()),
            (0, ""),
            "{command}: {run:?}"
        );
        let object: Value = serde_json::from_str(&run.stdout).unwrap();
        assert_eq!(object["result"], "applied", "{command}: {run:?}");
    }
    tenancy.finish().await;
}

/// The approve of a pending create whose tenant was disabled after the
/// request, through the binary, with the gate on. The requester (given an
/// enabled binding on `ten_b` too, so that its instance read still
/// succeeds) requests a trust source create and a keyset version create,
/// each pending (exit 0). `ten_a` is disabled. A new create of each is
/// then exit 1 `tenant_disabled` too (pending alike), and `SECOND`'s
/// approve of each pending operation is exit 1 with the review and the
/// refusal `tenant_disabled`, no hint, the ledger unchanged and the
/// operation pending. With `ten_a` enabled again the same approves apply:
/// the source and the version at revision 1, as their reads serve them.
#[tokio::test(flavor = "multi_thread")]
async fn a22_neg_the_binary_approve_in_a_disabled_tenant_is_refused_until_it_is_enabled() {
    let tenancy = tenancy().await;
    let stage = &tenancy.stage;
    rebind(stage, REQUESTER, AdminRole::TrustAdmin, "ten_b", false).await;
    let [(_, source), (_, version)] = creates(&tenancy, &source_text("a22-held"), &[]);
    let source = tenancy
        .pending(&source, Some(TENANT), (REQUESTER, "trust_source_create", 0))
        .await;
    let version = tenancy
        .pending(
            &version,
            Some(TENANT),
            (REQUESTER, "trust_keyset_version_create", 0),
        )
        .await;

    set_tenant(stage, Status::Disabled, 1).await;
    let before = ledger(&stage.pool).await;
    assert_refused(
        creates(&tenancy, &source_text("a22-later"), &["--verbose"]),
        "tenant_disabled",
        &["instance read", "response 200", "request", "response 409"],
        "a pending create in a disabled tenant",
    );
    assert_unchanged(
        "the creates in a disabled tenant",
        &before,
        &ledger(&stage.pool).await,
    );
    assert_approve_disabled(&tenancy, &source).await;
    assert_approve_disabled(&tenancy, &version).await;

    set_tenant(stage, Status::Enabled, 2).await;
    let source_id = plan(&source)["id"].as_str().unwrap().to_owned();
    let applied = tenancy
        .approved(&source, Some(TENANT), &source_uri(&source_id))
        .await;
    assert_eq!(
        (&applied["name"], &applied["revision"]),
        (&json!("a22-held"), &json!(1))
    );
    let version_id = plan(&version)["version_id"].as_str().unwrap().to_owned();
    let applied = tenancy
        .approved(&version, Some(TENANT), &version_uri(&version_id))
        .await;
    assert_eq!(applied["revision"], 1, "{applied}");
    tenancy.finish().await;
}

/// `single_actor_mode` on the tenant's creates through the binary, with the
/// gate on. With the mode on, the requester (`ten_a`'s `trust_admin`, no
/// instance role) is not the one actor the mode allows: its trust source
/// and keyset version creates are each pending (exit 0, 202), and write
/// only their operations and the audit tables (no source, no version). Given an
/// enabled instance `security_admin` binding as well, its `--json`
/// creates are applied at once: exit 0, each object printed as its read
/// serves it at revision 1, its table and the audit tables changed, no
/// operation, one event `success_single_actor` by the requester. With the
/// mode off again (the gate still on) the same requester, now also an
/// instance `security_admin`, gets its creates pending again, with the same
/// tables changed.
#[tokio::test(flavor = "multi_thread")]
async fn a22_pos_the_binary_creates_under_single_actor_mode_apply_only_for_a_security_admin() {
    let tenancy = tenancy().await;
    let stage = &tenancy.stage;
    let pending = async |name: &str| {
        let before = ledger(&stage.pool).await;
        let [(_, source), (_, version)] = creates(&tenancy, &source_text(name), &[]);
        let requested = ledger(&stage.pool).await;
        assert_eq!(
            changed_tables(&before, &requested),
            REQUESTED,
            "{name}: the pending creates wrote only their operations and events"
        );
        tenancy
            .pending(&source, Some(TENANT), (REQUESTER, "trust_source_create", 0))
            .await;
        tenancy
            .pending(
                &version,
                Some(TENANT),
                (REQUESTER, "trust_keyset_version_create", 0),
            )
            .await;
    };
    mirror(&tenancy, true, 1).await;
    pending("a22-pending").await;

    registry::test_support::create_admin_role_binding(
        &stage.pool,
        &NewAdminRoleBinding {
            id: format!("rb_{REQUESTER}_instance"),
            admin_id: format!("adm_{REQUESTER}"),
            role: AdminRole::SecurityAdmin,
            tenant_id: None,
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    let source_body = tenancy.body(&source_text("a22-single"));
    let before = ledger(&stage.pool).await;
    let run = tenancy.requester.run(
        &["trust-sources", "create"],
        &[
            "--tenant",
            TENANT,
            "--body",
            &source_body,
            "--acknowledge-widening",
            "--json",
        ],
    );
    assert_single_actor(
        &tenancy,
        &run,
        &before,
        ("trust_source.create", "trust_source"),
        source_uri,
    )
    .await;
    let version_body = tenancy.body(&version_text());
    let before = ledger(&stage.pool).await;
    let run = tenancy.requester.run(
        &["keyset-versions", "create"],
        &[
            "--tenant",
            TENANT,
            "--keyset",
            KEYSET,
            "--body",
            &version_body,
            "--acknowledge-widening",
            "--json",
        ],
    );
    assert_single_actor(
        &tenancy,
        &run,
        &before,
        ("trust_keyset_version.create", "trust_keyset_version"),
        version_uri,
    )
    .await;

    mirror(&tenancy, false, 2).await;
    pending("a22-pending-again").await;
    tenancy.finish().await;
}
