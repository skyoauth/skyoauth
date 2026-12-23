//! A22 with the built `skyoauth-operator` binary against the real admin
//! listener: a tenant's remote writes of `docs/proposals/operator-cli-remote.md`
//! ("S9b PR 1b-b, the trust-source writes, as built", "S9b PR 2b, the
//! keyset-version writes, as built", "S9b PR 3, the instance security policy
//! commands, as built") and their approval with `remote operations approve
//! --tenant`, run as a process over real mutual TLS on the stage of
//! [`super::a22_tls_writes`]. [`super::a22_binary_writes`] has the
//! instance's decisions; this module has the tenant's, where the requester
//! is a tenant `trust_admin` and the approver an instance `security_admin`.
//!
//! **The stage** ([`tenancy`]): `ten_a` and `ten_b`, the enabled
//! `oidc_discovery` egress entry the sources' `discovery_url` needs and the
//! keyset `ks_a1` of `ten_a` are seeded (registry rows the writes refer to,
//! not operations). [`REQUESTER`] (`client_ed25519`) is `ten_a`'s
//! `trust_admin`; [`SECOND`] (`client_ca2_ed25519`, under the other CA) and
//! [`OTHER`] (`client_p256`) are instance `security_admin`s. `OTHER`'s
//! binary requests `widening_second_approver` on and `SECOND`'s binary
//! approves it, so every widening tenant write is pending
//! (`service/src/trust/write.rs`, the mode table); [`untoggled`] is the
//! same stage with the gate left off, as bootstrapped (the writes applied
//! at once of [`super::a22_binary_writes_direct`] and the policy's of
//! [`super::a22_binary_writes_policy`]). **Every operation is the
//! service's own**: each is requested through the binary
//! (`remote trust-sources create|update`, `remote keyset-versions
//! create|enable`, `remote instance-security-policy update`) and nothing is
//! seeded in `administrative_operation`. A `--body` is a file of a private
//! directory, ASCII only. The binary runs as in [`super::a22_binary`]
//! (`SKYOAUTH_OPERATOR_BIN`, which must be set: the tests fail otherwise).
//!
//! **What is asserted.** A pending write's standard output is the
//! documented pending lines, each value the operation's as `SECOND` reads it
//! from the listener, whose digest the contract's preimage reproduces
//! ([`super::a22_binary_writes`]'s recomputation). An approve's standard
//! error is the ten review lines; its standard output the operation's ID,
//! the applied object byte for byte as the listener serves the object's own
//! read afterwards, and `result: applied`, at the revision of #424: 1 for a
//! create (the operation's `expected_revision` 0), `expected_revision` plus
//! one for an update or an enable. Applied writes change the tables they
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
//! (`tenant_disabled`), `single_actor_mode`, the keyset create's conflicts
//! and the trust source create's egress refusals are not here.
//!
//! **A22 partial: no claim.** Like the other A22 tests, these are
//! registered on A22's planned M1a stage and count for nothing until it
//! says otherwise.

use std::cell::Cell;

use serde_json::{Value, json};
use skyoauth_service::{
    admin_http::{
        INSTANCE_OPERATION, INSTANCE_SECURITY_POLICY, KEYSET_VERSION, TENANT_OPERATION,
        TRUST_SOURCE,
    },
    persistence::registry::{
        self, AdminRole, AdminRoleBindingChanges, AuditActor, EgressPurpose, NewAdminRoleBinding,
        NewEgressAllowlistEntry, NewTenant, NewTrustKeyset, Status,
    },
};

use super::{
    a22_binary::{Run, Workstation, refused},
    a22_binary_writes::{approve, digest, outcome, refusal, review, workstation},
    a22_tls_writes::{FIRST, SECOND, Stage, assert_ok, stage},
    ledger::{assert_unchanged, changed_tables, ledger},
    tls_fixture::{CLIENT_CA_2_REF, CLIENT_CA_REF, PrivateDir, enroll},
    wire_fixture::{assert_wire_error, at, wire_error},
};
use crate::harness::admin_tls::{Request, credential_identity};

/// `ten_a`'s `trust_admin`, the requester of every tenant write.
pub(super) const REQUESTER: &str = FIRST;
/// The instance `security_admin` that turns the gate on, under `client_ca`.
pub(super) const OTHER: &str = "client_p256";
pub(super) const TENANT: &str = "ten_a";
pub(super) const KEYSET: &str = "ks_a1";
/// The destination of the enabled `oidc_discovery` egress entry.
pub(super) const DISCOVERY: &str = "https://issuer.example/.well-known/openid-configuration";
/// The public Ed25519 key of the keyset versions (`security::a05_wire`'s).
const ED25519_X: &str = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";

/// The widening hint after a `widening_not_acknowledged` refusal.
const WIDENING_HINT: &str =
    "this write widens access: review it, then repeat with --acknowledge-widening";

/// The tables a pending request writes: its operation and its audit event.
const REQUESTED: [&str; 3] = [
    "administrative_operation",
    "audit_chain_head",
    "audit_event",
];

/// The stage, the three workstations and the `--body` files.
pub(super) struct Tenancy {
    pub(super) stage: Stage,
    pub(super) requester: Workstation,
    pub(super) approver: Workstation,
    pub(super) other: Workstation,
    bodies: PrivateDir,
    files: Cell<u32>,
}

/// See the module docs: the stage, then the gate on through the binaries.
pub(super) async fn tenancy() -> Tenancy {
    let tenancy = untoggled().await;
    tenancy.toggle(true, 1).await;
    tenancy
}

/// The stage of [`tenancy`] with the gate as bootstrapped: off, the policy
/// at revision 1.
pub(super) async fn untoggled() -> Tenancy {
    let stage = stage().await;
    for tenant in ["ten_a", "ten_b"] {
        registry::test_support::create_tenant(
            &stage.pool,
            &NewTenant {
                id: tenant.into(),
                name: format!("Tenant {tenant}"),
                secret_namespace: tenant.replace("ten_", "ns_"),
                status: Status::Enabled,
            },
        )
        .await
        .unwrap();
    }
    registry::test_support::create_egress_allowlist_entry(
        &stage.pool,
        &NewEgressAllowlistEntry {
            id: "egr_a22_tenant".into(),
            purpose: EgressPurpose::OidcDiscovery,
            exact_destination: DISCOVERY.into(),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    registry::test_support::create_trust_keyset(
        &stage.pool,
        &NewTrustKeyset {
            id: KEYSET.into(),
            tenant_id: TENANT.into(),
            name: "a22-uploaded-keys".into(),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    let identity = credential_identity(&stage.tls, REQUESTER);
    let trust = Some((AdminRole::TrustAdmin, Some(TENANT)));
    enroll(&stage.pool, REQUESTER, &identity, CLIENT_CA_REF, trust).await;
    let sec = AdminRole::SecurityAdmin;
    stage.enroll(SECOND, CLIENT_CA_2_REF, sec).await;
    stage.enroll(OTHER, CLIENT_CA_REF, sec).await;
    Tenancy {
        requester: workstation(&stage, REQUESTER),
        approver: workstation(&stage, SECOND),
        other: workstation(&stage, OTHER),
        stage,
        bodies: PrivateDir::new(),
        files: Cell::new(0),
    }
}

impl Tenancy {
    /// A new `--body` file holding `text`: its path.
    pub(super) fn body(&self, text: &str) -> String {
        assert!(text.is_ascii(), "{text}");
        let n = self.files.get();
        self.files.set(n + 1);
        let path = self.bodies.file(&format!("body-{n}.json"), text);
        path.to_str().unwrap().to_owned()
    }

    /// The raw body of `GET uri` as `leaf` reads it (200).
    pub(super) async fn raw(&self, leaf: &'static str, uri: &str) -> String {
        let answer = self.stage.once(leaf, Request::get(uri)).await;
        assert_ok(&answer, uri);
        String::from_utf8(answer.body.to_vec()).unwrap()
    }

    /// The operation `id` (of `tenant`, or of the instance) as `SECOND`
    /// reads it.
    pub(super) async fn operation(&self, tenant: Option<&str>, id: &str) -> Value {
        let uri = match tenant {
            Some(tenant) => TENANT_OPERATION
                .replace("{tenant}", tenant)
                .replace("{operation}", id),
            None => INSTANCE_OPERATION.replace("{operation}", id),
        };
        serde_json::from_str(&self.raw(SECOND, &uri).await).unwrap()
    }

    /// `run` is a pending write of `kind` by `adm_<leaf>` at
    /// `expected_revision`: exit 0, nothing on standard error, standard
    /// output the pending lines of the operation `SECOND` then reads (the
    /// proposal's "Output": the result line, then `operation_id`,
    /// `request_digest`, `expected_revision`, `expires_at`), pending at its
    /// own revision 1, its digest the contract's. The operation.
    pub(super) async fn pending(
        &self,
        run: &Run,
        tenant: Option<&str>,
        (leaf, kind, expected_revision): (&str, &str, i64),
    ) -> Value {
        assert_eq!((run.code, run.stderr.as_str()), (0, ""), "{run:?}");
        let id: String = run
            .stdout
            .lines()
            .nth(1)
            .and_then(|line| line.strip_prefix("operation_id: "))
            .and_then(|id| serde_json::from_str(id).ok())
            .unwrap_or_else(|| panic!("{run:?}"));
        let operation = self.operation(tenant, &id).await;
        assert_eq!(
            run.stdout,
            format!(
                "result: pending, not applied: needs a distinct security_admin's approval\n\
                 operation_id: {}\nrequest_digest: {}\nexpected_revision: {}\nexpires_at: {}\n",
                operation["id"],
                operation["request_digest"],
                operation["expected_revision"],
                operation["expires_at"]
            )
        );
        let expected = json!({
            "tenant_id": tenant, "actor_id": format!("adm_{leaf}"), "kind": kind,
            "expected_revision": expected_revision, "outcome": "pending", "revision": 1,
        });
        for (member, value) in expected.as_object().unwrap() {
            assert_eq!(&operation[member], value, "{member}: {operation}");
        }
        assert_eq!(digest(&operation), operation["request_digest"]);
        operation
    }

    /// `SECOND`'s binary approves `operation` of `tenant`: exit 0, the
    /// review on standard error, and on standard output the operation's ID,
    /// the object byte for byte as `REQUESTER` (or, for the instance,
    /// `SECOND`) then reads it at `uri` and `result: applied`. The object.
    pub(super) async fn approved(
        &self,
        operation: &Value,
        tenant: Option<&str>,
        uri: &str,
    ) -> Value {
        let more: Vec<&str> = tenant.map_or_else(Vec::new, |tenant| vec!["--tenant", tenant]);
        let run = approve(&self.approver, operation, &more);
        let reader = if tenant.is_some() { REQUESTER } else { SECOND };
        let body = self.raw(reader, uri).await;
        assert_eq!(
            run,
            Run {
                code: 0,
                stdout: format!(
                    "operation_id: {}\nobject: {body}\nresult: applied\n",
                    operation["id"]
                ),
                stderr: review(operation),
            }
        );
        let id = operation["id"].as_str().unwrap();
        assert_eq!(outcome(&self.stage, id).await, "applied");
        serde_json::from_str(&body).unwrap()
    }

    /// `OTHER`'s binary requests the toggle to `on` at the policy's
    /// `revision` (acknowledged when off), pending, and `SECOND`'s approves
    /// it ([`Tenancy::approved`]): the policy applied has the gate `on` at
    /// `revision` plus one.
    pub(super) async fn toggle(&self, on: bool, revision: i64) {
        let (value, revision_text) = (on.to_string(), revision.to_string());
        let mut more = vec![
            "--widening-second-approver",
            &value,
            "--expected-revision",
            &revision_text,
        ];
        if !on {
            more.push("--acknowledge-widening");
        }
        let run = self
            .other
            .run(&["instance-security-policy", "update"], &more);
        let kind = "instance_security_policy_update";
        let operation = self.pending(&run, None, (OTHER, kind, revision)).await;
        assert_eq!(plan(&operation)["widening_second_approver"], on);
        let policy = self
            .approved(&operation, None, INSTANCE_SECURITY_POLICY)
            .await;
        let gate = (&policy["widening_second_approver"], &policy["revision"]);
        assert_eq!(gate, (&json!(on), &json!(revision + 1)), "{policy}");
    }

    /// `leaf`'s `trust-sources create` of [`source_text`] `name`, with
    /// `--acknowledge-widening`: the pending operation.
    async fn create_pending(&self, workstation: &Workstation, leaf: &str, name: &str) -> Value {
        let body = self.body(&source_text(name));
        let run = workstation.run(
            &["trust-sources", "create"],
            &[
                "--tenant",
                TENANT,
                "--body",
                &body,
                "--acknowledge-widening",
            ],
        );
        let pending = (leaf, "trust_source_create", 0);
        self.pending(&run, Some(TENANT), pending).await
    }

    /// The trust source `name`, created by `REQUESTER` and approved by
    /// `SECOND` through the binaries, at revision 1.
    pub(super) async fn source(&self, name: &str) -> Value {
        let operation = self.create_pending(&self.requester, REQUESTER, name).await;
        let id = plan(&operation)["id"].as_str().unwrap().to_owned();
        let source = self
            .approved(&operation, Some(TENANT), &source_uri(&id))
            .await;
        assert_eq!(
            (&source["id"], &source["revision"]),
            (&json!(id), &json!(1))
        );
        source
    }

    /// `REQUESTER`'s acknowledged `trust-sources update` of `stored` to the
    /// name `name` at `revision`: the pending operation.
    async fn update_pending(&self, stored: &Value, name: &str, revision: i64) -> Value {
        let body = self.body(&update_text(stored, name));
        let revision_text = revision.to_string();
        let run = self.requester.run(
            &["trust-sources", "update"],
            &[
                "--tenant",
                TENANT,
                "--source",
                stored["id"].as_str().unwrap(),
                "--body",
                &body,
                "--expected-revision",
                &revision_text,
                "--acknowledge-widening",
            ],
        );
        let pending = (REQUESTER, "trust_source_update", revision);
        let operation = self.pending(&run, Some(TENANT), pending).await;
        assert_eq!(plan(&operation)["source_id"], stored["id"]);
        operation
    }

    pub(super) async fn finish(self) {
        self.stage.finish().await;
    }
}

/// The operation's plan, decoded.
pub(super) fn plan(operation: &Value) -> Value {
    serde_json::from_str(operation["plan"].as_str().unwrap()).unwrap()
}

pub(super) fn source_uri(id: &str) -> String {
    TRUST_SOURCE
        .replace("{tenant}", TENANT)
        .replace("{source}", id)
}

pub(super) fn version_uri(id: &str) -> String {
    KEYSET_VERSION
        .replace("{tenant}", TENANT)
        .replace("{keyset}", KEYSET)
        .replace("{version}", id)
}

/// The create body of an enabled `oidc_discovery` source `name` (the
/// members of `security::a49_wire`'s `source_writes`).
pub(super) fn source_text(name: &str) -> String {
    json!({
        "name": name,
        "kind": "oidc_discovery",
        "exact_issuer": "https://issuer.example",
        "discovery_url": DISCOVERY,
        "jwks_keyset_id": null,
        "token_review_endpoint": null,
        "ca_bundle_ref": null,
        "ca_fingerprint": null,
        "reviewer_credential_ref": null,
        "review_timeout_ms": null,
        "audiences": ["https://identity.example.com"],
        "algorithms": ["ES256"],
        "proof_bounds": {},
        "assertion_profile": "on_demand_jwt",
        "stale_revocation_acknowledged": null,
        "replay_mode": "single_use",
        "status": "enabled",
    })
    .to_string()
}

/// The full replacement of `stored` (a source as read: its fifteen mutable
/// members, `security::a05_wire`'s `MUTABLE`) with the name `name`, without
/// `expected_revision` (the flag gives it).
pub(super) fn update_text(stored: &Value, name: &str) -> String {
    let mut body = json!({});
    for member in [
        "name",
        "exact_issuer",
        "discovery_url",
        "token_review_endpoint",
        "ca_bundle_ref",
        "ca_fingerprint",
        "reviewer_credential_ref",
        "review_timeout_ms",
        "audiences",
        "algorithms",
        "proof_bounds",
        "assertion_profile",
        "stale_revocation_acknowledged",
        "replay_mode",
        "status",
    ] {
        body[member] = stored[member].clone();
    }
    body["name"] = json!(name);
    body.to_string()
}

/// A keyset version create body: a disabled version of the one Ed25519 key,
/// valid for 30 days from the bootstrap.
pub(super) fn version_text() -> String {
    let micros = |seconds: u64| {
        let since = at(seconds).duration_since(std::time::UNIX_EPOCH).unwrap();
        i64::try_from(since.as_micros()).unwrap()
    };
    json!({
        "public_jwks": {"keys": [
            {"kty": "OKP", "crv": "Ed25519", "kid": "a22-ed25519", "x": ED25519_X},
        ]},
        "effective_at": micros(0),
        "expires_at": micros(30 * 86_400),
        "status": "disabled",
        "provenance": {"supplied_by": "a22"},
    })
    .to_string()
}

/// The exit 1 of `remote COMMAND` refused `widening_not_acknowledged`,
/// with its hint.
pub(super) fn unacknowledged(command: &str) -> Run {
    let mut run = refused(command, "widening_not_acknowledged");
    run.stderr.push_str(&format!("{WIDENING_HINT}\n"));
    run
}

/// A direct write's `--json` output: the object `body` as served, then
/// `"result":"applied"` (the proposal: "the members and
/// `"result":"applied"` last").
pub(super) fn printed_json(body: &str) -> String {
    let head = body.strip_suffix('}').unwrap_or_else(|| panic!("{body}"));
    format!("{head},\"result\":\"applied\"}}\n")
}

/// The audit events appended after the sequence `after`: `(action, actor,
/// object, outcome)`, in order.
pub(super) async fn appended(stage: &Stage, after: i64) -> Vec<(String, String, String, String)> {
    sqlx::query_as(
        "SELECT action, actor, object_id, outcome FROM audit_event WHERE sequence > $1 \
         ORDER BY sequence",
    )
    .bind(after)
    .fetch_all(&stage.pool)
    .await
    .unwrap()
}

fn event(action: &str, leaf: &str, object: &str) -> (String, String, String, String) {
    event_of(action, leaf, object, "success")
}

/// The event of `action` by `adm_<leaf>` on `object` with `outcome`, as
/// [`appended`] reads it.
pub(super) fn event_of(
    action: &str,
    leaf: &str,
    object: &str,
    outcome: &str,
) -> (String, String, String, String) {
    let actor = AuditActor::Operator(format!("adm_{leaf}")).canonical_json();
    let (action, object) = (action.to_owned(), object.to_owned());
    (action, actor, object, outcome.to_owned())
}

/// Gives `adm_<leaf>` the binding `rb_<leaf>_<suffix>` of `role` (on
/// `tenant`); with `only`, its first binding is disabled first.
pub(super) async fn rebind(stage: &Stage, leaf: &str, role: AdminRole, tenant: &str, only: bool) {
    if only {
        let changes = AdminRoleBindingChanges {
            status: Status::Disabled,
        };
        let binding = format!("rb_{leaf}");
        registry::test_support::update_admin_role_binding(&stage.pool, &binding, 1, &changes)
            .await
            .unwrap();
    }
    registry::test_support::create_admin_role_binding(
        &stage.pool,
        &NewAdminRoleBinding {
            id: format!("rb_{leaf}_{tenant}"),
            admin_id: format!("adm_{leaf}"),
            role,
            tenant_id: Some(tenant.into()),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
}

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

/// The keyset version writes through the binary. A create without
/// `--acknowledge-widening` and an enable without it are exit 1
/// `widening_not_acknowledged` with the hint (the proposal's PR 2b: "the
/// service gates every create and every enable as a widening"), each with
/// the ledger unchanged; acknowledged, each is pending (a create at
/// `expected_revision` 0, an enable at the version's 1), and `SECOND`'s
/// approve applies it: the disabled version at revision 1, then the
/// version enabled at 2, each printed byte for byte as the version's read.
/// The disable at 2 applies at once (200): `--json` prints the version as
/// read, `disabled` at revision 3.
#[tokio::test(flavor = "multi_thread")]
async fn a22_pos_the_binary_creates_enables_and_disables_a_keyset_version() {
    let tenancy = tenancy().await;
    let stage = &tenancy.stage;
    let body = tenancy.body(&version_text());
    let keyset = ["--tenant", TENANT, "--keyset", KEYSET];
    let create = ["keyset-versions", "create"];
    let before = ledger(&stage.pool).await;
    let mut flags = keyset.to_vec();
    flags.extend(["--body", body.as_str()]);
    let run = tenancy.requester.run(&create, &flags);
    assert_eq!(run, unacknowledged("keyset-versions create"));
    assert_unchanged(
        "the unacknowledged create",
        &before,
        &ledger(&stage.pool).await,
    );
    flags.push("--acknowledge-widening");
    let run = tenancy.requester.run(&create, &flags);
    let pending = (REQUESTER, "trust_keyset_version_create", 0);
    let operation = tenancy.pending(&run, Some(TENANT), pending).await;
    let id = plan(&operation)["version_id"].as_str().unwrap().to_owned();
    let uri = version_uri(&id);
    let requested = ledger(&stage.pool).await;
    let version = tenancy.approved(&operation, Some(TENANT), &uri).await;
    assert_eq!(
        (&version["status"], &version["revision"]),
        (&json!("disabled"), &json!(1))
    );
    let written = [
        "administrative_operation",
        "audit_chain_head",
        "audit_event",
        "trust_keyset_version",
    ];
    assert_eq!(
        changed_tables(&requested, &ledger(&stage.pool).await),
        written
    );

    let mut version_flags = keyset.to_vec();
    version_flags.extend(["--version", id.as_str(), "--expected-revision"]);
    let with = |more: &[&'static str]| [&version_flags[..], more].concat();
    let enable = ["keyset-versions", "enable"];
    let before = ledger(&stage.pool).await;
    let run = tenancy.requester.run(&enable, &with(&["1"]));
    assert_eq!(run, unacknowledged("keyset-versions enable"));
    assert_unchanged(
        "the unacknowledged enable",
        &before,
        &ledger(&stage.pool).await,
    );
    let run = tenancy
        .requester
        .run(&enable, &with(&["1", "--acknowledge-widening"]));
    let pending = (REQUESTER, "trust_keyset_version_enable", 1);
    let operation = tenancy.pending(&run, Some(TENANT), pending).await;
    assert_eq!(plan(&operation)["version_id"], json!(id));
    let version = tenancy.approved(&operation, Some(TENANT), &uri).await;
    assert_eq!(
        (&version["status"], &version["revision"]),
        (&json!("enabled"), &json!(2))
    );

    let before = ledger(&stage.pool).await;
    let run = tenancy
        .requester
        .run(&["keyset-versions", "disable"], &with(&["2", "--json"]));
    let body = tenancy.raw(REQUESTER, &uri).await;
    let object: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        (&object["status"], &object["revision"]),
        (&json!("disabled"), &json!(3))
    );
    assert_eq!(
        run,
        Run {
            code: 0,
            stdout: printed_json(&body),
            stderr: String::new(),
        }
    );
    assert_eq!(
        changed_tables(&before, &ledger(&stage.pool).await),
        ["audit_chain_head", "audit_event", "trust_keyset_version"]
    );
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
