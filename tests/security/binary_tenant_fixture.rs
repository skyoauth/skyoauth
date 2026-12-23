//! The stage of the A22 tests of a tenant's remote writes with the built
//! `skyoauth-operator` binary, run as a process over real mutual TLS on the
//! stage of [`super::a22_tls_writes`]: [`super::a22_binary_writes_tenant`]
//! (the trust source writes pending under the gate and approved, and the
//! approve's refusals), [`super::a22_binary_writes_tenant_keysets`] (the
//! keyset version writes), [`super::a22_binary_writes_policy`] (the
//! instance security policy), [`super::a22_binary_writes_direct`] (the
//! writes applied at once with the gate off) and
//! [`super::a22_binary_egress`] (the egress allowlist writes with the gate
//! on); and A04's [`super::a04_binary`] and [`super::a04_binary_refusals`]
//! (the keyset rotation, with the records of a rotation added). A helper
//! module with no tests of its own, not a scenario. Its seeders of keysets
//! and keyset versions with the registry's bare writers ([`seed_keyset`],
//! [`seed_version`]) are also those of [`super::a22_binary_keyset_reads`]
//! and [`super::a22_binary_writes_conflicts`].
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

use std::cell::Cell;

use serde_json::{Value, json};
use skyoauth_service::{
    admin_http::{
        INSTANCE_OPERATION, INSTANCE_SECURITY_POLICY, KEYSET_VERSION, TENANT_OPERATION,
        TRUST_SOURCE,
    },
    jwk::{KNOWN_ALGORITHMS, validate_keyset},
    persistence::registry::{
        self, AdminRole, AdminRoleBindingChanges, AuditActor, EgressPurpose, NewAdminRoleBinding,
        NewEgressAllowlistEntry, NewTenant, NewTrustKeyset, NewTrustKeysetVersion, Status,
    },
};

use super::{
    a22_binary::{Run, Workstation, refused},
    a22_binary_writes::{approve, digest, outcome, review, workstation},
    a22_tls_writes::{FIRST, SECOND, Stage, assert_ok, stage},
    tls_fixture::{CLIENT_CA_2_REF, CLIENT_CA_REF, PrivateDir, enroll},
    wire_fixture::at,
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
pub(super) const ED25519_X: &str = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";

/// The widening hint after a `widening_not_acknowledged` refusal.
const WIDENING_HINT: &str =
    "this write widens access: review it, then repeat with --acknowledge-widening";

/// The tables a pending request writes: its operation and its audit event.
pub(super) const REQUESTED: [&str; 3] = [
    "administrative_operation",
    "audit_chain_head",
    "audit_event",
];

/// Writes the keyset `keyset` of `tenant`, enabled, with the registry's
/// bare writer.
pub(super) async fn seed_keyset(stage: &Stage, tenant: &str, keyset: &str) {
    registry::test_support::create_trust_keyset(
        &stage.pool,
        &NewTrustKeyset {
            id: keyset.into(),
            tenant_id: tenant.into(),
            name: format!("keyset-{keyset}"),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
}

/// Writes, with the registry's bare writer and no check of the service's,
/// the version `id` of `tenant`'s `keyset`: `jwks` (validated as a key set
/// first), effective from the bootstrap, enabled for 30 days when
/// `enabled`, else disabled with no expiry, with `provenance` (an object).
pub(super) async fn seed_version(
    stage: &Stage,
    (tenant, keyset, id): (&str, &str, &str),
    jwks: &Value,
    enabled: bool,
    provenance: Value,
) {
    let keys = validate_keyset(jwks, &KNOWN_ALGORITHMS).unwrap();
    let Value::Object(provenance) = provenance else {
        panic!("a provenance object: {provenance}")
    };
    let (status, expires_at) = if enabled {
        (Status::Enabled, Some(at(30 * 86_400)))
    } else {
        (Status::Disabled, None)
    };
    registry::test_support::create_trust_keyset_version(
        &stage.pool,
        &NewTrustKeysetVersion {
            id: id.into(),
            tenant_id: tenant.into(),
            keyset_id: keyset.into(),
            public_jwks: serde_json::from_str(keys.public_json()).unwrap(),
            fingerprint: keys.fingerprint().as_str().into(),
            effective_at: at(0),
            expires_at,
            status,
            provenance,
        },
    )
    .await
    .unwrap();
}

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
    pub(super) async fn create_pending(
        &self,
        workstation: &Workstation,
        leaf: &str,
        name: &str,
    ) -> Value {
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
    pub(super) async fn update_pending(&self, stored: &Value, name: &str, revision: i64) -> Value {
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
    printed_with(body, "applied")
}

/// A read's `--json` output: the answer's `body` as served, then
/// `"result":"ok"` as its last member, and a new line (the reads of
/// [`super::a22_binary_keyset_reads`] and [`super::a22_binary_egress`]).
pub(super) fn printed_ok(body: &str) -> String {
    printed_with(body, "ok")
}

/// `body`, a JSON object's text, with `"result":result` as its last member,
/// and a new line.
fn printed_with(body: &str, result: &str) -> String {
    let head = body.strip_suffix('}').unwrap_or_else(|| panic!("{body}"));
    format!("{head},\"result\":\"{result}\"}}\n")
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

pub(super) fn event(action: &str, leaf: &str, object: &str) -> (String, String, String, String) {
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
