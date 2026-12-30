//! A48's workload chain with no SQL, to the grant: from an empty
//! installation to a tenant's service grant, every step a `remote` command
//! of the built `skyoauth-operator` over the served admin listener, after
//! the socket's `status` and `bootstrap` (tasks §8 A48: "Workload chain
//! M1a ... portable operator/local verifier, no SQL or M4 dependency;
//! missing roles deny"; T13.3, T13.8, T13.10).
//!
//! The installation is [`super::a48_chain_fixture`]'s: the startup mirror,
//! the deployment-local socket and the admin listener on a database holding
//! only the migrations. The chain: the bootstrap; the enrollment of two
//! more operators and their role bindings; a tenant; the tenant's
//! `trust_admin`; an egress entry, a resource server (the audience), its
//! assignment to the tenant, an action and a checker of it by the instance
//! `security_admin`; a trust source, a workload principal, a service and its audience (removed and
//! added again) by the `trust_admin`; then the second-approver gate turned
//! on, and the binding and the grant, each pending until a distinct
//! instance `security_admin` approves it.
//!
//! **Missing roles deny.** Before each step succeeds (but the second
//! operator's enrollment and `auditor` binding, made while the bootstrapped
//! operator is the only one holding a role; `security::a48_chain` refuses
//! an enrollment and a binding to an operator without the role), the same
//! command, by an authenticated operator who holds a role but not the
//! step's, is refused `forbidden` after the instance identity read (so the step's own
//! request is sent) and writes nothing (`security::ledger`); the success
//! right after it is the control. The roles: the instance writes need an
//! instance `security_admin` (refused to an instance `auditor` for the
//! third operator, the tenant and the tenant's `trust_admin` binding, to
//! that `trust_admin` for the rest), the tenant writes
//! the tenant's `trust_admin` (refused to the instance `security_admin`),
//! and an approve an instance `security_admin` other than the requester
//! (refused to the requester).
//!
//! **What is asserted** after each write: the object the command prints
//! holds what was asked, the audit events are exactly the write's, each by
//! its actor, and at the end the single read of each object answers what
//! its write answered. Nothing here writes a row.
//!
//! **Not covered.** The human chain (origin, client, initial provider) is
//! M1b's (tasks §8 A48). The server binary's own start is
//! `security::a48_server_start`'s. No proof is exchanged (M2).

use serde_json::{Value, json};
use skyoauth_service::persistence::registry::{AdminRole, get_admin_identity};

use super::{
    a22_binary::{Run, Workstation},
    a22_binary_writes::{approve, refusal, review},
    a48_chain::{AT_THE_REQUEST, assert_forbidden_at},
    a48_chain_fixture::{
        AUDITOR, Chain, FIRST, SECOND, actions, events_after, line_value, operator, start,
    },
    ledger::{assert_unchanged, audit_head},
    tls_fixture::{CLIENT_CA_2_REF, CLIENT_CA_REF},
    wire_fixture::{key, spki_der},
};

/// The seed of the checker's Ed25519 key, no operator's.
const CHECKER_SEED: u8 = 0x49;
const TENANT: &str = "payments";
const AUDIENCE: &str = "https://deploy.example";
const ISSUER: &str = "https://ci.example";
const DISCOVERY: &str = "https://ci.example/.well-known/openid-configuration";
const SOURCE_AUDIENCE: &str = "https://api.example";
/// The tenant's `trust_admin`: the fixture leaf under `client_ca` that the
/// policy chain enrolls as an auditor.
const TRUST: &str = AUDITOR;

/// The words of one `remote` command.
type Words = &'static [&'static str];

/// The chain's state: the installation and its operators' workstations.
struct Steps {
    chain: Chain,
    first: Workstation,
    second: Workstation,
    trust: Workstation,
    /// Each object a write answered, with the words and flags of its read
    /// and the leaf that reads it.
    written: Vec<(&'static str, Words, Vec<String>, Value)>,
}

fn strings(flags: &[&str]) -> Vec<String> {
    flags.iter().map(|flag| (*flag).to_owned()).collect()
}

fn text<'a>(object: &'a Value, name: &str) -> &'a str {
    object[name]
        .as_str()
        .unwrap_or_else(|| panic!("no {name}: {object}"))
}

/// The object of a successful `--json` run whose `result` is `expected`.
#[track_caller]
fn object(run: &Run, expected: &str) -> Value {
    assert_eq!((run.code, run.stderr.as_str()), (0, ""), "{run:?}");
    let mut object: Value = serde_json::from_str(&run.stdout).unwrap();
    let result = object.as_object_mut().unwrap().remove("result");
    assert_eq!(result, Some(json!(expected)), "{run:?}");
    object
}

/// Asserts that `object` holds every member of `requested`.
#[track_caller]
fn assert_members(object: &Value, requested: &Value) {
    for (name, value) in requested.as_object().unwrap() {
        assert_eq!(&object[name], value, "{name}: {object}");
    }
}

/// The flags of `remote operators enroll` of the key in `key`.
fn enroll_flags<'a>(key: &'a str, reference: &'a str) -> [&'a str; 5] {
    [
        "--public-key",
        key,
        "--trust-anchor-ref",
        reference,
        "--acknowledge-widening",
    ]
}

impl Steps {
    /// The enrollment of the key in `key` by `right`, applied: the new
    /// operator's ID.
    async fn enroll(&self, right: &Workstation, key: &str, reference: &str, actor: &str) -> String {
        let answered = self
            .applied(
                right,
                &["operators", "enroll"],
                &enroll_flags(key, reference),
                actor,
                &["admin_identity.create", "admin_credential.create"],
            )
            .await;
        text(&answered["operator"], "id").to_owned()
    }

    /// `words` with `flags` by `wrong`, which lacks the step's role: exit 1
    /// `forbidden` at the step's own request, nothing written.
    async fn denied(&self, wrong: &Workstation, words: &[&str], flags: &[&str]) {
        let before = self.chain.ledger().await;
        let mut flags = flags.to_vec();
        flags.push("--verbose");
        let command = words.join(" ");
        assert_forbidden_at(wrong.run(words, &flags), &command, &AT_THE_REQUEST);
        assert_unchanged(&command, &before, &self.chain.ledger().await);
    }

    /// `words` with `flags` by `right`, applied: the object it answered,
    /// after asserting the audit events it appended are `expected`, each by
    /// `actor`.
    async fn applied(
        &self,
        right: &Workstation,
        words: &[&str],
        flags: &[&str],
        actor: &str,
        expected: &[&str],
    ) -> Value {
        let head = audit_head(&self.chain.pool).await;
        let mut flags = flags.to_vec();
        flags.push("--json");
        let answered = object(&right.run(words, &flags), "applied");
        let events = events_after(&self.chain.pool, head).await;
        let actor = operator(actor);
        let expected: Vec<(&str, &str)> = expected
            .iter()
            .map(|action| (*action, actor.as_str()))
            .collect();
        assert_eq!(actions(&events), expected, "{words:?}");
        answered
    }

    /// The tenant write `words` with `flags` by the `trust_admin` under the
    /// gate: refused to the `security_admin` (who holds no role in the
    /// tenant), pending for the `trust_admin`, whose own approve is refused;
    /// then approved by `SECOND`, its events the request's, the approve's
    /// and the requester's `event`.
    async fn gated(
        &self,
        words: &[&str],
        flags: &[&str],
        tenant: &str,
        [requester, approver]: [&str; 2],
        event: &str,
    ) {
        self.denied(&self.first, words, flags).await;
        let head = audit_head(&self.chain.pool).await;
        let run = self.trust.run(words, flags);
        assert_eq!((run.code, run.stderr.as_str()), (0, ""), "{run:?}");
        assert!(
            run.stdout.starts_with("result: pending, not applied"),
            "{run:?}"
        );
        let id = line_value(&run.stdout, "operation_id");
        let read = ["--tenant", tenant, "--operation", &id, "--json"];
        let operation = object(&self.second.run(&["operations", "get"], &read), "ok");
        assert_eq!(
            (&operation["outcome"], &operation["actor_id"]),
            (&json!("pending"), &json!(requester))
        );

        let pending = self.chain.ledger().await;
        let run = approve(&self.trust, &operation, &["--tenant", tenant]);
        let own = Run {
            code: 1,
            stdout: String::new(),
            stderr: format!(
                "{}{}",
                review(&operation),
                refusal("operations approve", "forbidden")
            ),
        };
        assert_eq!(run, own, "the requester's approve");
        assert_unchanged(
            "the requester's approve",
            &pending,
            &self.chain.ledger().await,
        );

        let run = approve(&self.second, &operation, &["--tenant", tenant]);
        assert_eq!(run.code, 0, "{run:?}");
        assert!(run.stdout.ends_with("result: applied\n"), "{run:?}");
        let events = events_after(&self.chain.pool, head).await;
        let (requester, approver) = (operator(requester), operator(approver));
        assert_eq!(
            actions(&events),
            [
                ("administrative_operation.create", requester.as_str()),
                ("administrative_operation.approve", approver.as_str()),
                (event, requester.as_str()),
            ],
            "{words:?}"
        );
    }

    /// The only object of the `remote` list `words` with `flags`, as `by`
    /// reads it.
    fn only(by: &Workstation, words: &[&str], flags: &[&str], member: &str) -> Value {
        let mut flags = flags.to_vec();
        flags.push("--json");
        let listed = object(&by.run(words, &flags), "ok");
        match listed[member].as_array().map(Vec::as_slice) {
            Some([one]) => one.clone(),
            _ => panic!("not exactly one of {member}: {listed}"),
        }
    }
}

/// See the module docs.
#[tokio::test(flavor = "multi_thread")]
async fn a48_pos_the_workload_chain_reaches_a_grant_with_the_binary_and_each_step_needs_its_role() {
    let chain = start(false, None).await;
    let admin = chain.bootstrap().await.admin_id;
    let mut steps = Steps {
        first: chain.workstation(FIRST),
        second: chain.workstation(SECOND),
        trust: chain.workstation(TRUST),
        chain,
        written: Vec::new(),
    };
    let first = &steps.chain.workstation(FIRST);

    // The two other operators. `SECOND` is enrolled and bound `auditor` by
    // the only operator there is; holding a role but not `security_admin`,
    // it is then refused `TRUST`'s enrollment.
    let second_key = steps.chain.key_file(SECOND);
    let second_admin = steps
        .enroll(first, &second_key, CLIENT_CA_2_REF, &admin)
        .await;
    let bind_auditor = [
        "--operator",
        second_admin.as_str(),
        "--role",
        "auditor",
        "--acknowledge-widening",
    ];
    steps
        .applied(
            first,
            &["operator-roles", "create"],
            &bind_auditor,
            &admin,
            &["admin_role_binding.create"],
        )
        .await;
    let trust_key = steps.chain.key_file(TRUST);
    let enroll_trust = enroll_flags(&trust_key, CLIENT_CA_REF);
    steps
        .denied(&steps.second, &["operators", "enroll"], &enroll_trust)
        .await;
    let trust_admin = steps.enroll(first, &trust_key, CLIENT_CA_REF, &admin).await;
    assert!(
        get_admin_identity(&steps.chain.pool, &trust_admin)
            .await
            .is_ok()
    );

    // A tenant: refused to the auditor.
    let tenant_flags = ["--name", TENANT, "--status", "enabled"];
    steps
        .denied(&steps.second, &["tenants", "create"], &tenant_flags)
        .await;
    let tenant = steps
        .applied(
            first,
            &["tenants", "create"],
            &tenant_flags,
            &admin,
            &["tenant.create"],
        )
        .await;
    assert_members(&tenant, &json!({"name": TENANT, "status": "enabled"}));
    let tenant_id = text(&tenant, "id").to_owned();
    steps.written.push((
        FIRST,
        &["tenants", "get"],
        strings(&["--tenant", &tenant_id]),
        tenant,
    ));
    let bind_trust = [
        "--operator",
        trust_admin.as_str(),
        "--role",
        "trust_admin",
        "--tenant",
        &tenant_id,
        "--acknowledge-widening",
    ];
    steps
        .denied(&steps.second, &["operator-roles", "create"], &bind_trust)
        .await;
    let bound = steps
        .applied(
            first,
            &["operator-roles", "create"],
            &bind_trust,
            &admin,
            &["admin_role_binding.create"],
        )
        .await;
    assert_members(
        &bound,
        &json!({"admin_id": trust_admin, "role": "trust_admin", "tenant_id": tenant_id}),
    );

    // The `security_admin`'s instance writes: each refused to the tenant's
    // `trust_admin`. A role binding first.
    let bind_more = [
        "--operator",
        second_admin.as_str(),
        "--role",
        "security_admin",
        "--acknowledge-widening",
    ];
    steps
        .denied(&steps.trust, &["operator-roles", "create"], &bind_more)
        .await;
    let egress_flags = [
        "--purpose",
        "oidc_discovery",
        "--exact-destination",
        DISCOVERY,
        "--status",
        "enabled",
        "--acknowledge-widening",
    ];
    steps
        .denied(&steps.trust, &["egress-allowlist", "create"], &egress_flags)
        .await;
    let entry = steps
        .applied(
            first,
            &["egress-allowlist", "create"],
            &egress_flags,
            &admin,
            &["egress_allowlist_entry.create"],
        )
        .await;
    assert_members(
        &entry,
        &json!({"purpose": "oidc_discovery", "status": "enabled"}),
    );
    steps.written.push((
        FIRST,
        &["egress-allowlist", "get"],
        strings(&["--entry", text(&entry, "id")]),
        entry,
    ));

    let server_body = json!({
        "audience": AUDIENCE, "name": "Deployment API", "allowed_profiles": ["wif"],
        "scopes": ["read"], "constraint_versions": [{"version": 1, "dimensions": {}}],
        "status": "enabled",
    });
    let server_file = steps.chain.body_file("server.json", &server_body);
    let server_flags = ["--body", server_file.as_str()];
    steps
        .denied(&steps.trust, &["resource-servers", "create"], &server_flags)
        .await;
    let server = steps
        .applied(
            first,
            &["resource-servers", "create"],
            &server_flags,
            &admin,
            &["resource_server.create"],
        )
        .await;
    assert_members(&server, &server_body);
    let audience = text(&server, "id").to_owned();
    steps.written.push((
        FIRST,
        &["resource-servers", "get"],
        strings(&["--resource-server", &audience]),
        server,
    ));

    let assignment_body = json!({
        "tenant_id": tenant_id, "allowed_profiles": ["wif"], "allowed_scopes": ["read"],
        "constraint_versions": [1], "status": "enabled",
    });
    let assignment_file = steps.chain.body_file("assignment.json", &assignment_body);
    let assignment_flags = [
        "--resource-server",
        audience.as_str(),
        "--body",
        assignment_file.as_str(),
    ];
    steps
        .denied(
            &steps.trust,
            &["tenant-assignments", "create"],
            &assignment_flags,
        )
        .await;
    let assignment = steps
        .applied(
            first,
            &["tenant-assignments", "create"],
            &assignment_flags,
            &admin,
            &["audience_tenant_assignment.create"],
        )
        .await;
    assert_members(&assignment, &assignment_body);
    steps.written.push((
        FIRST,
        &["tenant-assignments", "get"],
        strings(&[
            "--resource-server",
            &audience,
            "--assignment",
            text(&assignment, "id"),
        ]),
        assignment,
    ));

    // The audience's action and checker, the `security_admin`'s too.
    let action_body = json!({
        "action_name": "deploy.run", "required_scopes": ["read"], "accepted_profiles": ["wif"],
        "required_resource_dimensions": [], "live_check_required": false, "stream_capable": false,
    "max_stream_duration_seconds": null, "max_session_lease_seconds": 15, "status": "enabled",
    });
    let action_file = steps.chain.body_file("action.json", &action_body);
    let action_flags = [
        "--resource-server",
        audience.as_str(),
        "--body",
        action_file.as_str(),
    ];
    steps
        .denied(&steps.trust, &["actions", "create"], &action_flags)
        .await;
    let action = steps
        .applied(
            first,
            &["actions", "create"],
            &action_flags,
            &admin,
            &["resource_action.create"],
        )
        .await;
    assert_members(&action, &action_body);
    steps.written.push((
        FIRST,
        &["actions", "get"],
        strings(&[
            "--resource-server",
            &audience,
            "--action",
            text(&action, "id"),
        ]),
        action,
    ));

    let checker_key = steps
        .chain
        .bytes_file("checker.der", &spki_der(CHECKER_SEED));
    let checker_flags = [
        "--resource-server",
        audience.as_str(),
        "--public-key",
        checker_key.as_str(),
        "--status",
        "enabled",
    ];
    steps
        .denied(&steps.trust, &["checkers", "create"], &checker_flags)
        .await;
    let checker = steps
        .applied(
            first,
            &["checkers", "create"],
            &checker_flags,
            &admin,
            &["resource_server_checker.create"],
        )
        .await;
    assert_members(
        &checker,
        &json!({
            "resource_server_id": audience, "public_mtls_identity": key(CHECKER_SEED),
            "key_algorithm": "ed25519", "status": "enabled",
        }),
    );
    steps.written.push((
        FIRST,
        &["checkers", "get"],
        strings(&[
            "--resource-server",
            &audience,
            "--checker",
            text(&checker, "id"),
        ]),
        checker,
    ));

    // The `trust_admin`'s writes: each refused to the instance
    // `security_admin`.
    let source_body = json!({
        "name": "ci", "kind": "oidc_discovery", "exact_issuer": ISSUER,
        "discovery_url": DISCOVERY, "jwks_keyset_id": null, "token_review_endpoint": null,
        "ca_bundle_ref": null, "ca_fingerprint": null, "reviewer_credential_ref": null,
        "review_timeout_ms": null, "audiences": [SOURCE_AUDIENCE], "algorithms": ["RS256"],
        "proof_bounds": {"max_lifetime_seconds": 600}, "assertion_profile": "on_demand_jwt",
        "stale_revocation_acknowledged": null, "replay_mode": "single_use",
        "status": "enabled",
    });
    let source_file = steps.chain.body_file("source.json", &source_body);
    let source_flags = [
        "--tenant",
        tenant_id.as_str(),
        "--body",
        source_file.as_str(),
        "--acknowledge-widening",
    ];
    steps
        .denied(&steps.first, &["trust-sources", "create"], &source_flags)
        .await;
    let source = steps
        .applied(
            &steps.trust,
            &["trust-sources", "create"],
            &source_flags,
            &trust_admin,
            &["trust_source.create"],
        )
        .await;
    assert_members(&source, &source_body);
    let source_id = text(&source, "id").to_owned();
    steps.written.push((
        TRUST,
        &["trust-sources", "get"],
        strings(&["--tenant", &tenant_id, "--source", &source_id]),
        source,
    ));

    let principal_flags = [
        "--tenant",
        tenant_id.as_str(),
        "--name",
        "release-pipeline",
        "--status",
        "enabled",
    ];
    steps
        .denied(&steps.first, &["principals", "create"], &principal_flags)
        .await;
    let workload = steps
        .applied(
            &steps.trust,
            &["principals", "create"],
            &principal_flags,
            &trust_admin,
            &["principal.create"],
        )
        .await;
    assert_members(
        &workload,
        &json!({"kind": "workload", "tenant_id": tenant_id}),
    );
    let workload_id = text(&workload, "id").to_owned();
    steps.written.push((
        TRUST,
        &["principals", "get"],
        strings(&["--tenant", &tenant_id, "--principal", &workload_id]),
        workload,
    ));

    let service_body = json!({
        "name": "deploy-api", "max_scopes": ["read"], "max_resource_constraints": {},
        "resource_server_ids": [audience], "status": "enabled",
    });
    let service_file = steps.chain.body_file("service.json", &service_body);
    let service_flags = [
        "--tenant",
        tenant_id.as_str(),
        "--body",
        service_file.as_str(),
    ];
    steps
        .denied(&steps.first, &["services", "create"], &service_flags)
        .await;
    let service = steps
        .applied(
            &steps.trust,
            &["services", "create"],
            &service_flags,
            &trust_admin,
            &["principal.create", "service_identity.create"],
        )
        .await;
    assert_members(&service, &service_body);
    let service_id = text(&service, "id").to_owned();

    // The service's audience, removed and added again.
    let mut changed = service;
    for (command, audiences, revision) in [("remove", json!([]), 1), ("add", json!([audience]), 2)]
    {
        let words = ["services", "audiences", command];
        let revision_text = revision.to_string();
        let flags = [
            "--tenant",
            tenant_id.as_str(),
            "--service",
            &service_id,
            "--resource-server",
            &audience,
            "--expected-revision",
            &revision_text,
        ];
        steps.denied(&steps.first, &words, &flags).await;
        changed = steps
            .applied(
                &steps.trust,
                &words,
                &flags,
                &trust_admin,
                &["service_identity.update"],
            )
            .await;
        assert_members(
            &changed,
            &json!({"resource_server_ids": audiences, "revision": revision + 1}),
        );
    }
    steps.written.push((
        TRUST,
        &["services", "get"],
        strings(&["--tenant", &tenant_id, "--service", &service_id]),
        changed,
    ));

    // The gate on: `SECOND` bound `security_admin` approves the toggle.
    steps
        .applied(
            first,
            &["operator-roles", "create"],
            &bind_more,
            &admin,
            &["admin_role_binding.create"],
        )
        .await;
    assert!(
        steps
            .chain
            .authorized(SECOND, AdminRole::SecurityAdmin)
            .await
            .is_some()
    );
    let toggle = [
        "--widening-second-approver",
        "true",
        "--expected-revision",
        "1",
    ];
    let update = ["instance-security-policy", "update"];
    steps.denied(&steps.trust, &update, &toggle).await;
    let run = first.run(&update, &toggle);
    let kind = "instance_security_policy_update";
    let operation = steps.chain.pending(&run, kind, &admin, 1).await;
    let run = approve(&steps.second, &operation, &[]);
    assert_eq!(run.code, 0, "{run:?}");
    assert!(steps.chain.stored_policy().await.widening_second_approver);

    // The binding and the grant, each pending until approved.
    let binding_body = json!({
        "name": "release", "trust_source_id": source_id, "profile": "generic_production",
        "claim_match_policy": {"sub": "pipeline:release"}, "workload_principal_id": workload_id,
        "status": "enabled",
    });
    let binding_file = steps.chain.body_file("binding.json", &binding_body);
    let binding_flags = [
        "--tenant",
        tenant_id.as_str(),
        "--body",
        binding_file.as_str(),
        "--acknowledge-widening",
    ];
    steps
        .gated(
            &["bindings", "create"],
            &binding_flags,
            &tenant_id,
            [&trust_admin, &second_admin],
            "principal_binding.create",
        )
        .await;
    let listed = ["--tenant", tenant_id.as_str()];
    let binding = Steps::only(&steps.trust, &["bindings", "list"], &listed, "bindings");
    assert_members(&binding, &binding_body);
    let binding_id = text(&binding, "id").to_owned();
    steps.written.push((
        TRUST,
        &["bindings", "get"],
        strings(&["--tenant", &tenant_id, "--binding", &binding_id]),
        binding,
    ));

    let grant_body = json!({
        "name": "deploy", "actor_principal_id": workload_id, "target_service_id": service_id,
        "mode": "delegation", "scopes": ["read"], "default_scopes": ["read"],
        "resource_constraints": {}, "max_ttl": 300, "valid_until": null, "status": "enabled",
        "activation_state": "not_required", "allowed_binding_ids": [binding_id],
        "resource_server_ids": [audience],
    });
    let grant_file = steps.chain.body_file("grant.json", &grant_body);
    let grant_flags = [
        "--tenant",
        tenant_id.as_str(),
        "--body",
        grant_file.as_str(),
        "--acknowledge-widening",
    ];
    steps
        .gated(
            &["grants", "create"],
            &grant_flags,
            &tenant_id,
            [&trust_admin, &second_admin],
            "service_grant.create",
        )
        .await;
    let grant = Steps::only(&steps.trust, &["grants", "list"], &listed, "grants");
    assert_members(&grant, &grant_body);
    steps.written.push((
        TRUST,
        &["grants", "get"],
        strings(&["--tenant", &tenant_id, "--grant", text(&grant, "id")]),
        grant,
    ));

    // Each object's single read answers what its write answered.
    for (leaf, words, flags, answered) in &steps.written {
        let by = if *leaf == FIRST {
            &steps.first
        } else {
            &steps.trust
        };
        let mut flags: Vec<&str> = flags.iter().map(String::as_str).collect();
        flags.push("--json");
        let mut answered = answered.clone();
        // A tenant's read mirrors the policy row's toggle as it is now, and
        // the tenant was created before the toggle went on.
        if let Some(mirrored) = answered.get_mut("widening_second_approver") {
            assert_eq!(*mirrored, json!(false), "{words:?}");
            *mirrored = json!(true);
        }
        assert_eq!(object(&by.run(words, &flags), "ok"), answered, "{words:?}");
    }
    steps.chain.finish().await;
}
