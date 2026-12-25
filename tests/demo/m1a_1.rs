//! Demo journey M1a-1 (docs/proposals/demo-walkthroughs.md §1, M1a):
//! provision an empty installation with no SQL, over the wire. The viewer
//! sees a fresh database with no instance, the service's start, the first
//! `security_admin` bootstrapped on the deployment-local socket, then an
//! egress allowlist entry, a tenant, its `trust_admin`, an audience, a
//! workload, a service, a trust source, a binding and a grant, each created
//! by the built `skyoauth-operator` through the admin listener over mutual
//! TLS, with the service's own ID and revision, and read back with the
//! matching `remote ... get`, equal to what the write answered; then the
//! audit chain verified intact. One step shows a missing role refused: the
//! instance `security_admin`, which holds no `trust_admin` binding in the
//! tenant, creates the trust source and is `forbidden`, with nothing
//! written (A48's "missing roles deny"; `demo::m1a_6` shows the full set of
//! refusals). It maps to A48 (the workload chain), A32 and A64, partially:
//! `security::a48_chain` drives the same socket bootstrap and served writes
//! with the built operator, `security::a48_grants_tls` the served grant and
//! binding writes, and `security::a32_local` and `security::a32_binary` the
//! socket bootstrap; of A32 and A64 only the stored recovery key is shown (the
//! signed recovery is `demo::m1a_5`'s, the offline chain A64's own). It is a
//! walk-through, not evidence: these tests are not scenario tests, no name
//! in them matches `a\d\d_` and no stage lists them; A48's, A32's and A64's
//! own tests stay the proof.
//!
//! Against a fresh test database, served as the server serves it
//! ([`Installation`]), with `widening_second_approver` off. No `psql` and no
//! SQL by the viewer: every row comes from the binary's `bootstrap` and
//! `remote` commands, or from the service's start (the policy row). The
//! commands are shown shortened (without `--json`, their connection flags,
//! the read-backs' object flags and `--exact-destination`, which a note
//! gives), and the binary as `operator` (the redaction check refuses the text of a test database URL,
//! which may be the product's own name).
//!
//! 1. the empty database: no recovery state (bootstrap open), an empty
//!    audit chain, and rows only in the four tables the migrations fill;
//! 2. the service's start: the startup mirror
//!    (`persistence::registry::mirror::sync`, the library call the server
//!    makes), which writes the instance security policy and its
//!    `instance_id`, and the socket and the listener serving;
//! 3. `status` and `bootstrap` on the socket: the first `security_admin`,
//!    whose key is a committed TEST-ONLY client certificate's, and the
//!    committed TEST-ONLY recovery key (its public key; the seed is never
//!    shown);
//! 4. by the `security_admin`: the egress allowlist entry of the source's
//!    discovery document, the tenant, the tenant's `trust_admin` (`remote
//!    operators enroll`, then `remote operator-roles create`), the resource
//!    server and its assignment to the tenant;
//! 5. by the `trust_admin`: the workload principal, the service, the trust
//!    source (first tried by the `security_admin`, refused), the binding and
//!    the grant;
//! 6. the read-back: each object with its `remote ... get`, equal to the
//!    object its write answered;
//! 7. the audit chain (`registry::verify_audit_chain`, a captioned library
//!    call: no route serves or lists audit events, the served audit read
//!    being what M1a-7 waits for).
//!
//! The journey asserts every outcome as it goes, so it fails, whatever its
//! golden says, if the database is not empty at the start, if a command
//! does not apply, writes other values than requested or appends other
//! audit events than its own (action, actor, outcome, object and new
//! revision, read by the test with a read-only query), if a read-back differs, if the missing
//! role is not refused or the refusal writes anything ([`unchanged_line`],
//! `demo::helpers`), or if the chain is broken.
//!
//! The IDs are the service's, from `SequentialIds` given to the mirror, the
//! socket and the listener, and their clocks are fixed, so two runs give the
//! same transcript ([`two_runs_give_byte_identical_transcripts`]); the one
//! random value, the `instance_id` the start generates, is shown as `ID`,
//! and no time, path, address or tenant `secret_namespace` is shown. The golden test
//! ([`the_transcript_matches_its_golden`]) compares with
//! `tests/demo/golden/m1a/m1a-1.jsonl` (`runner::finish`).
//!
//! Not shown: the bootstrap's raw JSON lines (`demo::m1a_5` drives that
//! socket for recovery), a keyset (the trust source alone is shown), the
//! second-approver flow (`demo::m1a_4`) and an audit event list (no audit
//! read exists).

use serde_json::{Value, json};

use super::helpers::{PIPELINE_SUB, unchanged_line};
use super::m1a_1_installation::{
    Installation, SECURITY_ADMIN, TRUST_ADMIN, Written, assert_written, hex, line,
    security_admin_actor, shown, text,
};
use super::m1a_9::test_recovery_public_key;
use super::redaction::Secrets;
use super::runner::{self, Journey, Transcript, count};
use crate::security::ledger::{audit_head, ledger};
use crate::security::tls_fixture::{CLIENT_CA_2_REF, CLIENT_CA_REF};

/// The journey's ids and title (§6.1, §6.2).
pub(super) static JOURNEY: Journey = Journey {
    milestone: "M1a",
    id: "M1a-1",
    title: "Provision an empty installation with no SQL",
};

/// The stored `actor` of the start's event, the reserved system actor, and
/// of the bootstrap's, the deployment operator (IR-057, IR-058), as their
/// canonical JSON texts.
const SYSTEM_ACTOR: &str = r#"{"id":"system","type":"system"}"#;
const DEPLOYMENT_ACTOR: &str = r#"{"id":"deployment_operator","type":"operator"}"#;
/// The names the journey gives its objects.
const TENANT: &str = "example";
const SERVER_NAME: &str = "deploy";
const AUDIENCE: &str = "https://deploy.example";
const WORKLOAD: &str = "release-pipeline";
const SERVICE: &str = "deploy-api";
const BINDING: &str = "release-deploy";
const GRANT: &str = "release-to-deploy";
/// The trust source's issuer, discovery document and accepted audience.
const SOURCE: &str = "ci";
const ISSUER: &str = "https://ci.example";
const DISCOVERY: &str = "https://ci.example/.well-known/openid-configuration";
const SOURCE_AUDIENCE: &str = "https://api.example";
/// The tables the migrations alone fill (the migration ledger, the schema
/// row, the audit chain's head at sequence 0 and the audit sink's cursor),
/// byte-wise: every other table of a fresh database is empty.
const MIGRATION_ROWS: [&str; 4] = [
    "_sqlx_migrations",
    "audit_chain_head",
    "audit_sink_cursor",
    "schema_info",
];

/// Runs the journey on `installation` and returns its transcript. Panics on
/// any outcome the journey does not expect.
async fn journey(installation: &mut Installation) -> Transcript {
    let mut t = Transcript::new(&JOURNEY);
    let mut written: Vec<Written> = Vec::new();
    t.caption(
        "No SQL: the built operator CLI against the service's socket and admin listener, each object read back",
    );
    t.note(
        "operator: the built workstation CLI. Its commands are shown shortened, without --json and\n\
         their connection flags: --socket and --service-uid on the socket; --endpoint,\n\
         --server-name, --instance-id, --ca, --cert and --key on the admin listener (mutual TLS,\n\
         committed TEST-ONLY certificates). The read-backs also leave out the flags naming their\n\
         object, and a note above a command gives what else it leaves out\n\
         ID stands for an ID printed above\n\
         No audit read is served or listed yet (it blocks M1a-7): the chain is verified by a\n\
         library call",
    );

    // 1. The empty database.
    t.caption("An empty database: no instance, no operator, no tenant, an empty audit chain");
    t.command("registry::get_recovery_state(), registry::verify_audit_chain()");
    let empty = ledger(installation.pool()).await;
    let filled: Vec<&str> = empty
        .tables
        .iter()
        .filter(|(_, rows, _)| *rows > 0)
        .map(|(table, _, _)| table.as_str())
        .collect();
    assert!(
        filled == MIGRATION_ROWS,
        "rows before the journey: {filled:?}"
    );
    assert!(installation.recovery_state().await.is_none());
    assert!(empty.head == 0, "audit events before the journey");
    t.output(&[
        "recovery state: none (bootstrap open)".to_string(),
        format!(
            "{} tables; rows only in the {} the migrations fill: {}",
            empty.tables.len(),
            filled.len(),
            filled.join(", ")
        ),
        format!(
            "audit chain intact, last sequence {}: no event yet",
            count(empty.head)
        ),
    ]);

    // 2. The service's start.
    t.caption("The service starts: it writes its instance security policy, then serves");
    t.command("registry::mirror::sync(deployment), the call the server makes at start");
    let instance_id = installation.start().await;
    let policy_events = installation.events_after(0).await;
    assert_eq!(
        policy_events.len(),
        1,
        "the start's events: {policy_events:?}"
    );
    assert_eq!(
        (
            policy_events[0].action.as_str(),
            policy_events[0].actor.as_str(),
            policy_events[0].outcome.as_str()
        ),
        ("instance_security_policy.create", SYSTEM_ACTOR, "success")
    );
    let policy = installation.policy().await;
    assert_eq!(
        (
            policy.instance_id.as_str(),
            policy.widening_second_approver,
            policy.single_actor_mode,
            policy.revision
        ),
        (instance_id.as_str(), false, false, 1)
    );
    t.output(&[
        "instance_id: a new UUIDv7, random, so shown as ID below",
        "widening_second_approver: off: a widening write, acknowledged, applies at once",
    ]);

    // 3. Status and bootstrap on the socket.
    t.caption("On the socket: status, then the bootstrap of the first security_admin");
    t.command("operator status");
    let status = installation.local("status", &[]);
    assert!(
        status.contains(&format!("\ninstance_id: \"{instance_id}\"\n")),
        "{status}"
    );
    t.note("The members that are null, and the server's time, are left out");
    t.output(&shown(
        status
            .lines()
            .filter(|line| !line.ends_with(": null") && !line.starts_with("server_time: ")),
        &instance_id,
    ));

    let recovery_public_key = test_recovery_public_key();
    let key_file = installation.key_file(SECURITY_ADMIN);
    let recovery = hex(&recovery_public_key);
    t.note("The recovery key is the public key of the committed TEST-ONLY recovery.test-key.json");
    t.command(format!(
        "operator bootstrap --instance-id ID --credential-spki sec.der --trust-anchor {CLIENT_CA_REF} --recovery-key HEX"
    ));
    let mark = audit_head(installation.pool()).await;
    let printed = installation.local(
        "bootstrap",
        &[
            "--instance-id",
            &instance_id,
            "--credential-spki",
            &key_file,
            "--trust-anchor",
            CLIENT_CA_REF,
            "--recovery-key",
            &recovery,
        ],
    );
    let quoted = |name: &str| {
        printed
            .lines()
            .find_map(|line| line.strip_prefix(&format!("{name}: \"")))
            .and_then(|value| value.strip_suffix('"'))
            .unwrap_or_else(|| panic!("no {name}: {printed}"))
            .to_owned()
    };
    let (first, first_credential, first_binding) = (
        quoted("admin_id"),
        quoted("credential_id"),
        quoted("binding_id"),
    );
    let recovery_state = installation
        .recovery_state()
        .await
        .expect("a recovery state after the bootstrap");
    assert!(
        recovery_state.instance_id == instance_id
            && recovery_state.bootstrap_closed
            && recovery_state.recovery_public_key == recovery_public_key
            && recovery_state.recovery_key_epoch == 1,
        "the recovery state was not written as requested"
    );
    let bootstrap_events = installation.events_after(mark).await;
    assert_eq!(
        bootstrap_events.len(),
        1,
        "the bootstrap's events: {bootstrap_events:?}"
    );
    assert_eq!(
        (
            bootstrap_events[0].action.as_str(),
            bootstrap_events[0].actor.as_str(),
            bootstrap_events[0].outcome.as_str()
        ),
        ("recovery_state.create", DEPLOYMENT_ACTOR, "success")
    );
    t.output(&shown(printed.lines(), &instance_id));

    // The admin listener's writes, each with its events.
    let sec = security_admin_actor(&first);
    let discovery_flags = [
        "--purpose",
        "oidc_discovery",
        "--exact-destination",
        DISCOVERY,
        "--status",
        "enabled",
        "--acknowledge-widening",
    ];

    // 4. The security_admin's writes.
    t.caption("The egress allowlist: the source's discovery document, by the security_admin");
    t.note(format!("--exact-destination {DISCOVERY}"));
    t.command(
        "operator remote egress-allowlist create --purpose oidc_discovery --status enabled --acknowledge-widening",
    );
    let entry = installation
        .created(
            SECURITY_ADMIN,
            ["egress-allowlist", "create"],
            &discovery_flags,
            &sec,
            &[("egress_allowlist_entry.create", "success_widening")],
        )
        .await;
    assert_written(
        "the egress entry",
        &entry,
        &json!({"purpose": "oidc_discovery", "exact_destination": DISCOVERY, "status": "enabled"}),
    );
    t.output(&[line("egress entry", &entry, &["purpose", "status"])]);
    written.push(Written {
        what: "egress entry",
        leaf: SECURITY_ADMIN,
        words: ["egress-allowlist", "get"],
        flags: vec!["--entry".into(), text(&entry, "id").into()],
        object: entry,
    });

    t.caption("A tenant, by the security_admin: the service chooses its ID and secret_namespace");
    t.command(format!(
        "operator remote tenants create --name {TENANT} --status enabled"
    ));
    let tenant = installation
        .created(
            SECURITY_ADMIN,
            ["tenants", "create"],
            &["--name", TENANT, "--status", "enabled"],
            &sec,
            &[("tenant.create", "success")],
        )
        .await;
    assert_written(
        "the tenant",
        &tenant,
        &json!({"name": TENANT, "status": "enabled"}),
    );
    let tenant_id = text(&tenant, "id").to_owned();
    t.output(&[line("tenant", &tenant, &["name", "status"])]);
    written.push(Written {
        what: "tenant",
        leaf: SECURITY_ADMIN,
        words: ["tenants", "get"],
        flags: vec!["--tenant".into(), tenant_id.clone()],
        object: tenant,
    });

    t.caption("The tenant's trust_admin: enrolled with its certificate's key, then bound its role");
    t.command(format!(
        "operator remote operators enroll --public-key key.der --trust-anchor-ref {CLIENT_CA_2_REF} --acknowledge-widening"
    ));
    let trust_key_file = installation.key_file(TRUST_ADMIN);
    let enrolled = installation
        .created(
            SECURITY_ADMIN,
            ["operators", "enroll"],
            &[
                "--public-key",
                &trust_key_file,
                "--trust-anchor-ref",
                CLIENT_CA_2_REF,
                "--acknowledge-widening",
            ],
            &sec,
            &[
                ("admin_identity.create", "success_widening"),
                ("admin_credential.create", "success_widening"),
            ],
        )
        .await;
    let operator = enrolled["operator"].clone();
    let credential = enrolled["credential"].clone();
    let trust_admin = text(&operator, "id").to_owned();
    assert_eq!(text(&operator, "status"), "enabled");
    assert_eq!(
        (
            text(&credential, "admin_id"),
            text(&credential, "public_identity"),
            text(&credential, "trust_anchor_ref"),
            text(&credential, "status"),
            &credential["revoked_at"]
        ),
        (
            trust_admin.as_str(),
            installation.identity(TRUST_ADMIN).as_str(),
            CLIENT_CA_2_REF,
            "enabled",
            &Value::Null
        ),
        "the credential: {credential}"
    );
    t.output(&[
        format!("trust_admin: {trust_admin}, status: enabled"),
        format!(
            "  credential {}: its key, {CLIENT_CA_2_REF}, enabled, not revoked",
            text(&credential, "id")
        ),
    ]);
    let credential_id = text(&credential, "id").to_owned();
    written.push(Written {
        what: "trust_admin",
        leaf: SECURITY_ADMIN,
        words: ["operators", "get"],
        flags: vec!["--operator".into(), trust_admin.clone()],
        object: operator,
    });
    written.push(Written {
        what: "trust_admin's credential",
        leaf: SECURITY_ADMIN,
        words: ["credentials", "get"],
        flags: vec![
            "--operator".into(),
            trust_admin.clone(),
            "--credential".into(),
            credential_id,
        ],
        object: credential,
    });

    t.command(
        "operator remote operator-roles create --operator ID --role trust_admin --tenant ID --acknowledge-widening",
    );
    let binding = installation
        .created(
            SECURITY_ADMIN,
            ["operator-roles", "create"],
            &[
                "--operator",
                &trust_admin,
                "--role",
                "trust_admin",
                "--tenant",
                &tenant_id,
                "--acknowledge-widening",
            ],
            &sec,
            &[("admin_role_binding.create", "success_widening")],
        )
        .await;
    assert_written(
        "the role binding",
        &binding,
        &json!({"admin_id": trust_admin, "role": "trust_admin", "tenant_id": tenant_id,
                "status": "enabled"}),
    );
    t.output(&[line("role binding", &binding, &["role", "status"])]);
    written.push(Written {
        what: "trust_admin's role binding",
        leaf: SECURITY_ADMIN,
        words: ["operator-roles", "get"],
        flags: vec!["--binding".into(), text(&binding, "id").into()],
        object: binding,
    });

    t.caption(
        "An audience: a resource server and its assignment to the tenant, by the security_admin",
    );
    let server_body = json!({
        "audience": AUDIENCE, "name": SERVER_NAME, "allowed_profiles": ["wif"],
        "scopes": ["read"], "constraint_versions": [], "status": "enabled",
    });
    t.note(format!(
        "server.json: name {SERVER_NAME}, audience {AUDIENCE}, profiles wif, scopes read"
    ));
    t.command("operator remote resource-servers create --body server.json");
    let server_file = installation.body_file("server.json", &server_body);
    let server = installation
        .created(
            SECURITY_ADMIN,
            ["resource-servers", "create"],
            &["--body", &server_file],
            &sec,
            &[("resource_server.create", "success")],
        )
        .await;
    assert_written("the resource server", &server, &server_body);
    let audience = text(&server, "id").to_owned();
    t.output(&[line("resource server", &server, &["audience", "status"])]);
    written.push(Written {
        what: "resource server",
        leaf: SECURITY_ADMIN,
        words: ["resource-servers", "get"],
        flags: vec!["--resource-server".into(), audience.clone()],
        object: server,
    });

    let assignment_body = json!({
        "tenant_id": tenant_id, "allowed_profiles": ["wif"], "allowed_scopes": ["read"],
        "constraint_versions": [], "status": "enabled",
    });
    t.note("assignment.json: the tenant, profiles wif, scopes read");
    t.command(
        "operator remote tenant-assignments create --resource-server ID --body assignment.json",
    );
    let assignment_file = installation.body_file("assignment.json", &assignment_body);
    let assignment = installation
        .created(
            SECURITY_ADMIN,
            ["tenant-assignments", "create"],
            &["--resource-server", &audience, "--body", &assignment_file],
            &sec,
            &[("audience_tenant_assignment.create", "success")],
        )
        .await;
    assert_written("the assignment", &assignment, &assignment_body);
    assert_eq!(text(&assignment, "resource_server_id"), audience);
    t.output(&[line("assignment", &assignment, &["status"])]);
    written.push(Written {
        what: "assignment",
        leaf: SECURITY_ADMIN,
        words: ["tenant-assignments", "get"],
        flags: vec![
            "--resource-server".into(),
            audience.clone(),
            "--assignment".into(),
            text(&assignment, "id").into(),
        ],
        object: assignment,
    });

    // 5. The trust_admin's writes.
    let trust = security_admin_actor(&trust_admin);
    t.caption("The tenant's trust_admin: a workload, and a service on the audience");
    t.command(format!(
        "operator remote principals create --tenant ID --name {WORKLOAD} --status enabled"
    ));
    let workload = installation
        .created(
            TRUST_ADMIN,
            ["principals", "create"],
            &[
                "--tenant", &tenant_id, "--name", WORKLOAD, "--status", "enabled",
            ],
            &trust,
            &[("principal.create", "success")],
        )
        .await;
    assert_written(
        "the workload",
        &workload,
        &json!({"tenant_id": tenant_id, "name": WORKLOAD, "kind": "workload", "status": "enabled"}),
    );
    let workload_id = text(&workload, "id").to_owned();
    t.output(&[line("workload principal", &workload, &["name", "kind"])]);
    written.push(Written {
        what: "workload principal",
        leaf: TRUST_ADMIN,
        words: ["principals", "get"],
        flags: vec![
            "--tenant".into(),
            tenant_id.clone(),
            "--principal".into(),
            workload_id.clone(),
        ],
        object: workload,
    });

    let service_body = json!({
        "name": SERVICE, "max_scopes": ["read"], "max_resource_constraints": {},
        "resource_server_ids": [audience], "status": "enabled",
    });
    t.note(format!(
        "service.json: name {SERVICE}, scopes read, the resource server"
    ));
    t.command("operator remote services create --tenant ID --body service.json");
    let service_file = installation.body_file("service.json", &service_body);
    let service = installation
        .created(
            TRUST_ADMIN,
            ["services", "create"],
            &["--tenant", &tenant_id, "--body", &service_file],
            &trust,
            &[
                ("principal.create", "success"),
                ("service_identity.create", "success"),
            ],
        )
        .await;
    assert_written("the service", &service, &service_body);
    let service_id = text(&service, "id").to_owned();
    t.output(&[
        line(
            "service principal and identity (one ID)",
            &service,
            &["name"],
        ),
        format!("  audience: {audience}"),
    ]);
    written.push(Written {
        what: "service identity",
        leaf: TRUST_ADMIN,
        words: ["services", "get"],
        flags: vec![
            "--tenant".into(),
            tenant_id.clone(),
            "--service".into(),
            service_id.clone(),
        ],
        object: service,
    });

    t.caption("A trust source: the security_admin holds no trust_admin binding in the tenant, so is refused");
    t.note(
        "A missing role (A48: missing roles deny); roles do not inherit\n\
         demo::m1a_6 shows the full set of refusals",
    );
    let source_body = json!({
        "name": SOURCE, "kind": "oidc_discovery", "exact_issuer": ISSUER,
        "discovery_url": DISCOVERY, "jwks_keyset_id": null, "token_review_endpoint": null,
        "ca_bundle_ref": null, "ca_fingerprint": null, "reviewer_credential_ref": null,
        "review_timeout_ms": null, "audiences": [SOURCE_AUDIENCE], "algorithms": ["RS256"],
        "proof_bounds": {"max_ttl_s": 600}, "assertion_profile": "on_demand_jwt",
        "stale_revocation_acknowledged": null, "replay_mode": "single_use",
        "status": "enabled",
    });
    let source_command = "operator remote trust-sources create --tenant ID --body source.json --acknowledge-widening";
    let source_file = installation.body_file("source.json", &source_body);
    let source_flags = [
        "--tenant",
        tenant_id.as_str(),
        "--body",
        source_file.as_str(),
        "--acknowledge-widening",
    ];
    let before = ledger(installation.pool()).await;
    t.note(format!(
        "source.json: {SOURCE}, oidc_discovery, on_demand_jwt, issuer {ISSUER}"
    ));
    t.command(source_command);
    let refusal = installation.refused(
        SECURITY_ADMIN,
        ["trust-sources", "create"],
        &source_flags,
        "forbidden",
    );
    // The binary's own name is cut to the `operator` the commands use.
    let mut lines: Vec<String> = refusal
        .lines()
        .map(|line| {
            line.strip_prefix("skyoauth-")
                .unwrap_or_else(|| panic!("a line not of the binary: {line}"))
                .to_owned()
        })
        .collect();
    lines.push(
        unchanged_line(
            installation.pool(),
            "the source by the security_admin",
            &before,
        )
        .await,
    );
    t.output(&lines);

    t.caption("The same source by the tenant's trust_admin: applied");
    t.command(source_command);
    let source = installation
        .created(
            TRUST_ADMIN,
            ["trust-sources", "create"],
            &source_flags,
            &trust,
            &[("trust_source.create", "success_widening")],
        )
        .await;
    assert_written("the source", &source, &source_body);
    let source_id = text(&source, "id").to_owned();
    t.output(&[
        line("trust source", &source, &["name", "kind"]),
        format!(
            "  assertion_profile: {}",
            text(&source, "assertion_profile")
        ),
    ]);
    written.push(Written {
        what: "trust source",
        leaf: TRUST_ADMIN,
        words: ["trust-sources", "get"],
        flags: vec![
            "--tenant".into(),
            tenant_id.clone(),
            "--source".into(),
            source_id.clone(),
        ],
        object: source,
    });

    t.caption("A binding of the workload on the source, then a delegation grant to the service");
    let binding_body = json!({
        "name": BINDING, "trust_source_id": source_id, "profile": "generic_production",
        "claim_match_policy": {"sub": PIPELINE_SUB}, "workload_principal_id": workload_id,
        "status": "enabled",
    });
    t.note(format!(
        "binding.json: {BINDING}, {WORKLOAD} on {SOURCE}, sub {PIPELINE_SUB}"
    ));
    t.command(
        "operator remote bindings create --tenant ID --body binding.json --acknowledge-widening",
    );
    let binding_file = installation.body_file("binding.json", &binding_body);
    let binding = installation
        .created(
            TRUST_ADMIN,
            ["bindings", "create"],
            &[
                "--tenant",
                &tenant_id,
                "--body",
                &binding_file,
                "--acknowledge-widening",
            ],
            &trust,
            &[("principal_binding.create", "success_widening")],
        )
        .await;
    assert_written("the binding", &binding, &binding_body);
    let binding_id = text(&binding, "id").to_owned();
    t.output(&[line("binding", &binding, &["name", "profile"])]);
    written.push(Written {
        what: "binding",
        leaf: TRUST_ADMIN,
        words: ["bindings", "get"],
        flags: vec![
            "--tenant".into(),
            tenant_id.clone(),
            "--binding".into(),
            binding_id.clone(),
        ],
        object: binding,
    });

    let grant_body = json!({
        "name": GRANT, "actor_principal_id": workload_id, "target_service_id": service_id,
        "mode": "delegation", "scopes": ["read"], "default_scopes": ["read"],
        "resource_constraints": {}, "max_ttl": 300, "valid_until": null, "status": "enabled",
        "activation_state": "not_required", "allowed_binding_ids": [binding_id],
        "resource_server_ids": [audience],
    });
    t.note(format!(
        "grant.json: {GRANT}, delegation, {WORKLOAD} to {SERVICE}, scope read, the binding, the audience"
    ));
    t.command("operator remote grants create --tenant ID --body grant.json --acknowledge-widening");
    let grant_file = installation.body_file("grant.json", &grant_body);
    let grant = installation
        .created(
            TRUST_ADMIN,
            ["grants", "create"],
            &[
                "--tenant",
                &tenant_id,
                "--body",
                &grant_file,
                "--acknowledge-widening",
            ],
            &trust,
            &[("service_grant.create", "success_widening")],
        )
        .await;
    assert_written("the grant", &grant, &grant_body);
    t.output(&[
        line("grant", &grant, &["name", "mode"]),
        format!("  actor {WORKLOAD}, target {SERVICE}, scope read"),
        format!("  binding {binding_id}, audience {audience}"),
    ]);
    written.push(Written {
        what: "grant",
        leaf: TRUST_ADMIN,
        words: ["grants", "get"],
        flags: vec![
            "--tenant".into(),
            tenant_id.clone(),
            "--grant".into(),
            text(&grant, "id").into(),
        ],
        object: grant,
    });

    // 6. The read-back.
    t.caption("Read back: each object with its remote get, equal to what its write answered");
    let before = ledger(installation.pool()).await;
    // The bootstrap's three rows have no write answer: its printed IDs.
    t.command(
        "operator remote operators get, credentials get, operator-roles get (the security_admin)",
    );
    let mut lines = Vec::new();
    let read = installation.read(
        SECURITY_ADMIN,
        ["operators", "get"],
        &["--operator", &first],
    );
    assert_eq!(
        (text(&read, "id"), text(&read, "status")),
        (first.as_str(), "enabled")
    );
    lines.push(format!("operators get: security_admin {first}, enabled"));
    let read = installation.read(
        SECURITY_ADMIN,
        ["credentials", "get"],
        &["--operator", &first, "--credential", &first_credential],
    );
    assert_eq!(
        (
            text(&read, "admin_id"),
            text(&read, "public_identity"),
            text(&read, "trust_anchor_ref"),
            text(&read, "status"),
            &read["revoked_at"]
        ),
        (
            first.as_str(),
            installation.identity(SECURITY_ADMIN).as_str(),
            CLIENT_CA_REF,
            "enabled",
            &Value::Null
        ),
        "the security_admin's credential: {read}"
    );
    lines.push(format!(
        "credentials get: {first_credential}, its key, {CLIENT_CA_REF}, not revoked"
    ));
    let read = installation.read(
        SECURITY_ADMIN,
        ["operator-roles", "get"],
        &["--binding", &first_binding],
    );
    assert_written(
        "the security_admin's binding",
        &read,
        &json!({"admin_id": first, "role": "security_admin", "tenant_id": null,
                "status": "enabled"}),
    );
    lines.push(format!(
        "operator-roles get: {first_binding}, security_admin of the instance, revision 1"
    ));
    t.output(&lines);

    for Written {
        what,
        leaf,
        words,
        flags,
        object,
    } in written
    {
        let flags: Vec<&str> = flags.iter().map(String::as_str).collect();
        let read = installation.read(leaf, words, &flags);
        assert_eq!(read, object, "the {what} read back");
        t.command(format!("operator remote {} get", words[0]));
        t.output(&[format!("{what} {}: as written", text(&object, "id"))]);
    }
    // The service create's other row, its principal, one ID with the
    // identity.
    let principal = installation.read(
        TRUST_ADMIN,
        ["principals", "get"],
        &["--tenant", &tenant_id, "--principal", &service_id],
    );
    assert_written(
        "the service principal",
        &principal,
        &json!({"id": service_id, "tenant_id": tenant_id, "name": SERVICE, "kind": "service",
                "status": "enabled"}),
    );
    t.command("operator remote principals get");
    t.output(&[line(
        "service principal",
        &principal,
        &["name", "kind", "status"],
    )]);
    assert_eq!(installation.policy().await, policy, "the policy");
    unchanged_line(installation.pool(), "the reads", &before).await;

    // 7. The audit chain.
    t.caption("The audit chain, verified at library level: intact, each write's events in it");
    t.note(
        "Library level only: no route serves or lists audit events yet (the served audit read \
         blocks M1a-7)",
    );
    t.command("registry::verify_audit_chain() (the shared ledger helper)");
    let last = audit_head(installation.pool()).await;
    let asserted = installation.asserted_events();
    assert_eq!(
        last, asserted,
        "an event no step asserted: {asserted} of {last}"
    );
    t.output(&[
        format!("audit chain intact, last sequence {}", count(last)),
        "  the start's, the bootstrap's and one per object written, two for the enrollment and"
            .into(),
        "  two for the service; none for the refusal or the reads".into(),
    ]);
    t.caption("Provisioned with no SQL, over the wire: each object reads back as written, the chain intact");
    t
}

/// The journey on a fresh test database, with the secrets of that run.
async fn run() -> (Transcript, Secrets) {
    let mut installation = Installation::new().await;
    let transcript = journey(&mut installation).await;
    let secrets = installation.finish().await;
    (transcript, secrets)
}

/// The journey's transcript passes the format and redaction checks, is
/// written to `SKYOAUTH_DEMO_OUT` when that is set, and equals the
/// committed golden `tests/demo/golden/m1a/m1a-1.jsonl` (or is written as
/// it with `SKYOAUTH_DEMO_BLESS=1`).
#[tokio::test(flavor = "multi_thread")]
async fn the_transcript_matches_its_golden() {
    let (transcript, secrets) = run().await;
    runner::finish(&transcript, &secrets);
}

/// Two runs on two fresh databases give byte-identical transcripts (§6.6).
#[tokio::test(flavor = "multi_thread")]
async fn two_runs_give_byte_identical_transcripts() {
    let (first, first_secrets) = run().await;
    let (second, second_secrets) = run().await;
    runner::assert_identical(&first, &second, &[&first_secrets, &second_secrets]);
}
