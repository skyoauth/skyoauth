//! Demo journey M1a-2 (docs/proposals/demo-walkthroughs.md §1, M1a): two
//! tenants, the same labels, crossed references, over the wire. The viewer
//! sees two tenants give their objects the same names and each object get
//! its own generated ID; each write by one tenant's `trust_admin` that names
//! the other tenant's object refused with the very bytes the same write
//! gives for an ID never written, so the refusal tells nothing about the
//! other tenant; and tenant B unable to write on or grant tenant A's
//! audience, while tenant A writes and grants on it. It maps to A49, A29 and
//! A43 (the write side; the exchange side is M2), as `security::a49`,
//! `security::a29` and `security::a43` test them. It is a walk-through, not
//! evidence: these tests are not scenario tests, no name in them matches
//! `a\d\d_` and no stage lists them; A29's, A43's and A49's own tests stay
//! the proof. A refusal over the wire is one of the codes `forbidden`,
//! `not_found` and `conflict` and names no rule, so the journey does not
//! show which rule refused: `security::a29` asserts each constraint by name.
//!
//! Against a fresh test database, served as the server serves it
//! ([`Installation`]), with `widening_second_approver` off. Every row comes
//! from the built `skyoauth-operator` (its `bootstrap` and `remote`
//! commands) or from the service's start; no `psql`, no SQL and no registry
//! writer. The commands are shown shortened and the binary as `operator`,
//! as in `demo::m1a_1`.
//!
//! 1. the setup: the start, the bootstrapped `security_admin`, the egress
//!    allowlist entry of the sources' discovery document, two tenants and
//!    each tenant's `trust_admin`;
//! 2. two audiences: two resource servers both named `api`, each assigned
//!    to one tenant only (an audience is unique in the instance, so each
//!    tenant's is its own);
//! 3. the same names in both tenants, each written by its own tenant's
//!    `trust_admin`: a workload `release-pipeline`, a service `deploy-api`
//!    on its tenant's audience, a source `ci`, a binding `release-deploy`
//!    and a grant `release-to-deploy`; ten objects, ten distinct generated
//!    IDs, none holding a name;
//! 4. to 9. the reads and refusals of [`super::m1a_2_denials`], and tenant
//!    A's control writes on its own audience.
//!
//! The journey asserts every outcome as it goes, so it fails, whatever its
//! golden says, if a write does not apply, writes other values than
//! requested or appends other audit events than its own, if two objects
//! share an ID or an ID holds a name, or as [`super::m1a_2_denials`] says.
//!
//! The IDs are the service's, from `SequentialIds` given to the mirror, the
//! socket and the listener, and their clocks are fixed, so two runs give the
//! same transcript ([`two_runs_give_byte_identical_transcripts`]); the one
//! random value, the `instance_id` the start generates, is shown as `ID`,
//! and no time, path, address or tenant `secret_namespace` is shown. The
//! golden test ([`the_transcript_matches_its_golden`]) compares with
//! `tests/demo/golden/m1a/m1a-2.jsonl` (`runner::finish`).
//!
//! Not shown: the exchange side (M2: a proof from one tenant's source with
//! the other tenant's grant, a name in place of a generated ID at
//! exchange); export and reapply (A49, not built); the `0005` guards of
//! `administrative_operation` (A29: an approve, an audit event or a
//! revocation naming another tenant's operation), which only the
//! registry's test-support operation insert reaches, the second-approver
//! flow refusing another tenant's operation as not found first.

use std::collections::BTreeSet;

use serde_json::{Value, json};
use skyoauth_scenarios::pg::TestDb;
use sqlx::Acquire;

use super::helpers::{PIPELINE_SUB, usable};
use super::installation::{
    Installation, SECURITY_ADMIN, TRUST_ADMIN, assert_written, hex, security_admin_actor, text,
};
use super::m1a_2_denials;
use super::m1a_9::test_recovery_public_key;
use super::redaction::Secrets;
use super::runner::{self, Journey, Transcript, count};
use crate::security::ledger::{audit_head, ledger};
use crate::security::tls_fixture::{CLIENT_CA_2_REF, CLIENT_CA_REF};

/// The journey's ids and title (§6.1, §6.2).
pub(super) static JOURNEY: Journey = Journey {
    milestone: "M1a",
    id: "M1a-2",
    title: "Two tenants, the same labels, crossed references",
};

/// The TLS fixture leaf of tenant B's `trust_admin`, under `client_ca`
/// (tenant A's is [`TRUST_ADMIN`], under `client_ca_2`).
const TRUST_ADMIN_B: &str = "client_p256";
/// The names both tenants give their objects.
pub(super) const WORKLOAD: &str = "release-pipeline";
pub(super) const SERVICE: &str = "deploy-api";
pub(super) const BINDING: &str = "release-deploy";
pub(super) const GRANT: &str = "release-to-deploy";
const SOURCE: &str = "ci";
/// The name both resource servers share.
pub(super) const SERVER_NAME: &str = "api";
/// The sources' issuer, discovery document and accepted audience.
const ISSUER: &str = "https://ci.example";
const DISCOVERY: &str = "https://ci.example/.well-known/openid-configuration";
const SOURCE_AUDIENCE: &str = "https://api.example";

/// One tenant as the journey built it: its ID, its `trust_admin`, its
/// audience (the resource server assigned to it alone) and its objects,
/// which the other tenant's have the names of.
pub(super) struct Side {
    /// `A` or `B`, as the captions name it.
    pub(super) label: &'static str,
    pub(super) id: String,
    /// The `trust_admin`'s TLS leaf and its audit `actor`.
    pub(super) leaf: &'static str,
    actor: String,
    pub(super) audience_url: &'static str,
    pub(super) audience: String,
    /// The objects as their writes answered them: the workload principal,
    /// the service identity, the source, the binding and the grant.
    pub(super) objects: Vec<Value>,
}

impl Side {
    fn id_of(&self, at: usize) -> &str {
        text(&self.objects[at], "id")
    }

    pub(super) fn workload(&self) -> &str {
        self.id_of(0)
    }

    pub(super) fn service(&self) -> &str {
        self.id_of(1)
    }

    pub(super) fn source(&self) -> &str {
        self.id_of(2)
    }

    pub(super) fn binding(&self) -> &str {
        self.id_of(3)
    }

    pub(super) fn grant(&self) -> &str {
        self.id_of(4)
    }

    /// The `trust_admin`'s write `words` with `flags`, applied, with exactly
    /// `events`.
    pub(super) async fn created<const N: usize>(
        &self,
        installation: &mut Installation,
        words: [&str; N],
        flags: &[&str],
        events: &[(&str, &str)],
    ) -> Value {
        installation
            .created(self.leaf, words, flags, &self.actor, events)
            .await
    }
}

/// The body of a service create.
pub(super) fn service_body(name: &str, audience: &str) -> Value {
    json!({
        "name": name, "max_scopes": ["read"], "max_resource_constraints": {},
        "resource_server_ids": [audience], "status": "enabled",
    })
}

/// The body of a binding create: the pipeline's `sub`.
pub(super) fn binding_body(name: &str, source: &str, workload: &str) -> Value {
    json!({
        "name": name, "trust_source_id": source, "profile": "generic_production",
        "claim_match_policy": {"sub": PIPELINE_SUB}, "workload_principal_id": workload,
        "status": "enabled",
    })
}

/// The body of a grant create of `actor`, a delegation to `target` or, with
/// none, direct.
pub(super) fn grant_body(
    name: &str,
    actor: &str,
    target: Option<&str>,
    binding: &str,
    audience: &str,
) -> Value {
    json!({
        "name": name, "actor_principal_id": actor, "target_service_id": target,
        "mode": if target.is_some() { "delegation" } else { "direct" }, "scopes": ["read"],
        "default_scopes": ["read"], "resource_constraints": {}, "max_ttl": 300,
        "valid_until": null, "status": "enabled", "activation_state": "not_required",
        "allowed_binding_ids": [binding], "resource_server_ids": [audience],
    })
}

/// The setup, the audiences and the same names in both tenants: the two
/// sides.
async fn provision(installation: &mut Installation, t: &mut Transcript) -> [Side; 2] {
    t.caption(
        "Setup: the service starts, the first security_admin, then two tenants and their trust_admins",
    );
    t.command("registry::mirror::sync(deployment), the call the server makes at start");
    let instance_id = installation.start().await;
    let policy = installation.policy().await;
    assert!(!policy.widening_second_approver && !policy.single_actor_mode);
    t.output(&[
        "instance_id: a new UUIDv7, random, so shown as ID",
        "widening_second_approver: off: a widening write, acknowledged, applies at once",
    ]);

    let recovery_public_key = test_recovery_public_key();
    let key_file = installation.key_file(SECURITY_ADMIN);
    t.note("The recovery key is the public key of the committed TEST-ONLY recovery.test-key.json");
    t.command(format!(
        "operator bootstrap --instance-id ID --credential-spki sec.der --trust-anchor {CLIENT_CA_REF} --recovery-key HEX"
    ));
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
            &hex(&recovery_public_key),
        ],
    );
    let first = printed
        .lines()
        .find_map(|line| line.strip_prefix("admin_id: \""))
        .and_then(|value| value.strip_suffix('"'))
        .unwrap_or_else(|| panic!("no admin_id: {printed}"))
        .to_owned();
    let head = audit_head(installation.pool()).await;
    assert_eq!(head, installation.asserted_events());
    t.output(&[
        format!("security_admin: {first}"),
        format!("audit chain intact, last sequence {}", count(head)),
    ]);
    let sec = security_admin_actor(&first);

    t.note(format!("--exact-destination {DISCOVERY}"));
    t.command(
        "operator remote egress-allowlist create --purpose oidc_discovery --status enabled --acknowledge-widening",
    );
    let entry = installation
        .created(
            SECURITY_ADMIN,
            ["egress-allowlist", "create"],
            &[
                "--purpose",
                "oidc_discovery",
                "--exact-destination",
                DISCOVERY,
                "--status",
                "enabled",
                "--acknowledge-widening",
            ],
            &sec,
            &[("egress_allowlist_entry.create", "success_widening")],
        )
        .await;
    t.output(&[format!("egress entry: {}, enabled", text(&entry, "id"))]);

    t.command("operator remote tenants create --name example-a --status enabled, then example-b");
    let mut tenants = Vec::new();
    for name in ["example-a", "example-b"] {
        let tenant = installation
            .created(
                SECURITY_ADMIN,
                ["tenants", "create"],
                &["--name", name, "--status", "enabled"],
                &sec,
                &[("tenant.create", "success")],
            )
            .await;
        assert_written(name, &tenant, &json!({"name": name, "status": "enabled"}));
        tenants.push(text(&tenant, "id").to_owned());
    }
    t.output(&[
        format!("tenant A: {}", tenants[0]),
        format!("tenant B: {}", tenants[1]),
    ]);

    t.note(format!(
        "Each trust_admin's certificate key: A's under {CLIENT_CA_2_REF}, B's under {CLIENT_CA_REF}\n\
         Also enroll --public-key key.der --trust-anchor-ref, operator-roles create --operator ID,\n\
         and --acknowledge-widening on both"
    ));
    t.command("operator remote operators enroll, then operator-roles create --role trust_admin --tenant ID (A, B)");
    let mut sides = Vec::new();
    let mut lines = Vec::new();
    for (tenant, (label, leaf, anchor, audience_url)) in tenants.into_iter().zip([
        ("A", TRUST_ADMIN, CLIENT_CA_2_REF, "https://a.api.example"),
        ("B", TRUST_ADMIN_B, CLIENT_CA_REF, "https://b.api.example"),
    ]) {
        let key_file = installation.key_file(leaf);
        let enrolled = installation
            .created(
                SECURITY_ADMIN,
                ["operators", "enroll"],
                &[
                    "--public-key",
                    &key_file,
                    "--trust-anchor-ref",
                    anchor,
                    "--acknowledge-widening",
                ],
                &sec,
                &[
                    ("admin_identity.create", "success_widening"),
                    ("admin_credential.create", "success_widening"),
                ],
            )
            .await;
        let admin = text(&enrolled["operator"], "id").to_owned();
        assert_eq!(
            text(&enrolled["credential"], "public_identity"),
            installation.identity(leaf)
        );
        let binding = installation
            .created(
                SECURITY_ADMIN,
                ["operator-roles", "create"],
                &[
                    "--operator",
                    &admin,
                    "--role",
                    "trust_admin",
                    "--tenant",
                    &tenant,
                    "--acknowledge-widening",
                ],
                &sec,
                &[("admin_role_binding.create", "success_widening")],
            )
            .await;
        assert_written(
            "the role binding",
            &binding,
            &json!({"admin_id": admin, "role": "trust_admin", "tenant_id": tenant,
                    "status": "enabled"}),
        );
        lines.push(format!("trust_admin of tenant {label}: {admin}"));
        sides.push(Side {
            label,
            id: tenant,
            leaf,
            actor: security_admin_actor(&admin),
            audience_url,
            audience: String::new(),
            objects: Vec::new(),
        });
    }
    t.output(&lines);

    // Two audiences, one per tenant.
    t.caption(
        "Two audiences, by the security_admin: both named \"api\", each assigned to one tenant",
    );
    t.note(format!(
        "server.json: name {SERVER_NAME}, audience https://a.api.example (then b), profiles wif, scopes read"
    ));
    t.command("operator remote resource-servers create --body server.json (A's, B's)");
    let mut lines = Vec::new();
    for side in &mut sides {
        let body = json!({
            "audience": side.audience_url, "name": SERVER_NAME, "allowed_profiles": ["wif"],
            "scopes": ["read"], "constraint_versions": [], "status": "enabled",
        });
        let file = installation.body_file("server.json", &body);
        let server = installation
            .created(
                SECURITY_ADMIN,
                ["resource-servers", "create"],
                &["--body", &file],
                &sec,
                &[("resource_server.create", "success")],
            )
            .await;
        assert_written("the resource server", &server, &body);
        side.audience = text(&server, "id").to_owned();
        lines.push(format!(
            "tenant {}'s audience: {}, name {SERVER_NAME}, {}",
            side.label, side.audience, side.audience_url
        ));
    }
    assert!(sides[0].audience != sides[1].audience);
    lines.push(
        "one name, two IDs; an audience is unique in the instance, so each tenant's is its own"
            .into(),
    );
    t.output(&lines);

    t.command("operator remote tenant-assignments create --resource-server ID --body assignment.json (A's, B's)");
    let mut lines = Vec::new();
    for side in &sides {
        let body = json!({
            "tenant_id": side.id, "allowed_profiles": ["wif"], "allowed_scopes": ["read"],
            "constraint_versions": [], "status": "enabled",
        });
        let file = installation.body_file("assignment.json", &body);
        let assignment = installation
            .created(
                SECURITY_ADMIN,
                ["tenant-assignments", "create"],
                &["--resource-server", &side.audience, "--body", &file],
                &sec,
                &[("audience_tenant_assignment.create", "success")],
            )
            .await;
        assert_written("the assignment", &assignment, &body);
        lines.push(format!(
            "tenant {}: assignment {} of {} only",
            side.label,
            text(&assignment, "id"),
            side.audience
        ));
    }
    t.output(&lines);

    same_names(installation, t, &mut sides).await;
    sides.try_into().unwrap_or_else(|_| panic!("two tenants"))
}

/// The same names in both tenants, each written by its own `trust_admin`.
async fn same_names(installation: &mut Installation, t: &mut Transcript, sides: &mut [Side]) {
    t.caption(
        "The same names in both tenants, each written by its own trust_admin: every ID is generated",
    );
    t.command(format!(
        "operator remote principals create --tenant ID --name {WORKLOAD} --status enabled (A, B)"
    ));
    let mut lines = Vec::new();
    for side in sides.iter_mut() {
        let workload = side
            .created(
                installation,
                ["principals", "create"],
                &[
                    "--tenant", &side.id, "--name", WORKLOAD, "--status", "enabled",
                ],
                &[("principal.create", "success")],
            )
            .await;
        assert_written(
            "the workload",
            &workload,
            &json!({"tenant_id": side.id, "name": WORKLOAD, "kind": "workload",
                    "status": "enabled"}),
        );
        lines.push(format!("tenant {}: {}", side.label, text(&workload, "id")));
        side.objects.push(workload);
    }
    t.output(&lines);

    t.note(format!(
        "service.json: name {SERVICE}, scopes read, the tenant's resource server"
    ));
    t.command("operator remote services create --tenant ID --body service.json (A, B)");
    let mut lines = Vec::new();
    for side in sides.iter_mut() {
        let body = service_body(SERVICE, &side.audience);
        let file = installation.body_file("service.json", &body);
        let service = side
            .created(
                installation,
                ["services", "create"],
                &["--tenant", &side.id, "--body", &file],
                &[
                    ("principal.create", "success"),
                    ("service_identity.create", "success"),
                ],
            )
            .await;
        assert_written("the service", &service, &body);
        lines.push(format!(
            "tenant {}: {}, audience {}",
            side.label,
            text(&service, "id"),
            side.audience
        ));
        side.objects.push(service);
    }
    t.output(&lines);

    t.note(format!(
        "source.json: {SOURCE}, oidc_discovery, on_demand_jwt, issuer {ISSUER}, the same for both"
    ));
    t.command(
        "operator remote trust-sources create --tenant ID --body source.json --acknowledge-widening (A, B)",
    );
    let body = json!({
        "name": SOURCE, "kind": "oidc_discovery", "exact_issuer": ISSUER,
        "discovery_url": DISCOVERY, "jwks_keyset_id": null, "token_review_endpoint": null,
        "ca_bundle_ref": null, "ca_fingerprint": null, "reviewer_credential_ref": null,
        "review_timeout_ms": null, "audiences": [SOURCE_AUDIENCE], "algorithms": ["RS256"],
        "proof_bounds": {"max_ttl_s": 600}, "assertion_profile": "on_demand_jwt",
        "stale_revocation_acknowledged": null, "replay_mode": "single_use",
        "status": "enabled",
    });
    let file = installation.body_file("source.json", &body);
    let mut lines = Vec::new();
    for side in sides.iter_mut() {
        let source = side
            .created(
                installation,
                ["trust-sources", "create"],
                &[
                    "--tenant",
                    &side.id,
                    "--body",
                    &file,
                    "--acknowledge-widening",
                ],
                &[("trust_source.create", "success_widening")],
            )
            .await;
        assert_written("the source", &source, &body);
        lines.push(format!("tenant {}: {}", side.label, text(&source, "id")));
        side.objects.push(source);
    }
    t.output(&lines);

    t.note(format!(
        "binding.json: {BINDING}, the tenant's {WORKLOAD} on its {SOURCE}, sub {PIPELINE_SUB}"
    ));
    t.command("operator remote bindings create --tenant ID --body binding.json --acknowledge-widening (A, B)");
    let mut lines = Vec::new();
    for side in sides.iter_mut() {
        let body = binding_body(BINDING, side.source(), side.workload());
        let file = installation.body_file("binding.json", &body);
        let binding = side
            .created(
                installation,
                ["bindings", "create"],
                &[
                    "--tenant",
                    &side.id,
                    "--body",
                    &file,
                    "--acknowledge-widening",
                ],
                &[("principal_binding.create", "success_widening")],
            )
            .await;
        assert_written("the binding", &binding, &body);
        lines.push(format!(
            "tenant {}: {}, {}",
            side.label,
            text(&binding, "id"),
            text(&binding, "profile")
        ));
        side.objects.push(binding);
    }
    t.output(&lines);

    t.note(format!(
        "grant.json: {GRANT}, delegation, {WORKLOAD} to {SERVICE}, the tenant's binding and audience"
    ));
    t.command(
        "operator remote grants create --tenant ID --body grant.json --acknowledge-widening (A, B)",
    );
    let mut lines = Vec::new();
    for side in sides.iter_mut() {
        let body = grant_body(
            GRANT,
            side.workload(),
            Some(side.service()),
            side.binding(),
            &side.audience,
        );
        let file = installation.body_file("grant.json", &body);
        let grant = side
            .created(
                installation,
                ["grants", "create"],
                &[
                    "--tenant",
                    &side.id,
                    "--body",
                    &file,
                    "--acknowledge-widening",
                ],
                &[("service_grant.create", "success_widening")],
            )
            .await;
        assert_written("the grant", &grant, &body);
        lines.push(format!("tenant {}: {}", side.label, text(&grant, "id")));
        side.objects.push(grant);
    }
    let names = [WORKLOAD, SERVICE, SOURCE, BINDING, GRANT];
    let objects: Vec<&str> = sides
        .iter()
        .flat_map(|side| side.objects.iter().map(|object| text(object, "id")))
        .collect();
    let distinct: BTreeSet<&str> = objects.iter().copied().collect();
    assert_eq!(objects.len(), 2 * names.len());
    assert!(distinct.len() == objects.len(), "two objects share an ID");
    for id in &objects {
        for label in names.iter().chain(&[SERVER_NAME]) {
            assert!(!id.contains(label), "the ID {id} holds the name {label}");
        }
    }
    lines.push(format!(
        "{} names, {} objects, {} distinct generated IDs; no ID holds a name",
        names.len(),
        objects.len(),
        distinct.len()
    ));
    t.output(&lines);
}

/// Runs the journey on `installation` and returns its transcript. Panics on
/// any outcome the journey does not expect.
async fn journey(installation: &mut Installation) -> Transcript {
    let mut t = Transcript::new(&JOURNEY);
    t.caption("Two tenants, the same labels: each object its own generated ID, each crossed reference refused");
    t.note(
        "operator: the built workstation CLI. Its commands are shown shortened, without --json, their\n\
         connection flags and some other flags and file contents, the main ones in a note. Of a refusal's\n\
         lines the first is shown: the advice after it is left out\n\
         (A, B) marks one command run for each tenant. ID stands for an ID printed above\n\
         A refusal over the wire is forbidden, not_found or conflict: it does not say which rule refused",
    );
    let [a, b] = provision(installation, &mut t).await;
    m1a_2_denials::denials(installation, &mut t, &a, &b).await;

    assert_eq!(
        audit_head(installation.pool()).await,
        installation.asserted_events(),
        "an event no step asserted"
    );
    assert_eq!(
        ledger(installation.pool()).await.head,
        installation.asserted_events()
    );
    t.caption(
        "The same names, distinct IDs; a crossed reference is refused as if the object were never written",
    );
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
/// committed golden `tests/demo/golden/m1a/m1a-2.jsonl` (or is written as
/// it with `SKYOAUTH_DEMO_BLESS=1`).
#[tokio::test(flavor = "multi_thread")]
async fn the_transcript_matches_its_golden() {
    let (transcript, secrets) = run().await;
    runner::finish(&transcript, &secrets);
}

/// The guard of `demo::helpers::committed`, through which
/// `security::a43_admin` runs its writes, sees an aborted transaction: a
/// failed statement outside a savepoint leaves it unusable, one inside a
/// rolled-back savepoint does not.
#[tokio::test]
async fn the_probe_finds_an_aborted_transaction() {
    let db = TestDb::create().await;
    let pool = db.pool().await;
    let failing = "SELECT 1 / 0";

    let mut transaction = pool.begin().await.unwrap();
    let mut savepoint = transaction.begin().await.unwrap();
    assert!(sqlx::query(failing).execute(&mut *savepoint).await.is_err());
    savepoint.rollback().await.unwrap();
    usable(&mut transaction)
        .await
        .expect("a failure inside a rolled-back savepoint leaves the transaction usable");
    transaction.rollback().await.unwrap();

    let mut transaction = pool.begin().await.unwrap();
    assert!(
        sqlx::query(failing)
            .execute(&mut *transaction)
            .await
            .is_err()
    );
    let err = usable(&mut transaction)
        .await
        .expect_err("a failure outside a savepoint aborts the transaction");
    let code = err
        .as_database_error()
        .and_then(|database| database.code())
        .map(|code| code.into_owned());
    assert_eq!(code.as_deref(), Some("25P02"), "{err}");
    transaction.rollback().await.unwrap();

    db.drop([pool]).await;
}

/// Two runs on two fresh databases give byte-identical transcripts (§6.6).
#[tokio::test(flavor = "multi_thread")]
async fn two_runs_give_byte_identical_transcripts() {
    let (first, first_secrets) = run().await;
    let (second, second_secrets) = run().await;
    runner::assert_identical(&first, &second, &[&first_secrets, &second_secrets]);
}
