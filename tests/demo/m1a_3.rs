//! Demo journey M1a-3 (docs/proposals/demo-walkthroughs.md §1, M1a):
//! several grants for one audience. The viewer sees four grants of one
//! audience in one tenant, each with the ID the grant write generated;
//! each such ID, as the selector, picks its own grant, actor and target,
//! and the binding of that actor only; another mode, the grant's name in
//! place of its ID, or the wrong tenant selects nothing, with one error
//! that tells nothing about the cause. It maps to A25 and A50, as
//! `security::a25` and `security::a50` test them (`registry::select_grant`,
//! then `policy::match_binding`, with the same call shapes). It is a
//! walk-through, not evidence: these tests are not scenario tests, no name
//! in them matches `a\d\d_` and no stage lists them; A25's and A50's own
//! tests stay the proof.
//!
//! Library level, with captioned library calls as `command` records (no
//! route serves a grant write yet, and selection is served only by the
//! M2 exchange), against a fresh test database, with
//! `widening_second_approver` off:
//!
//! 1. the setup: two tenants (A and B) through the bare tenant writer (the
//!    `secret_namespace` generator awaits a ruling, IR-034), the instance
//!    bootstrapped with the committed test recovery key (its public key;
//!    the seed is never shown), the egress allowlist entry of the sources'
//!    discovery document, and each tenant's `trust_admin`;
//! 2. one audience: a resource server, assigned to both tenants, through
//!    the audited writes of the instance `security_admin`;
//! 3. tenant A's two workloads, two services and source through the
//!    audited writes of its `trust_admin`, and the two bindings through
//!    the bare binding writer (no audited binding write exists yet): the
//!    repository-wide binding of `audit-pipeline`, created first so its
//!    ID sorts lowest, and the deployment binding of `release-pipeline`;
//! 4. four grants of that one audience through the S3b grant write
//!    (`admin::create_service_grant`), each with the ID the write
//!    generated: direct of `release-pipeline`, its delegations to
//!    `deploy-api` and to `audit-api`, and the delegation of
//!    `audit-pipeline` to `deploy-api`; then tenant B's own workload,
//!    source, binding and one direct grant, with tenant A's names;
//! 5. evidence of a production deployment (simulated: no proof is
//!    verified at library level) fits both actors' bindings, and with no
//!    grant the lowest ID, `audit-pipeline`'s, would be picked;
//! 6. each grant's generated ID, in its own mode, selects exactly its
//!    stored grant, actor, target and audience, and only its actor's
//!    eligible binding, which `match_binding` picks from that evidence;
//!    evidence that fits only `audit-pipeline`'s binding gives the direct
//!    grant of `release-pipeline` no binding, with no fallback;
//! 7. overrides: a grant asked for in another mode, and a grant's name in
//!    place of its generated ID, select nothing: `NotSelectable`;
//! 8. the wrong tenant: tenant B's grant under tenant A, tenant A's grant
//!    under tenant B, and tenant A's grant on tenant B's source select
//!    nothing, with the value a never-written grant ID gives; tenant B's
//!    grant under tenant B selects its own actor (the control);
//! 9. the actor pairing selection relies on: a grant of `release-pipeline`
//!    that lists `audit-pipeline`'s binding, and one that lists tenant B's
//!    binding, are each refused at create by the `0004` foreign key,
//!    nothing written.
//!
//! After each class of denial, [`unchanged_line`] reads every table and
//! the audit chain back against the ledger taken before it
//! ([`crate::security::ledger`]) and fails the journey if anything
//! changed.
//!
//! The journey asserts every outcome as it goes, so it fails, whatever its
//! golden says, if a selection picks another grant, actor, target or
//! binding than its own, if the evidence stops fitting both actors, if a
//! denial selects something or is another error than `NotSelectable` (or
//! its text changes, or it gains a source error), if the refused create
//! is accepted or refused otherwise, or if a denial writes anything.
//!
//! Every ID comes from one `SequentialIds` (seed 0) and every time from
//! the fixed clock [`at`], so two runs give the same transcript
//! ([`two_runs_give_byte_identical_transcripts`]); the golden test
//! ([`the_transcript_matches_its_golden`]) compares with
//! `tests/demo/golden/m1a/m1a-3.jsonl` (`runner::finish`).
//!
//! Not shown: verifying a proof at the selected source, a subject or
//! target override (`select_grant` takes none), the wire `invalid_grant`
//! of a miss and the generated selector handed to a client (all M2), and
//! the served form: the S4 grant routes and the admin listener (S7b).

use std::collections::BTreeMap;
use std::error::Error as _;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::json;
use skyoauth_scenarios::pg::TestDb;
use skyoauth_service::admin::{
    self, AdminRequest, AdminWriteError, AssignmentCreate, Audited, EgressEntryCreate, GrantCreate,
    PrincipalCreate, ResourceServerCreate, ServiceCreate,
};
use skyoauth_service::ids::{IdGenerator, IdKind, test_support::SequentialIds};
use skyoauth_service::operation::{Gated, Submission};
use skyoauth_service::persistence::{
    PgPool,
    registry::{
        self, ActivationState, AdminRole, AssertionProfile, BindingProfile, BootstrapRequest,
        EgressPurpose, GrantMode, InvariantKind, JsonObject, NewAdminCredential, NewAdminIdentity,
        NewAdminRoleBinding, NewPrincipalBinding, NewTenant, NewTrustSource, PrincipalBinding,
        Profile, RegistryError, ReplayMode, Selection, SelectionError, ServiceGrant, Status,
        TrustSource, TrustSourceKind, bootstrap_instance, select_grant,
    },
};
use skyoauth_service::policy::{EligibleBinding, Evidence, match_binding};
use skyoauth_service::trust::submit_create_source;

use super::m1a_9::test_recovery_public_key;
use super::redaction::Secrets;
use super::runner::{self, Journey, Transcript, count};
use crate::security::ledger::{Ledger, assert_unchanged, audit_head, ledger};
use crate::security::wire_fixture;

/// The journey's ids and title (§6.1, §6.2).
pub(super) static JOURNEY: Journey = Journey {
    milestone: "M1a",
    id: "M1a-3",
    title: "Several grants for one audience: the generated selector picks the actor",
};

/// The partner CI's issuer and its discovery document: every source.
const CI_ISSUER: &str = "https://ci.partner.example";
const CI_DISCOVERY: &str = "https://ci.partner.example/.well-known/openid-configuration";
/// The audience of the one resource server.
const AUDIENCE: &str = "https://api.example";
/// The audience the sources accept for their proofs.
const PROOF_AUDIENCE: &str = "https://skyoauth.example";
/// The `sub` and repository every binding names.
const PIPELINE_SUB: &str = "pipeline:example/release";
const REPOSITORY_ID: &str = "987654";
/// The operators' canonical public identities, as the acceptor computes
/// them from a key (`identity::canonical_public_identity` of its SPKI, by
/// the wire fixture's deterministic keys): the bootstrapped
/// `security_admin` and the two tenants' `trust_admin`s.
fn first_key() -> String {
    wire_fixture::key(11)
}
fn trust_key_a() -> String {
    wire_fixture::key(12)
}
fn trust_key_b() -> String {
    wire_fixture::key(13)
}
/// The instance's ID, a UUIDv7 (IR-057); not shown.
const INSTANCE_ID: &str = "019a9f3c-5b2e-7c41-9d8e-000000000003";
/// The one denial every miss gives, as [`selection_outcome`] shows it.
const DENIAL: &str = "denied: SelectionError::NotSelectable, \"no grant can be selected\"";

/// The fixed clock: `micros` after an origin in microseconds from the
/// Unix epoch. Never shown.
fn at(micros: u64) -> SystemTime {
    const T0: u64 = 1_790_000_000_000_000;
    UNIX_EPOCH + Duration::from_micros(T0 + micros)
}

fn new_id(ids: &SequentialIds, kind: IdKind) -> String {
    ids.new_id(kind).expect("a sequential ID")
}

fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| value.to_string()).collect()
}

/// The names the transcript shows beside IDs: principals and sources.
#[derive(Default)]
struct Names(BTreeMap<String, String>);

impl Names {
    fn add(&mut self, id: &str, name: &str) {
        self.0.insert(id.into(), name.into());
    }

    /// `<id> (<name>)`.
    fn show(&self, id: &str) -> String {
        format!("{id} ({})", self.name(id))
    }

    fn name(&self, id: &str) -> &str {
        self.0.get(id).map(String::as_str).expect("a named ID")
    }
}

/// One tenant as the journey built it.
struct Tenant {
    /// `A` or `B`, as the captions name it.
    label: &'static str,
    id: String,
    /// The tenant's `trust_admin` key.
    key: String,
    /// The partner CI source.
    source: String,
}

/// The source `id` of `tenant` on the partner CI's issuer: reusable JWTs.
fn partner_source(tenant: &str, id: String) -> NewTrustSource {
    NewTrustSource {
        id,
        tenant_id: tenant.into(),
        name: "partner-ci".into(),
        kind: TrustSourceKind::OidcDiscovery,
        exact_issuer: CI_ISSUER.into(),
        discovery_url: Some(CI_DISCOVERY.into()),
        jwks_keyset_id: None,
        cluster_id: None,
        token_review_endpoint: None,
        ca_bundle_ref: None,
        ca_fingerprint: None,
        reviewer_credential_ref: None,
        review_timeout_ms: None,
        audiences: strings(&[PROOF_AUDIENCE]),
        algorithms: Some(strings(&["RS256"])),
        proof_bounds: match json!({"max_ttl_s": 600}) {
            serde_json::Value::Object(map) => map,
            _ => unreachable!(),
        },
        assertion_profile: AssertionProfile::ReusableJwt,
        stale_revocation_acknowledged: None,
        replay_mode: ReplayMode::Reusable,
        status: Status::Enabled,
    }
}

/// A repository-wide policy: the pipeline's `sub` and the repository.
fn repo_wide_policy() -> BTreeMap<String, String> {
    BTreeMap::from([
        ("sub".to_string(), PIPELINE_SUB.to_string()),
        ("repository_id".to_string(), REPOSITORY_ID.to_string()),
    ])
}

/// A deployment policy: the repository-wide one and the `production`
/// environment.
fn deployment_policy() -> BTreeMap<String, String> {
    let mut policy = repo_wide_policy();
    policy.insert("environment".into(), "production".into());
    policy
}

/// Simulated verified claims of a production deployment: every predicate
/// of both policies, plus a claim no binding names. Fits every binding.
fn deployment_evidence() -> Evidence {
    let mut claims = deployment_policy();
    claims.insert("pipeline_run".into(), "4711".into());
    Evidence::new(claims)
}

/// The same pipeline with no environment: fits only a repository-wide
/// binding.
fn repo_wide_evidence() -> Evidence {
    let mut claims = repo_wide_policy();
    claims.insert("pipeline_run".into(), "4712".into());
    Evidence::new(claims)
}

/// A stored binding as `select_grant` loads an eligible one.
fn as_eligible(binding: &PrincipalBinding) -> EligibleBinding {
    EligibleBinding {
        id: binding.id.clone(),
        claim_match_policy: binding.claim_match_policy.clone(),
        revision: binding.revision,
    }
}

/// A policy as a transcript shows it: `name=value`, byte-wise by name.
fn policy_text(policy: &BTreeMap<String, String>) -> String {
    policy
        .iter()
        .map(|(name, value)| format!("{name}={value}"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// The generic-production binding `id` of `actor` on `source`.
fn binding(
    tenant: &Tenant,
    id: String,
    name: &str,
    actor: &str,
    policy: BTreeMap<String, String>,
) -> NewPrincipalBinding {
    NewPrincipalBinding {
        id,
        tenant_id: tenant.id.clone(),
        name: name.into(),
        trust_source_id: tenant.source.clone(),
        profile: BindingProfile::GenericProduction,
        claim_match_policy: policy,
        workload_principal_id: actor.into(),
        status: Status::Enabled,
    }
}

/// A grant input of the one audience `audience`, scope `read`.
fn grant_input(
    name: &str,
    mode: GrantMode,
    actor: &str,
    target: Option<&str>,
    bindings: &[&str],
    audience: &str,
) -> GrantCreate {
    GrantCreate {
        name: name.into(),
        actor_principal_id: actor.into(),
        target_service_id: target.map(str::to_owned),
        mode,
        scopes: strings(&["read"]),
        default_scopes: Some(strings(&["read"])),
        resource_constraints: JsonObject::new(),
        max_ttl: 300,
        valid_until: None,
        status: Status::Enabled,
        activation_state: ActivationState::NotRequired,
        allowed_binding_ids: strings(bindings),
        resource_server_ids: vec![audience.into()],
    }
}

/// An audit event as a transcript shows it.
fn event_line<T>(audited: &Audited<T>) -> String {
    format!(
        "audit event: {}, {}, sequence {}, outcome {}",
        audited.event.id,
        audited.event.action,
        count(audited.event.sequence),
        audited.event.outcome
    )
}

/// A selection's outcome as a transcript shows it, from the outcome
/// itself (never a fixed text): the grant, actor, target, audience and
/// eligible bindings, or the denial with its text.
fn selection_outcome(names: &Names, outcome: &Result<Selection, SelectionError>) -> Vec<String> {
    match outcome {
        Ok(selection) => {
            let grant = &selection.grant;
            let target = match &grant.target_service_id {
                Some(target) => names.show(target),
                None => "none (a direct grant)".into(),
            };
            let eligible: Vec<&str> = selection
                .eligible_bindings
                .iter()
                .map(|binding| binding.id.as_str())
                .collect();
            vec![
                format!(
                    "selected: grant {} ({}), mode {}",
                    grant.id,
                    grant.name,
                    grant.mode.as_str()
                ),
                format!("actor: {}", names.show(&grant.actor_principal_id)),
                format!("target: {target}"),
                format!("audience: {}", grant.resource_server_ids.join(", ")),
                format!(
                    "source: {}, eligible bindings: {}",
                    names.show(&selection.source.id),
                    eligible.join(", ")
                ),
            ]
        }
        Err(err @ SelectionError::NotSelectable) => {
            vec![format!("denied: SelectionError::{err:?}, \"{err}\"")]
        }
        Err(SelectionError::Store(_)) => vec!["denied: a store error".into()],
    }
}

/// The denial lines, after asserting the outcome is the one miss:
/// `NotSelectable`, its one text, no source error.
#[track_caller]
fn expect_denial(what: &str, names: &Names, outcome: Result<Selection, SelectionError>) -> String {
    let shown = selection_outcome(names, &outcome);
    match &outcome {
        Err(err @ SelectionError::NotSelectable) => {
            assert!(
                err.source().is_none(),
                "{what}: the miss has a source error"
            );
        }
        other => panic!("{what}: expected NotSelectable: {other:?}"),
    }
    assert!(
        shown == [DENIAL],
        "{what}: {shown:?}, where the one denial ({DENIAL}) was expected"
    );
    shown.concat()
}

/// The selection, after asserting it is exactly `grant` as stored, with
/// the stored source and only `eligible` as its eligible bindings.
#[track_caller]
fn expect_selected(
    what: &str,
    outcome: Result<Selection, SelectionError>,
    grant: &ServiceGrant,
    source: &TrustSource,
    eligible: &[&PrincipalBinding],
) -> Selection {
    let selection = outcome.unwrap_or_else(|err| panic!("{what}: not selected: {err:?}"));
    assert!(selection.grant == *grant, "{what}: another grant");
    assert!(selection.source == *source, "{what}: another source");
    let expected: Vec<EligibleBinding> = eligible
        .iter()
        .map(|binding| as_eligible(binding))
        .collect();
    assert!(
        selection.eligible_bindings == expected,
        "{what}: other eligible bindings"
    );
    selection
}

/// The line a transcript shows after a class of denials, once every table
/// and the audit chain are found as `before` left them. Panics otherwise.
async fn unchanged_line(pool: &PgPool, what: &str, before: &Ledger) -> String {
    let after = ledger(pool).await;
    assert_unchanged(what, before, &after);
    format!(
        "written: nothing (every table row for row as before; audit chain intact, last sequence {})",
        count(after.head)
    )
}

/// An admin write's request by `key`, at `now`.
fn request<'a>(key: &'a str, ids: &'a SequentialIds, now: SystemTime) -> AdminRequest<'a> {
    AdminRequest {
        public_identity: key,
        ids,
        now,
    }
}

/// Creates the grant `new` in `tenant` through the S3b grant write,
/// acknowledged as widening; panics unless it applies.
async fn create_grant(
    pool: &PgPool,
    ids: &SequentialIds,
    tenant: &Tenant,
    new: &GrantCreate,
    now: SystemTime,
) -> Audited<ServiceGrant> {
    let mut transaction = pool.begin().await.unwrap();
    let audited = admin::create_service_grant(
        &mut transaction,
        &request(&tenant.key, ids, now),
        &tenant.id,
        new,
        true,
    )
    .await
    .unwrap_or_else(|err| panic!("the grant {}: {err:?}", new.name));
    transaction.commit().await.unwrap();
    let row = &audited.row;
    assert!(
        (
            &row.name,
            &row.actor_principal_id,
            &row.target_service_id,
            row.mode,
            &row.scopes,
            &row.default_scopes,
            &row.allowed_binding_ids,
            &row.resource_server_ids,
        ) == (
            &new.name,
            &new.actor_principal_id,
            &new.target_service_id,
            new.mode,
            &new.scopes,
            &new.default_scopes,
            &new.allowed_binding_ids,
            &new.resource_server_ids,
        ),
        "the grant {} was not written as requested",
        new.name
    );
    assert!(
        audited.event.action == "service_grant.create"
            && audited.event.object_id == row.id
            && audited.event.outcome == "success_widening",
        "the grant {}: another event",
        new.name
    );
    assert!(
        *row == registry::get_service_grant(pool, &tenant.id, &row.id)
            .await
            .unwrap(),
        "the grant {} reads back differently",
        new.name
    );
    audited
}

/// A grant as its create shows it: its generated ID, name, mode, actor
/// and target, then its binding and its event.
fn grant_lines(names: &Names, audited: &Audited<ServiceGrant>) -> Vec<String> {
    let grant = &audited.row;
    let target = match &grant.target_service_id {
        Some(target) => names.name(target),
        None => "none",
    };
    vec![
        format!(
            "{} ({}): {}, actor {}, target {target}",
            grant.id,
            grant.name,
            grant.mode.as_str(),
            names.name(&grant.actor_principal_id)
        ),
        format!(
            "  binding {}; {}, sequence {}, outcome {}",
            grant.allowed_binding_ids.join(", "),
            audited.event.action,
            count(audited.event.sequence),
            audited.event.outcome
        ),
    ]
}

/// Creates the partner CI source of `tenant` through the gated create by
/// its `trust_admin`; panics unless it applies.
async fn create_source(
    pool: &PgPool,
    ids: &SequentialIds,
    tenant: &Tenant,
    now: SystemTime,
) -> TrustSource {
    let (operation, event) = (
        new_id(ids, IdKind::AdministrativeOperation),
        new_id(ids, IdKind::AuditEvent),
    );
    let mut transaction = pool.begin().await.unwrap();
    let outcome = submit_create_source(
        &mut transaction,
        &Submission {
            public_identity: &tenant.key,
            acknowledge_widening: true,
            operation_id: &operation,
            event_id: &event,
            now,
        },
        &partner_source(&tenant.id, tenant.source.clone()),
    )
    .await;
    transaction.commit().await.unwrap();
    match outcome {
        Ok(Gated::Applied(row)) => row,
        other => panic!("the source of tenant {}: {other:?}", tenant.label),
    }
}

/// Creates the `trust_admin` of `tenant` with the bare writers.
async fn create_trust_admin(pool: &PgPool, ids: &SequentialIds, tenant: &Tenant) -> String {
    let (admin_id, credential, binding) = (
        new_id(ids, IdKind::AdminIdentity),
        new_id(ids, IdKind::AdminCredential),
        new_id(ids, IdKind::AdminRoleBinding),
    );
    registry::test_support::create_admin_identity(
        pool,
        &NewAdminIdentity {
            id: admin_id.clone(),
            status: Status::Enabled,
            created_at: at(2),
        },
    )
    .await
    .unwrap();
    registry::test_support::create_admin_credential(
        pool,
        &NewAdminCredential {
            id: credential,
            admin_id: admin_id.clone(),
            public_identity: tenant.key.clone(),
            trust_anchor_ref: "deployment/operator-ca".into(),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    registry::test_support::create_admin_role_binding(
        pool,
        &NewAdminRoleBinding {
            id: binding,
            admin_id: admin_id.clone(),
            role: AdminRole::TrustAdmin,
            tenant_id: Some(tenant.id.clone()),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    admin_id
}

/// The `select_grant` command line, with the grant's ID or the text that
/// stands in for it.
fn select_command(tenant: &Tenant, grant: &str, source: &str, mode: GrantMode) -> String {
    format!(
        "registry::select_grant(tenant {}, {grant}, {source}, {})",
        tenant.label,
        mode.as_str()
    )
}

/// Runs the journey on `pool` (a fresh test database) and returns its
/// transcript. Panics on any outcome the journey does not expect.
async fn journey(pool: &PgPool) -> Transcript {
    let ids = SequentialIds::new();
    let mut names = Names::default();
    let mut t = Transcript::new(&JOURNEY);
    t.caption(
        "Several grants for one audience: the grant ID the write generated selects the actor",
    );
    t.note(
        "Captioned library calls: no route serves a grant write yet (S4), and only the M2 \
         exchange will select a grant",
    );

    // 1. The setup.
    t.caption(
        "Setup: two tenants, the bootstrapped instance, its egress allowlist, a trust_admin each",
    );
    t.command("registry::test_support::create_tenant(name: \"example-a\"), (name: \"example-b\")");
    let mut tenants = Vec::new();
    for (label, name, key) in [
        ("A", "example-a", trust_key_a()),
        ("B", "example-b", trust_key_b()),
    ] {
        let id = new_id(&ids, IdKind::Tenant);
        registry::test_support::create_tenant(
            pool,
            &NewTenant {
                id: id.clone(),
                name: name.into(),
                secret_namespace: format!("ns_{name}"),
                status: Status::Enabled,
            },
        )
        .await
        .unwrap();
        tenants.push(Tenant {
            label,
            id,
            key,
            source: String::new(),
        });
    }
    t.output(&[
        format!("tenant A: {}", tenants[0].id),
        format!("tenant B: {}", tenants[1].id),
    ]);

    let (first, first_credential, first_binding, bootstrap_event) = (
        new_id(&ids, IdKind::AdminIdentity),
        new_id(&ids, IdKind::AdminCredential),
        new_id(&ids, IdKind::AdminRoleBinding),
        new_id(&ids, IdKind::AuditEvent),
    );
    t.command("registry::bootstrap_instance(first security_admin, the TEST-ONLY recovery key \"recovery\")");
    let recovery_public_key = test_recovery_public_key();
    let mut transaction = pool.begin().await.unwrap();
    bootstrap_instance(
        &mut transaction,
        &BootstrapRequest {
            instance_id: INSTANCE_ID,
            admin_id: &first,
            credential_id: &first_credential,
            public_identity: &first_key(),
            trust_anchor_ref: "deployment/operator-ca",
            binding_id: &first_binding,
            recovery_public_key: &recovery_public_key,
            audit_event_id: &bootstrap_event,
            now: at(0),
        },
    )
    .await
    .unwrap();
    transaction.commit().await.unwrap();
    t.output(&[
        format!("security_admin: {first}"),
        "recovery key: the public key of recovery.test-key.json (its seed is never shown)".into(),
        format!(
            "audit chain intact, last sequence {}",
            count(audit_head(pool).await)
        ),
    ]);

    t.command(format!(
        "admin::create_egress_entry(oidc_discovery, {CI_DISCOVERY})"
    ));
    let mut transaction = pool.begin().await.unwrap();
    let outcome = admin::create_egress_entry(
        &mut transaction,
        &request(&first_key(), &ids, at(1)),
        &EgressEntryCreate {
            purpose: EgressPurpose::OidcDiscovery,
            exact_destination: CI_DISCOVERY.into(),
            status: Status::Enabled,
        },
        true,
    )
    .await;
    transaction.commit().await.unwrap();
    // The gate is off: the create applies at once.
    let entry = match outcome {
        Ok(Gated::Applied(entry)) => entry,
        other => panic!("the egress entry: {other:?}"),
    };
    t.output(&[
        format!("egress entry: {}", entry.row.id),
        event_line(&entry),
    ]);

    t.command("registry::test_support::create_admin_identity, _credential, _role_binding (trust_admin of A, of B)");
    let mut lines = Vec::new();
    for tenant in &tenants {
        let admin_id = create_trust_admin(pool, &ids, tenant).await;
        lines.push(format!(
            "trust_admin of tenant {}: {admin_id}",
            tenant.label
        ));
    }
    let policy = registry::get_instance_security_policy(pool).await.unwrap();
    assert!(!policy.widening_second_approver && !policy.single_actor_mode);
    lines.push("widening_second_approver: off (a widening grant write applies at once)".into());
    t.output(&lines);

    // 2. One audience, assigned to both tenants.
    t.caption(
        "One audience: a resource server, assigned to both tenants by the instance security_admin",
    );
    t.command(format!(
        "admin::create_resource_server(audience: {AUDIENCE}, profiles: wif, scopes: read)"
    ));
    let mut transaction = pool.begin().await.unwrap();
    let server = admin::create_resource_server(
        &mut transaction,
        &request(&first_key(), &ids, at(3)),
        &ResourceServerCreate {
            audience: AUDIENCE.into(),
            name: "api".into(),
            allowed_profiles: vec![Profile::Wif],
            scopes: strings(&["read"]),
            constraint_versions: vec![],
            status: Status::Enabled,
        },
    )
    .await
    .unwrap_or_else(|err| panic!("the resource server: {err:?}"));
    transaction.commit().await.unwrap();
    let audience = server.row.id.clone();
    t.output(&[
        format!(
            "resource server: {audience}, audience {}",
            server.row.audience
        ),
        event_line(&server),
    ]);

    t.command(
        "admin::create_audience_tenant_assignment(the resource server, tenant A), (..., tenant B)",
    );
    let mut lines = Vec::new();
    for tenant in &tenants {
        let mut transaction = pool.begin().await.unwrap();
        let assignment = admin::create_audience_tenant_assignment(
            &mut transaction,
            &request(&first_key(), &ids, at(4)),
            &AssignmentCreate {
                resource_server_id: audience.clone(),
                tenant_id: tenant.id.clone(),
                allowed_profiles: vec![Profile::Wif],
                allowed_scopes: strings(&["read"]),
                constraint_versions: vec![],
                status: Status::Enabled,
            },
        )
        .await
        .unwrap_or_else(|err| panic!("the assignment to tenant {}: {err:?}", tenant.label));
        transaction.commit().await.unwrap();
        lines.push(format!(
            "tenant {}: assignment {}",
            tenant.label, assignment.row.id
        ));
        lines.push(event_line(&assignment));
    }
    t.output(&lines);

    // 3. Tenant A's principals, source and bindings.
    t.caption("Tenant A: two workloads, two services and a source, written by its trust_admin");
    let a = &tenants[0];
    t.command(
        "admin::create_workload_principal(tenant A, \"release-pipeline\"), (tenant A, \"audit-pipeline\")",
    );
    let mut lines = Vec::new();
    let mut workloads = Vec::new();
    for name in ["release-pipeline", "audit-pipeline"] {
        let mut transaction = pool.begin().await.unwrap();
        let principal = admin::create_workload_principal(
            &mut transaction,
            &request(&a.key, &ids, at(5)),
            &a.id,
            &PrincipalCreate {
                name: name.into(),
                status: Status::Enabled,
            },
        )
        .await
        .unwrap_or_else(|err| panic!("the workload {name}: {err:?}"));
        transaction.commit().await.unwrap();
        names.add(&principal.row.id, name);
        lines.push(format!("workload: {}", names.show(&principal.row.id)));
        workloads.push(principal.row.id);
    }
    t.output(&lines);
    let (release, audit) = (workloads[0].clone(), workloads[1].clone());

    t.command(
        "admin::create_service_principal(tenant A, \"deploy-api\"), (tenant A, \"audit-api\"), each with the audience",
    );
    let mut lines = Vec::new();
    let mut services = Vec::new();
    for name in ["deploy-api", "audit-api"] {
        let mut transaction = pool.begin().await.unwrap();
        let created = admin::create_service_principal(
            &mut transaction,
            &request(&a.key, &ids, at(6)),
            &a.id,
            &ServiceCreate {
                name: name.into(),
                max_scopes: strings(&["read"]),
                max_resource_constraints: JsonObject::new(),
                resource_server_ids: vec![audience.clone()],
                status: Status::Enabled,
            },
        )
        .await
        .unwrap_or_else(|err| panic!("the service {name}: {err:?}"));
        transaction.commit().await.unwrap();
        names.add(&created.identity.row.id, name);
        lines.push(format!(
            "service: {}, audience {}",
            names.show(&created.identity.row.id),
            created.identity.row.resource_server_ids.join(", ")
        ));
        services.push(created.identity.row.id);
    }
    t.output(&lines);
    let (deploy_api, audit_api) = (services[0].clone(), services[1].clone());

    t.command(format!(
        "trust::submit_create_source(tenant A, oidc_discovery, reusable_jwt, issuer: {CI_ISSUER})"
    ));
    tenants[0].source = new_id(&ids, IdKind::TrustSource);
    let source_a = create_source(pool, &ids, &tenants[0], at(7)).await;
    names.add(&source_a.id, &source_a.name);
    t.output(&[format!("applied: source {}", names.show(&source_a.id))]);
    let a = &tenants[0];

    t.caption(
        "Tenant A's bindings: audit-pipeline's repository-wide one first, so its ID sorts lowest",
    );
    t.note("The bare binding writer: no audited binding write exists yet");
    t.command(
        "registry::test_support::create_principal_binding(audit-repo, audit-pipeline), (release-deploy, release-pipeline)",
    );
    let mut lines = Vec::new();
    let mut bindings = Vec::new();
    for (name, actor, policy) in [
        ("audit-repo", &audit, repo_wide_policy()),
        ("release-deploy", &release, deployment_policy()),
    ] {
        let new = binding(
            a,
            new_id(&ids, IdKind::PrincipalBinding),
            name,
            actor,
            policy,
        );
        let row = registry::test_support::create_principal_binding(pool, &new)
            .await
            .unwrap_or_else(|err| panic!("the binding {name}: {err:?}"));
        lines.push(format!(
            "binding {} ({name}): actor {}, {}",
            row.id,
            names.name(&row.workload_principal_id),
            row.profile.as_str()
        ));
        lines.push(format!("  {}", policy_text(&row.claim_match_policy)));
        bindings.push(row);
    }
    t.output(&lines);
    let (audit_binding, release_binding) = (bindings[0].clone(), bindings[1].clone());
    assert!(
        audit_binding.id.as_bytes() < release_binding.id.as_bytes(),
        "audit-pipeline's binding does not sort first"
    );

    // 4. Four grants of the one audience.
    t.caption(
        "Four grants of that one audience, through the S3b grant write: each ID is generated",
    );
    let plan: [(&str, GrantMode, &str, Option<&str>, &PrincipalBinding); 4] = [
        (
            "a-direct",
            GrantMode::Direct,
            &release,
            None,
            &release_binding,
        ),
        (
            "a-to-deploy",
            GrantMode::Delegation,
            &release,
            Some(deploy_api.as_str()),
            &release_binding,
        ),
        (
            "a-to-audit",
            GrantMode::Delegation,
            &release,
            Some(audit_api.as_str()),
            &release_binding,
        ),
        (
            "b-to-deploy",
            GrantMode::Delegation,
            &audit,
            Some(deploy_api.as_str()),
            &audit_binding,
        ),
    ];
    let mut grants = Vec::new();
    t.command(
        "admin::create_service_grant(tenant A, ...) for \"a-direct\", \"a-to-deploy\", \"a-to-audit\", \"b-to-deploy\"",
    );
    let mut lines = vec![format!(
        "every grant: audience {audience}, scope read, generated ID"
    )];
    for (i, (name, mode, actor, target, listed)) in plan.iter().enumerate() {
        let new = grant_input(
            name,
            *mode,
            actor,
            *target,
            &[listed.id.as_str()],
            &audience,
        );
        let now = at(10 + u64::try_from(i).unwrap());
        let audited = create_grant(pool, &ids, a, &new, now).await;
        lines.extend(grant_lines(&names, &audited));
        grants.push(audited.row);
    }
    t.output(&lines);

    // Tenant B.
    t.caption(
        "Tenant B: the same audience and names, its own workload, source, binding and direct grant",
    );
    let b = &tenants[1];
    t.command("admin::create_workload_principal(tenant B, \"release-pipeline\")");
    let mut transaction = pool.begin().await.unwrap();
    let b_release = admin::create_workload_principal(
        &mut transaction,
        &request(&b.key, &ids, at(20)),
        &b.id,
        &PrincipalCreate {
            name: "release-pipeline".into(),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap_or_else(|err| panic!("tenant B's workload: {err:?}"));
    transaction.commit().await.unwrap();
    let b_release = b_release.row.id;
    names.add(&b_release, "release-pipeline");
    t.output(&[format!("workload: {}", names.show(&b_release))]);

    t.command(
        "trust::submit_create_source(tenant B, oidc_discovery, reusable_jwt, the same issuer)",
    );
    tenants[1].source = new_id(&ids, IdKind::TrustSource);
    let source_b = create_source(pool, &ids, &tenants[1], at(21)).await;
    names.add(&source_b.id, &source_b.name);
    t.output(&[format!("applied: source {}", names.show(&source_b.id))]);
    let (a, b) = (&tenants[0], &tenants[1]);

    t.command("registry::test_support::create_principal_binding(tenant B, release-deploy, release-pipeline)");
    let b_binding = registry::test_support::create_principal_binding(
        pool,
        &binding(
            b,
            new_id(&ids, IdKind::PrincipalBinding),
            "release-deploy",
            &b_release,
            deployment_policy(),
        ),
    )
    .await
    .unwrap_or_else(|err| panic!("tenant B's binding: {err:?}"));
    t.output(&[format!(
        "binding {} (release-deploy): actor release-pipeline of tenant B",
        b_binding.id
    )]);

    t.command(
        "admin::create_service_grant(tenant B, \"a-direct\", direct, actor: release-pipeline)",
    );
    let b_grant = create_grant(
        pool,
        &ids,
        b,
        &grant_input(
            "a-direct",
            GrantMode::Direct,
            &b_release,
            None,
            &[b_binding.id.as_str()],
            &audience,
        ),
        at(22),
    )
    .await;
    t.output(&grant_lines(&names, &b_grant));
    let b_grant = b_grant.row;

    // 5. The evidence fits both actors.
    t.caption(
        "The evidence: a production deployment of repository 987654 fits both actors' bindings",
    );
    t.note(
        "Simulated: the claims a verifier would hand over after checking a proof (M2); \
         selection verifies none",
    );
    t.command(
        "policy::match_binding(tenant A's two bindings, with no grant, the deployment evidence)",
    );
    let unscoped = [as_eligible(&audit_binding), as_eligible(&release_binding)];
    let evidence = deployment_evidence();
    let fits: Vec<String> = unscoped
        .iter()
        .filter(|binding| binding.matches(&evidence))
        .map(|binding| binding.id.clone())
        .collect();
    assert!(
        fits == [audit_binding.id.clone(), release_binding.id.clone()],
        "the evidence does not fit both bindings"
    );
    let picked = match_binding(&unscoped, &evidence).expect("a binding fits");
    assert!(picked.id == audit_binding.id, "another binding is lowest");
    t.output(&[
        format!("fits: {}", fits.join(", ")),
        format!(
            "picked with no grant: {}, audit-pipeline's (the lowest ID)",
            picked.id
        ),
    ]);

    // 6. Each generated ID selects its own grant, actor and target.
    t.caption("The generated selector picks the actor: each grant ID selects its own grant, actor and target");
    let mut selections = Vec::new();
    for grant in &grants {
        let own = if grant.actor_principal_id == release {
            &release_binding
        } else {
            &audit_binding
        };
        t.command(select_command(a, &grant.id, &source_a.name, grant.mode));
        let outcome = select_grant(pool, &a.id, &grant.id, &a.source, grant.mode).await;
        t.output(&selection_outcome(&names, &outcome));
        selections.push((
            expect_selected(&grant.name, outcome, grant, &source_a, &[own]),
            own,
        ));
    }

    t.caption("The evidence then picks one binding per selection: always its own grant's actor's");
    t.command("policy::match_binding(each selection's eligible bindings, the deployment evidence)");
    let mut lines = Vec::new();
    for (selection, own) in &selections {
        let grant = &selection.grant;
        let matched = match_binding(&selection.eligible_bindings, &evidence)
            .unwrap_or_else(|| panic!("{}: no binding matched", grant.name));
        assert!(matched.id == own.id, "{}: another binding", grant.name);
        lines.push(format!(
            "{} ({}): binding {}, of its actor {}",
            grant.id,
            grant.name,
            matched.id,
            names.name(&grant.actor_principal_id)
        ));
    }
    t.output(&lines);

    t.caption(
        "No fallback: evidence that fits only audit-pipeline's binding gives a-direct no binding",
    );
    let direct = &grants[0];
    let narrow = repo_wide_evidence();
    assert!(
        !as_eligible(&release_binding).matches(&narrow)
            && as_eligible(&audit_binding).matches(&narrow),
        "the repository-wide evidence fits another binding set"
    );
    t.command("policy::match_binding(a-direct's selected eligible bindings, the repository-wide evidence)");
    let matched = match_binding(&selections[0].0.eligible_bindings, &narrow);
    assert!(matched.is_none(), "a-direct matched a binding");
    t.output(&[format!(
        "matched: none ({} of audit-pipeline fits, but a-direct never loads it)",
        audit_binding.id
    )]);

    // 7. Overrides select nothing.
    t.caption(
        "Overriding the selector selects nothing: another mode, or the grant's name for its ID",
    );
    let before = ledger(pool).await;
    let to_deploy = &grants[1];
    let overrides: [(&str, &str, GrantMode); 3] = [
        ("a-to-deploy as direct", &to_deploy.id, GrantMode::Direct),
        ("a-direct as delegation", &direct.id, GrantMode::Delegation),
        (
            "the name a-to-deploy for its ID",
            "\"a-to-deploy\"",
            GrantMode::Delegation,
        ),
    ];
    for (i, (what, selector, mode)) in overrides.iter().enumerate() {
        t.command(select_command(a, selector, &source_a.name, *mode));
        let grant_id = selector.trim_matches('"');
        let outcome = select_grant(pool, &a.id, grant_id, &a.source, *mode).await;
        let mut lines = vec![expect_denial(what, &names, outcome)];
        if i + 1 == overrides.len() {
            lines.push(unchanged_line(pool, "the overrides", &before).await);
        }
        t.output(&lines);
    }

    // 8. The wrong tenant selects nothing, as a grant that does not exist.
    t.caption(
        "The wrong tenant selects nothing, with the very error a grant ID never written gives",
    );
    let before = ledger(pool).await;
    let never_written = new_id(&ids, IdKind::ServiceGrant);
    // (what, the selector's tenant, the grant, the source's tenant)
    let crossed: [(&str, &Tenant, &str, &Tenant); 4] = [
        ("tenant B's grant under tenant A", a, &b_grant.id, a),
        ("tenant A's grant under tenant B", b, &direct.id, b),
        ("tenant A's grant on tenant B's source", a, &direct.id, b),
        ("a grant ID never written", a, &never_written, a),
    ];
    for (i, (what, tenant, grant, owner)) in crossed.iter().enumerate() {
        let source = format!("partner-ci of tenant {}", owner.label);
        t.command(select_command(tenant, grant, &source, GrantMode::Direct));
        let outcome = select_grant(pool, &tenant.id, grant, &owner.source, GrantMode::Direct).await;
        let mut lines = vec![expect_denial(what, &names, outcome)];
        if i + 1 == crossed.len() {
            lines.push("one value, one text, no source error for every miss: nothing tells the causes apart".into());
            lines.push(unchanged_line(pool, "the wrong tenant", &before).await);
        }
        t.output(&lines);
    }

    t.caption("Control: tenant B's grant under tenant B selects tenant B's own actor");
    t.command(select_command(
        b,
        &b_grant.id,
        "partner-ci of tenant B",
        GrantMode::Direct,
    ));
    let outcome = select_grant(pool, &b.id, &b_grant.id, &b.source, GrantMode::Direct).await;
    t.output(&selection_outcome(&names, &outcome));
    let selection = expect_selected(
        "tenant B's grant",
        outcome,
        &b_grant,
        &source_b,
        &[&b_binding],
    );
    t.command("policy::match_binding(the selection's eligible bindings, the deployment evidence)");
    let matched = match_binding(&selection.eligible_bindings, &evidence).expect("B's binding");
    assert!(matched.id == b_binding.id, "tenant B: another binding");
    assert!(b_release != release, "the two tenants share a workload ID");
    t.output(&[format!(
        "matched: binding {}, of tenant B's release-pipeline (not tenant A's: another ID)",
        matched.id
    )]);

    // 9. The actor pairing selection relies on.
    t.caption("The pairing selection relies on: a grant may list only its own actor's bindings");
    // (name, what it lists, the binding listed)
    let borrowed: [(&str, &str, &str); 2] = [
        ("a-borrowed", "audit-repo", audit_binding.id.as_str()),
        (
            "a-crossed",
            "tenant B's release-deploy",
            b_binding.id.as_str(),
        ),
    ];
    for (i, (name, listing, binding_id)) in borrowed.into_iter().enumerate() {
        let before = ledger(pool).await;
        t.command(format!(
            "admin::create_service_grant(tenant A, \"{name}\", direct, actor: release-pipeline, listing {listing})"
        ));
        let mut transaction = pool.begin().await.unwrap();
        let outcome = admin::create_service_grant(
            &mut transaction,
            &request(&a.key, &ids, at(30 + i as u64)),
            &a.id,
            &grant_input(
                name,
                GrantMode::Direct,
                &release,
                None,
                &[binding_id],
                &audience,
            ),
            true,
        )
        .await;
        transaction.commit().await.unwrap();
        let shown = match &outcome {
            Err(AdminWriteError::Registry(RegistryError::Invariant {
                kind: InvariantKind::ForeignKey,
                constraint: Some(constraint),
            })) => format!("refused: invariant foreign_key {constraint}"),
            Ok(_) => "applied".into(),
            Err(_) => "refused: another write error".into(),
        };
        assert!(
            shown == "refused: invariant foreign_key service_grant_binding_binding_id_fkey",
            "the grant {name}: {shown}"
        );
        t.output(&[
            shown,
            unchanged_line(pool, &format!("the grant {name}"), &before).await,
        ]);
    }

    t.note(
        "Not shown: proof verification at the source, a subject or target override and the wire \
         invalid_grant (M2)\nNot served yet: the grant routes (S4) and the admin listener (S7b)",
    );
    t.caption("Each generated grant ID selects its own actor; another mode, a name or the wrong tenant selects nothing");
    t
}

/// The journey on a fresh test database, with the secrets of that run.
async fn run() -> (Transcript, Secrets) {
    let db = TestDb::create().await;
    let pool = db.pool().await;
    let transcript = journey(&pool).await;
    let secrets = Secrets::for_database(&db);
    db.drop([pool]).await;
    (transcript, secrets)
}

/// The journey's transcript passes the format and redaction checks, is
/// written to `SKYOAUTH_DEMO_OUT` when that is set, and equals the
/// committed golden `tests/demo/golden/m1a/m1a-3.jsonl` (or is written as
/// it with `SKYOAUTH_DEMO_BLESS=1`).
#[tokio::test]
async fn the_transcript_matches_its_golden() {
    let (transcript, secrets) = run().await;
    runner::finish(&transcript, &secrets);
}

/// Two runs on two fresh databases give byte-identical transcripts (§6.6).
#[tokio::test]
async fn two_runs_give_byte_identical_transcripts() {
    let (first, first_secrets) = run().await;
    let (second, second_secrets) = run().await;
    runner::assert_identical(&first, &second, &[&first_secrets, &second_secrets]);
}
