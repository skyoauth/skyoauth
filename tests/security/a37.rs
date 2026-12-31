//! A37: production predicate omitted or optional predicate removed.
//! Expected: required omissions reject; optional omission semantics
//! explicit, removal reviewed as widening (tasks §8; T00.12, T12.2, T13.8;
//! ADR-016 items 1 to 4; ADR-008 items 12 and 13).
//!
//! **A37 M1a is implemented (scope "full row"), at library level.** Neither
//! the row nor the Tests section of ADR-008 names an endpoint or a wire
//! code, docs/proposals/workload-admin-routes.md maps A37 to S3c-1, the
//! audited binding writer, and these tests drive no binding route (S10a-8
//! serves them since). A removal gated at a served route is evidence for
//! A22 or A48, not for A37.
//! These tests are its stage tests. They run against a real
//! PostgreSQL, one fresh database per test, with no endpoint: the
//! predicates through the typed registry API
//! (`skyoauth_service::persistence::registry`) and binding matching from
//! `skyoauth_service::policy`, except
//! `a37_neg_store_refuses_incomplete_policy`, which writes with plain SQL
//! past the registry; the removal through the audited binding writers of
//! `skyoauth_service::admin` and the second-approver flow of
//! `skyoauth_service::operation`. The fixture is local: one tenant, one
//! workload principal, a GitHub source and a generic OIDC source, set up
//! with `registry::test_support`, and for the audited writes four operators
//! (also `test_support`): `adm_trust` (the tenant's `trust_admin`, the
//! requester), `adm_both` (that role and instance `security_admin`),
//! `adm_sec` (the approver) and `adm_gate` (who requests the toggle).
//!
//! - **Positive.** A binding of each profile template with exactly the
//!   required set is stored and read back unchanged
//!   (`a37_pos_complete_policy_stored_per_profile`). A `github_production`
//!   binding that omits the optional `repository` and `job_workflow_ref`
//!   is selected for its grant (`registry::select_grant`) and matched
//!   (`policy::match_binding`) by evidence carrying either of two different
//!   `repository` values, or none, from an ordinary job (`job_workflow_ref`
//!   equal to `workflow_ref`), while a required predicate still constrains.
//!   The same evidence with `job_workflow_ref` absent, empty or different
//!   matches nothing (docs/proposals/m2-decision-record.md, "Bindings")
//!   (`a37_pos_optional_predicate_omitted_is_unconstrained`).
//!   An acknowledged removal of the optional `repository` at the stored
//!   revision applies at once with the gate off, with one
//!   `principal_binding.update` event of outcome `success_widening` and no
//!   operation (`a37_pos_optional_predicate_removal_with_widening_approval_applies`);
//!   with the gate on it is a pending `principal_binding_update` that writes
//!   no binding (the fixture sets `single_actor_mode = false`; with it on,
//!   a requester who also holds instance `security_admin` applies at once,
//!   IR-052, as `the_mode_follows_the_policy_and_the_requesters_roles` in
//!   `service/tests/binding_approval.rs` shows), whose plan shows the removed predicate, and applies once a
//!   distinct instance `security_admin` approves it
//!   (`a37_pos_gated_optional_predicate_removal_applies_once_a_second_security_admin_approves`).
//!   In both, the grant's binding matches a token of the renamed repository
//!   (another `repository`, the same `repository_id`) only after the
//!   removal: the removal widened it.
//! - **Negative.** For every profile and every required claim, enabled or
//!   disabled: a create without it
//!   (`a37_neg_required_predicate_missing_refused`) or with it empty
//!   (`a37_neg_required_predicate_empty_refused`) is refused and writes
//!   nothing; an update that drops or empties it is
//!   refused and changes nothing
//!   (`a37_neg_required_predicate_removed_by_update_refused`), also through
//!   the audited writers, gate off and on, before any operation is queued
//!   (`a37_neg_required_predicate_removed_through_the_audited_write_refused`);
//!   a `generic_production` binding of only `sub` moved to another profile
//!   without that profile's set is refused
//!   (`a37_neg_profile_change_needs_new_required_set`); a write past
//!   the registry is refused by the profile's `0008` check
//!   (`a37_neg_store_refuses_incomplete_policy`). A predicate removal
//!   without the widening acknowledgement is refused and writes nothing,
//!   gate off and on, and one at another revision is `StaleRevision`
//!   (`a37_neg_optional_predicate_removal_without_widening_approval_refused`);
//!   and its requester never approves a pending removal
//!   (`a37_neg_predicate_removal_cannot_be_self_approved`).
//!
//! **The required sets are written out here** ([`TEMPLATES`]), from the
//! spec, and never read from `registry::required_claims`: a change to the
//! service's table (a claim dropped, an optional one made required) must
//! fail these tests rather than move them along with it. Sources:
//! `github_production` is the ADR-016 item 3 set as the keys of the design
//! §5.7 example (immutable owner and repository IDs, `event_name`, `ref`,
//! `environment`, `workflow_ref`); `kubernetes_production` is namespace,
//! service-account name and UID (ADR-016 item 4), and their flat claim
//! names are **inferred** (no spec names the keys; they are the names
//! `0008` checks); `generic_production` is `sub` (ADR-016 item 4).
//! `repository` and the reusable-workflow identity `job_workflow_ref` are
//! optional: ADR-016 item 3 requires the latter only "when used", and that
//! it is optional in the registry, and its claim name, are **inferred**.
//!
//! **The refusal.** The registry refuses before its statement with
//! `RegistryError::RequiredPredicate { claim, problem }`: the claim name
//! and `PredicateProblem::Missing` or `PredicateProblem::Empty`. The tests
//! assert that variant, its fields, and that its `Display` text names the
//! claim and the problem as whole words; the profile is not in the error
//! (the caller passed it).
//!
//! **Removal reviewed as widening.** ADR-016 item 2 and ADR-008 item 13
//! make deleting a predicate privilege widening that is reviewed as such;
//! ADR-008 item 12 has the server detect a widening write, which carries
//! the widening flag and the expected revision and is recorded in the
//! atomic audit record, and is rejected without the flag; with
//! `widening_second_approver` on it waits for a distinct `security_admin`
//! unless `single_actor_mode` lets a requester who holds that role apply
//! it (IR-052, IR-054; the fixture leaves the mode off). **The server does not detect a removal as such.** D3
//! (tasks §13, "D3 widening rule") classifies every binding update that is
//! not disable-only as widening, so `admin::update_principal_binding`
//! gates a removal because it gates every such update (a rename, a
//! narrowing, an enable alike), and the flag acknowledges that coarser
//! classification. These tests show that a removal takes the gate, not
//! that the server tells a removal from another update; no test here pins
//! that a narrowing is gated. Expected results come from ADR-008 item 12,
//! D3, the second-approver proposal (section 7, "Audit trail"; Q1, the 24 h
//! lifetime) and docs/proposals/workload-admin-routes.md ("The pending
//! path" and "Plans"); the plan's member names (`binding_id`, `changed`,
//! `prior`, `requester_credential_id`) follow those sections, and the
//! approve operation's kind `approve` is IR-054's.
//!
//! **Not covered.** The served binding routes
//! (`/admin/v1/tenants/{tenant}/bindings`, S10a-8 of
//! docs/proposals/workload-admin-routes.md; `service/tests/admin_http_bindings.rs`
//! tests them, claiming no stage) are not driven here, and an operator
//! client for them is not built (S10b-8). A cancel or reject of a
//! pending removal, a binding moved or a tenant disabled between the
//! request and the approve, and an approver without `security_admin`, are
//! the flow's own: `service/tests/binding_approval.rs` (a service test,
//! which claims no stage), and A48's M1a stage for the toggle and the
//! operator kinds.
//!
//! **The template fits the source** (ADR-016 item 4; identity-registry
//! §10). Moving a `github_production` binding to `generic_production` with
//! a policy of only `sub` meets the new set, although every GitHub
//! predicate is gone. On a GitHub source the audited writers refuse that
//! move and every other misfit (`TemplateMisfit`): a binding create or
//! update, and a source update that moves `exact_issuer` to a GitHub issuer
//! or `assertion_profile` to `projected_service_account` under a binding
//! that would not fit; a disable applies. The requests go straight to the
//! writers, gate off and on. A `kubernetes_token_review` source is not
//! driven here (`service/src/persistence/registry/predicate.rs` has the
//! whole table as a unit test), nor is the approve of an operation queued
//! before its binding or source moved.
//!
//! The bare registry writers and the database do not run the check: the
//! tests store misfit bindings that way only to set up a refusal or a
//! disable, and none pins that acceptance as correct.
//!
//! Not covered here either: the defensive matrices of
//! `service/tests/registry_predicates.rs` (whitespace-only values,
//! non-string JSON values, the catalog of the checks, the `0007` upgrade
//! precondition); near-miss claim names, which only the Rust-side unit test
//! `claim_names_match_exactly` in
//! `service/src/persistence/registry/predicate.rs` covers (no
//! database-side matrix of them exists); and empty or whitespace-only
//! values of optional predicates, whose meaning the spec does not settle.

use std::{
    collections::BTreeMap,
    fmt::Debug,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use serde_json::{Value, json};
use skyoauth_scenarios::pg::TestDb;
use skyoauth_service::{
    admin::{self, AdminRequest, AdminWriteError, Audited, BindingCreate},
    ids::test_support::SequentialIds,
    jwk::DEFAULT_ALLOWED_ALGORITHMS,
    operation::{
        ApprovalEcho, ApprovalError, ApprovalIds, ApprovalScope, Clock, Gated, OperationKind,
        PendingOperation, PreparedApproval, Submission, approve_operation, prepare_approval,
        submit_widening_toggle,
    },
    persistence::{
        PgPool,
        registry::{
            self, ActivationState, AdminRole, AdministrativeOperation, AssertionProfile,
            AuditActor, BindingProfile, GrantMode, InvariantKind, JsonObject, MAX_PAGE_SIZE,
            NewAdminCredential, NewAdminIdentity, NewAdminRoleBinding, NewPrincipal,
            NewPrincipalBinding, NewServiceGrant, NewTenant, NewTrustSource, Page,
            PrincipalBinding, PrincipalBindingChanges, PrincipalKind, RegistryError, ReplayMode,
            Status, TrustSource, TrustSourceChanges, TrustSourceKind,
            lock_administrative_operation, select_grant,
        },
    },
    policy::{Evidence, match_binding},
    trust::{SourceWriteError, submit_update_source},
};

use super::egress_fixture::Egress;
use super::ledger::{Fingerprint, audit_head, fingerprint};

const TENANT: &str = "ten_a";
/// The workload principal every binding maps to.
const ACTOR: &str = "wld_a";
/// The GitHub Actions source of the `github_production` bindings.
const GITHUB_SOURCE: &str = "src_github";
/// A generic OIDC source, of the `kubernetes_production` and
/// `generic_production` bindings. A source that is neither GitHub's nor one
/// of Kubernetes service accounts takes every template (ADR-016 item 4), so
/// no Kubernetes source is needed.
const GENERIC_SOURCE: &str = "src_generic";

/// A binding profile template with the predicates the spec requires of it,
/// each with a sample value.
#[derive(Clone, Copy)]
struct Template {
    profile: BindingProfile,
    /// The profile as stored. The refusal does not name it
    /// (`RequiredPredicate` carries the claim and the problem only); the
    /// tests use it in their failure messages.
    name: &'static str,
    /// The `0008` check of the profile.
    check: &'static str,
    source: &'static str,
    /// (claim, sample value): exactly the required set.
    required: &'static [(&'static str, &'static str)],
}

const GITHUB: Template = Template {
    profile: BindingProfile::GithubProduction,
    name: "github_production",
    check: "principal_binding_github_production_predicates_check",
    source: GITHUB_SOURCE,
    // ADR-016 item 3; the keys and values of the design §5.7 example.
    required: &[
        ("repository_owner_id", "123456"),
        ("repository_id", "456789"),
        ("event_name", "push"),
        ("ref", "refs/heads/main"),
        ("environment", "production"),
        (
            "workflow_ref",
            "acme/platform/.github/workflows/deploy.yml@refs/heads/main",
        ),
    ],
};

const KUBERNETES: Template = Template {
    profile: BindingProfile::KubernetesProduction,
    name: "kubernetes_production",
    check: "principal_binding_kubernetes_production_predicates_check",
    source: GENERIC_SOURCE,
    // ADR-016 item 4: namespace, service-account name and UID. The flat
    // claim names are inferred, as in `0008`.
    required: &[
        ("kubernetes.io/serviceaccount/namespace", "ci"),
        (
            "kubernetes.io/serviceaccount/service-account.name",
            "release",
        ),
        (
            "kubernetes.io/serviceaccount/service-account.uid",
            "6c1a2f0e-3b5d-4e7a-9f2c-1d8e4b6a0c35",
        ),
    ],
};

const GENERIC: Template = Template {
    profile: BindingProfile::GenericProduction,
    name: "generic_production",
    check: "principal_binding_generic_production_predicates_check",
    source: GENERIC_SOURCE,
    // ADR-016 item 4: an exact `sub`.
    required: &[("sub", "release-pipeline")],
};

const TEMPLATES: [Template; 3] = [GITHUB, KUBERNETES, GENERIC];

/// Optional `github_production` predicates (inferred; see the module
/// docs): never required, so a binding may omit them.
const REPOSITORY: &str = "repository";
const JOB_WORKFLOW_REF: &str = "job_workflow_ref";

impl Template {
    /// Exactly the required predicates, with their sample values.
    fn complete(self) -> BTreeMap<String, String> {
        self.required
            .iter()
            .map(|(claim, value)| ((*claim).to_string(), (*value).to_string()))
            .collect()
    }

    /// The complete policy without `claim`.
    fn without(self, claim: &str) -> BTreeMap<String, String> {
        let mut policy = self.complete();
        assert!(policy.remove(claim).is_some(), "{claim} is not required");
        policy
    }

    /// The complete policy with `claim` empty.
    fn emptied(self, claim: &str) -> BTreeMap<String, String> {
        let mut policy = self.complete();
        assert!(
            policy.insert(claim.into(), String::new()).is_some(),
            "{claim} is not required"
        );
        policy
    }
}

fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| value.to_string()).collect()
}

/// A fresh database with the tenant, its workload principal and the two
/// sources, whose destinations the egress fixture allows on the instance
/// it bootstraps.
async fn fixture() -> (TestDb, PgPool) {
    let db = TestDb::create().await;
    let pool = db.pool().await;
    let egress = Egress::bootstrap(&pool).await;
    registry::test_support::create_tenant(
        &pool,
        &NewTenant {
            id: TENANT.into(),
            name: "Example".into(),
            secret_namespace: "ns_a".into(),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    registry::test_support::create_principal(
        &pool,
        &NewPrincipal {
            id: ACTOR.into(),
            tenant_id: TENANT.into(),
            kind: PrincipalKind::Workload,
            name: "release".into(),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    for (id, name, issuer) in [
        (
            GITHUB_SOURCE,
            "github",
            "https://token.actions.githubusercontent.com",
        ),
        (GENERIC_SOURCE, "generic", "https://idp.example"),
    ] {
        let new = NewTrustSource {
            id: id.into(),
            tenant_id: TENANT.into(),
            name: name.into(),
            kind: TrustSourceKind::OidcDiscovery,
            exact_issuer: issuer.into(),
            discovery_url: Some(format!("{issuer}/.well-known/openid-configuration")),
            jwks_keyset_id: None,
            cluster_id: None,
            token_review_endpoint: None,
            ca_bundle_ref: None,
            ca_fingerprint: None,
            reviewer_credential_ref: None,
            review_timeout_ms: None,
            audiences: strings(&["https://skyoauth.example"]),
            algorithms: Some(strings(&["RS256"])),
            proof_bounds: JsonObject::new(),
            assertion_profile: AssertionProfile::ReusableJwt,
            stale_revocation_acknowledged: None,
            replay_mode: ReplayMode::Reusable,
            status: Status::Enabled,
        };
        egress.allow_destinations(&pool, &new).await;
        registry::test_support::create_trust_source(&pool, &new)
            .await
            .unwrap();
    }
    (db, pool)
}

/// A binding `id` of `template` on its source, mapping to the fixture's
/// actor.
fn binding(
    id: &str,
    template: Template,
    policy: BTreeMap<String, String>,
    status: Status,
) -> NewPrincipalBinding {
    NewPrincipalBinding {
        id: id.into(),
        tenant_id: TENANT.into(),
        name: id.into(),
        trust_source_id: template.source.into(),
        profile: template.profile,
        claim_match_policy: policy,
        workload_principal_id: ACTOR.into(),
        status,
    }
}

/// The record `new` describes, at `revision`.
fn record(new: &NewPrincipalBinding, revision: i64) -> PrincipalBinding {
    PrincipalBinding {
        id: new.id.clone(),
        tenant_id: new.tenant_id.clone(),
        name: new.name.clone(),
        trust_source_id: new.trust_source_id.clone(),
        profile: new.profile,
        claim_match_policy: new.claim_match_policy.clone(),
        workload_principal_id: new.workload_principal_id.clone(),
        status: new.status,
        revision,
    }
}

/// Every binding of the tenant, as listed.
async fn listed(pool: &PgPool) -> Vec<PrincipalBinding> {
    registry::list_principal_bindings(pool, TENANT, Page::first(MAX_PAGE_SIZE))
        .await
        .unwrap()
}

/// Creates `new` and checks that the registry stored exactly it at
/// revision 1: the created record, the read and the listed one all equal
/// the record `new` describes.
async fn assert_stored(pool: &PgPool, new: &NewPrincipalBinding) -> PrincipalBinding {
    let want = record(new, 1);
    let created = registry::test_support::create_principal_binding(pool, new)
        .await
        .unwrap();
    assert_eq!(created, want);
    assert_eq!(
        registry::get_principal_binding(pool, TENANT, &new.id)
            .await
            .unwrap(),
        want
    );
    assert_eq!(
        listed(pool).await.into_iter().find(|b| b.id == new.id),
        Some(want.clone())
    );
    want
}

/// Binding `id` is neither found nor listed.
async fn assert_absent(pool: &PgPool, id: &str) {
    let read = registry::get_principal_binding(pool, TENANT, id).await;
    assert!(matches!(read, Err(RegistryError::NotFound)), "{read:?}");
    assert!(listed(pool).await.iter().all(|b| b.id != id));
}

/// The stored binding is still exactly `binding`, at its revision, read and
/// listed.
async fn assert_unchanged(pool: &PgPool, binding: &PrincipalBinding) {
    let read = registry::get_principal_binding(pool, TENANT, &binding.id)
        .await
        .unwrap();
    assert_eq!(read.revision, binding.revision);
    assert_eq!(&read, binding);
    assert_eq!(
        listed(pool).await.into_iter().find(|b| b.id == binding.id),
        Some(binding.clone())
    );
}

/// The registry's refusal of a policy that lacks a required predicate of
/// `profile`: `RequiredPredicate`, whose `claim` is one of `claims` and
/// whose `problem` displays as `problem` ("missing" or "empty"), and whose
/// `Display` text names both as whole words (see the module docs, "The
/// refusal").
#[track_caller]
fn assert_refused<T: Debug>(
    result: Result<T, RegistryError>,
    claims: &[&str],
    profile: &str,
    problem: &str,
) {
    let err = match result {
        Err(err @ RegistryError::RequiredPredicate { .. }) => err,
        other => panic!("expected the refusal of {claims:?} of {profile}: {other:?}"),
    };
    let RegistryError::RequiredPredicate {
        claim,
        problem: found,
    } = err
    else {
        unreachable!()
    };
    assert!(
        claims.contains(&claim),
        "{profile}: {claim} is none of {claims:?}"
    );
    assert_eq!(found.to_string(), problem, "{profile}: {claim}");
    let words = format!(" {err} ");
    let names = |word: &str| words.contains(&format!(" {word} "));
    assert!(names(claim), "{err} does not name {claim}");
    assert!(names(problem), "{err} does not say {problem}");
}

/// A refusal of the `0008` check named `check`.
#[track_caller]
fn assert_check(result: Result<sqlx::postgres::PgQueryResult, sqlx::Error>, check: &str) {
    match result.map_err(RegistryError::from) {
        Err(RegistryError::Invariant {
            kind: InvariantKind::Check,
            constraint: Some(actual),
        }) => assert_eq!(actual, check),
        other => panic!("expected Invariant {{ Check, {check} }}: {other:?}"),
    }
}

#[tokio::test]
async fn a37_pos_complete_policy_stored_per_profile() {
    let (db, pool) = fixture().await;
    for template in TEMPLATES {
        let new = binding(
            &format!("bnd_{}", template.name),
            template,
            template.complete(),
            Status::Enabled,
        );
        let stored = assert_stored(&pool, &new).await;
        assert_eq!(stored.profile.as_str(), template.name);
        // Exactly the spec's set: no claim added or lost on the way.
        let mut want: Vec<&str> = template.required.iter().map(|(claim, _)| *claim).collect();
        want.sort_unstable();
        let keys: Vec<&str> = stored
            .claim_match_policy
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(keys, want);
    }
    assert_eq!(listed(&pool).await.len(), TEMPLATES.len());
    db.drop([pool]).await;
}

#[tokio::test]
async fn a37_pos_optional_predicate_omitted_is_unconstrained() {
    let (db, pool) = fixture().await;
    let new = binding("bnd_release", GITHUB, GITHUB.complete(), Status::Enabled);
    for optional in [REPOSITORY, JOB_WORKFLOW_REF] {
        assert!(!new.claim_match_policy.contains_key(optional));
    }
    assert_stored(&pool, &new).await;
    registry::test_support::create_service_grant(
        &pool,
        &NewServiceGrant {
            id: "grt_release".into(),
            tenant_id: TENANT.into(),
            name: "release".into(),
            actor_principal_id: ACTOR.into(),
            target_service_id: None,
            mode: GrantMode::Direct,
            scopes: strings(&["deploy"]),
            default_scopes: None,
            resource_constraints: JsonObject::new(),
            max_ttl: 300,
            valid_until: None,
            status: Status::Enabled,
            activation_state: ActivationState::NotRequired,
            allowed_binding_ids: vec![new.id.clone()],
            resource_server_ids: vec![],
        },
    )
    .await
    .unwrap();
    let selection = select_grant(
        &pool,
        TENANT,
        "grt_release",
        GITHUB_SOURCE,
        GrantMode::Direct,
    )
    .await
    .unwrap();
    let [eligible] = selection.eligible_bindings.as_slice() else {
        panic!("{:?}", selection.eligible_bindings);
    };
    assert_eq!(
        (eligible.id.as_str(), eligible.revision),
        ("bnd_release", 1)
    );
    assert_eq!(eligible.claim_match_policy, GITHUB.complete());

    // The verified claims: the required ones with the binding's values,
    // GitHub's `sub` and `actor`, and the optional ones as given.
    let evidence = |optional: &[(&str, &str)]| {
        let mut claims = GITHUB.complete();
        claims.insert(
            "sub".into(),
            "repo:acme/platform:environment:production".into(),
        );
        claims.insert("actor".into(), "octocat".into());
        for (claim, value) in optional {
            claims.insert((*claim).into(), (*value).into());
        }
        Evidence::new(claims)
    };
    // Only `repository` varies: the job is an ordinary one, whose
    // `job_workflow_ref` equals `workflow_ref`.
    let workflow_ref = GITHUB.complete()["workflow_ref"].clone();
    let ordinary = (JOB_WORKFLOW_REF, workflow_ref.as_str());
    for optional in [
        &[(REPOSITORY, "acme/platform"), ordinary][..],
        &[(REPOSITORY, "acme/renamed"), ordinary],
        &[ordinary],
    ] {
        let matched = match_binding(&selection.eligible_bindings, &evidence(optional));
        assert_eq!(
            matched.map(|b| (b.id.as_str(), b.revision)),
            Some(("bnd_release", 1)),
            "{optional:?}"
        );
    }
    // On a GitHub source the claim must be there, and a value that differs
    // from `workflow_ref` (a reusable workflow) needs a binding that pins it.
    let reusable = "acme/shared/.github/workflows/build.yml@refs/heads/main";
    for job_workflow_ref in [
        &[][..],
        &[(JOB_WORKFLOW_REF, "")],
        &[(JOB_WORKFLOW_REF, reusable)],
    ] {
        assert_eq!(
            match_binding(&selection.eligible_bindings, &evidence(job_workflow_ref)),
            None,
            "{job_workflow_ref:?}"
        );
    }
    // A required predicate still constrains: another ref matches nothing.
    let mut other_ref = GITHUB.complete();
    other_ref.insert("ref".into(), "refs/heads/feature".into());
    other_ref.insert(JOB_WORKFLOW_REF.into(), workflow_ref.clone());
    assert_eq!(
        match_binding(&selection.eligible_bindings, &Evidence::new(other_ref)),
        None
    );
    db.drop([pool]).await;
}

#[tokio::test]
async fn a37_neg_required_predicate_missing_refused() {
    let (db, pool) = fixture().await;
    for template in TEMPLATES {
        let id = format!("bnd_{}", template.name);
        for (claim, _) in template.required {
            for status in [Status::Enabled, Status::Disabled] {
                let new = binding(&id, template, template.without(claim), status);
                assert_refused(
                    registry::test_support::create_principal_binding(&pool, &new).await,
                    &[claim],
                    template.name,
                    "missing",
                );
                assert_absent(&pool, &id).await;
            }
        }
    }
    assert_eq!(listed(&pool).await, []);
    db.drop([pool]).await;
}

#[tokio::test]
async fn a37_neg_required_predicate_empty_refused() {
    let (db, pool) = fixture().await;
    for template in TEMPLATES {
        let id = format!("bnd_{}", template.name);
        for (claim, _) in template.required {
            for status in [Status::Enabled, Status::Disabled] {
                let new = binding(&id, template, template.emptied(claim), status);
                assert_refused(
                    registry::test_support::create_principal_binding(&pool, &new).await,
                    &[claim],
                    template.name,
                    "empty",
                );
                assert_absent(&pool, &id).await;
            }
        }
    }
    assert_eq!(listed(&pool).await, []);
    db.drop([pool]).await;
}

/// Dropping or emptying each required claim of a stored binding, enabled
/// or disabled, and whether the update keeps or flips its status.
#[tokio::test]
async fn a37_neg_required_predicate_removed_by_update_refused() {
    let (db, pool) = fixture().await;
    for template in TEMPLATES {
        for stored_status in [Status::Enabled, Status::Disabled] {
            let new = binding(
                &format!("bnd_{}_{stored_status}", template.name),
                template,
                template.complete(),
                stored_status,
            );
            let stored = assert_stored(&pool, &new).await;
            for (claim, _) in template.required {
                for (policy, problem) in [
                    (template.without(claim), "missing"),
                    (template.emptied(claim), "empty"),
                ] {
                    for status in [Status::Enabled, Status::Disabled] {
                        let changes = PrincipalBindingChanges {
                            name: stored.name.clone(),
                            profile: stored.profile,
                            claim_match_policy: policy.clone(),
                            status,
                        };
                        assert_refused(
                            registry::test_support::update_principal_binding(
                                &pool,
                                TENANT,
                                &stored.id,
                                stored.revision,
                                &changes,
                            )
                            .await,
                            &[claim],
                            template.name,
                            problem,
                        );
                        assert_unchanged(&pool, &stored).await;
                    }
                }
            }
        }
    }
    db.drop([pool]).await;
}

/// A `generic_production` binding of only `sub` moved to
/// `github_production` or `kubernetes_production`: with `sub` alone, and
/// with the new set less one claim each, enabled or disabled.
#[tokio::test]
async fn a37_neg_profile_change_needs_new_required_set() {
    let (db, pool) = fixture().await;
    let new = binding("bnd_generic", GENERIC, GENERIC.complete(), Status::Enabled);
    let stored = assert_stored(&pool, &new).await;
    assert_eq!(stored.claim_match_policy.len(), 1);
    for target in [GITHUB, KUBERNETES] {
        let target_claims: Vec<&str> = target.required.iter().map(|(claim, _)| *claim).collect();
        let mut attempts = vec![(GENERIC.complete(), target_claims.clone())];
        for claim in &target_claims {
            let mut policy = target.without(claim);
            policy.extend(GENERIC.complete());
            attempts.push((policy, vec![*claim]));
        }
        for (policy, claims) in attempts {
            for status in [Status::Enabled, Status::Disabled] {
                let changes = PrincipalBindingChanges {
                    name: stored.name.clone(),
                    profile: target.profile,
                    claim_match_policy: policy.clone(),
                    status,
                };
                assert_refused(
                    registry::test_support::update_principal_binding(
                        &pool,
                        TENANT,
                        &stored.id,
                        stored.revision,
                        &changes,
                    )
                    .await,
                    &claims,
                    target.name,
                    "missing",
                );
                assert_unchanged(&pool, &stored).await;
            }
        }
    }
    db.drop([pool]).await;
}

const RAW_INSERT: &str = "INSERT INTO principal_binding \
     (id, tenant_id, name, trust_source_id, profile, claim_match_policy, \
     workload_principal_id, status) VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7, $8)";
const RAW_UPDATE: &str = "UPDATE principal_binding \
     SET profile = $1, claim_match_policy = $2::jsonb, revision = revision + 1 \
     WHERE tenant_id = $3 AND id = $4";

/// `policy` as JSON, with an optional predicate added, so that it is never
/// empty: an empty policy (`generic_production` without `sub`) would fail
/// the `0004` check `principal_binding_claim_match_policy_check` too, which
/// PostgreSQL tests first (checks run in name order), and hide the `0008`
/// one.
fn json(policy: &BTreeMap<String, String>) -> String {
    let mut policy = policy.clone();
    policy.insert("actor".into(), "octocat".into());
    serde_json::to_string(&policy).unwrap()
}

/// Writes past the registry, as an operator with SQL access or a bug in a
/// future writer would: each is refused by the `0008` check of the row's
/// profile, mapped to `Invariant { Check, <check> }`, and changes nothing.
#[tokio::test]
async fn a37_neg_store_refuses_incomplete_policy() {
    let (db, pool) = fixture().await;
    let mut stored = Vec::new();
    for template in TEMPLATES {
        for status in [Status::Enabled, Status::Disabled] {
            let new = binding(
                &format!("bnd_{}_{status}", template.name),
                template,
                template.complete(),
                status,
            );
            stored.push((template, assert_stored(&pool, &new).await));
        }
    }
    for (template, row) in &stored {
        for (claim, _) in template.required {
            for policy in [template.without(claim), template.emptied(claim)] {
                for status in [Status::Enabled, Status::Disabled] {
                    assert_check(
                        sqlx::query(RAW_INSERT)
                            .bind("bnd_raw")
                            .bind(TENANT)
                            .bind("raw")
                            .bind(template.source)
                            .bind(template.name)
                            .bind(json(&policy))
                            .bind(ACTOR)
                            .bind(status.as_str())
                            .execute(&pool)
                            .await,
                        template.check,
                    );
                    assert_absent(&pool, "bnd_raw").await;
                }
                assert_check(
                    sqlx::query(RAW_UPDATE)
                        .bind(template.name)
                        .bind(json(&policy))
                        .bind(TENANT)
                        .bind(&row.id)
                        .execute(&pool)
                        .await,
                    template.check,
                );
                assert_unchanged(&pool, row).await;
            }
        }
    }
    // A `generic_production` row moved to another profile with only `sub`.
    for (template, row) in &stored {
        if template.name != GENERIC.name {
            continue;
        }
        for target in [GITHUB, KUBERNETES] {
            assert_check(
                sqlx::query(RAW_UPDATE)
                    .bind(target.name)
                    .bind(json(&GENERIC.complete()))
                    .bind(TENANT)
                    .bind(&row.id)
                    .execute(&pool)
                    .await,
                target.check,
            );
            assert_unchanged(&pool, row).await;
        }
    }
    db.drop([pool]).await;
}

// Predicate removal through the audited binding update
// (`admin::update_principal_binding`) and the second-approver flow
// (`operation::approve_operation`); see the module docs, "Removal reviewed
// as widening".

/// The clock origin of the audited writes, in microseconds from the Unix
/// epoch: after the egress fixture's bootstrap and entries.
const T0: u64 = 1_790_000_100_000_000;
/// A pending operation's fixed lifetime (second-approver proposal, Q1).
const DAY: u64 = 86_400_000_000;

fn at(micros: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_micros(T0 + micros)
}

/// The operators' keys. `adm_trust` holds the tenant's `trust_admin` only
/// and is the requester; `adm_both` holds it and instance `security_admin`
/// (a requester who could approve, but not its own request); `adm_sec` is
/// the second instance `security_admin`, the approver; `adm_gate` is an
/// instance `security_admin` who requests the toggle that `adm_sec`
/// approves. The egress fixture's own operator writes nothing here.
const TRUST_KEY: &str = "spki-sha256:a37-trust";
const BOTH_KEY: &str = "spki-sha256:a37-both";
const SEC_KEY: &str = "spki-sha256:a37-sec";
const GATE_KEY: &str = "spki-sha256:a37-gate";

/// The seed of the audited writes' IDs: a range of this module's own (the
/// egress fixture's starts at `0x0e9e_0000`).
const ID_SEED: u64 = 0x0a37_0000;

/// The optional `github_production` predicates the removal tests store,
/// with their values; `repository` is the one removed.
const OPTIONAL: [(&str, &str); 2] = [
    (REPOSITORY, "acme/platform"),
    (
        JOB_WORKFLOW_REF,
        "acme/platform/.github/workflows/deploy.yml@refs/heads/main",
    ),
];

/// One enabled operator `admin` with the credential `crd_<admin>` of
/// `key` and one enabled role binding `rb_<admin>_<n>` per entry of
/// `roles`.
async fn operator(pool: &PgPool, admin: &str, key: &str, roles: &[(AdminRole, Option<&str>)]) {
    registry::test_support::create_admin_identity(
        pool,
        &NewAdminIdentity {
            id: admin.into(),
            status: Status::Enabled,
            created_at: at(0),
        },
    )
    .await
    .unwrap();
    registry::test_support::create_admin_credential(
        pool,
        &NewAdminCredential {
            id: format!("crd_{admin}"),
            admin_id: admin.into(),
            public_identity: key.into(),
            trust_anchor_ref: "deployment/operator-ca".into(),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    for (n, (role, tenant)) in roles.iter().enumerate() {
        registry::test_support::create_admin_role_binding(
            pool,
            &NewAdminRoleBinding {
                id: format!("rb_{admin}_{n}"),
                admin_id: admin.into(),
                role: *role,
                tenant_id: tenant.map(Into::into),
                status: Status::Enabled,
            },
        )
        .await
        .unwrap();
    }
}

/// A test's database for the audited writes: [`fixture`], the four
/// operators, and the generator of the writes' IDs. The gate is off.
struct Flow {
    db: TestDb,
    pool: PgPool,
    ids: SequentialIds,
}

async fn flow_fixture() -> Flow {
    let (db, pool) = fixture().await;
    let trust = (AdminRole::TrustAdmin, Some(TENANT));
    let sec = (AdminRole::SecurityAdmin, None);
    operator(&pool, "adm_trust", TRUST_KEY, &[trust]).await;
    operator(&pool, "adm_both", BOTH_KEY, &[trust, sec]).await;
    operator(&pool, "adm_sec", SEC_KEY, &[sec]).await;
    operator(&pool, "adm_gate", GATE_KEY, &[sec]).await;
    let policy = registry::get_instance_security_policy(&pool).await.unwrap();
    assert_eq!(
        (policy.widening_second_approver, policy.single_actor_mode),
        (false, false)
    );
    Flow {
        db,
        pool,
        ids: SequentialIds::with_seed(ID_SEED),
    }
}

impl Flow {
    fn request<'a>(&'a self, key: &'a str, now: SystemTime) -> AdminRequest<'a> {
        AdminRequest {
            public_identity: key,
            ids: &self.ids,
            now,
        }
    }

    /// Creates a binding `name` of `template` with `policy` through the
    /// audited writer, by `adm_trust`, acknowledged, with the gate off:
    /// applied at once (`success_widening`), at revision 1.
    async fn create(
        &self,
        name: &str,
        template: Template,
        policy: BTreeMap<String, String>,
    ) -> PrincipalBinding {
        let new = BindingCreate {
            name: name.into(),
            trust_source_id: template.source.into(),
            profile: template.profile,
            claim_match_policy: policy.clone(),
            workload_principal_id: ACTOR.into(),
            status: Status::Enabled,
        };
        let created = self.try_create(&new, true, at(1)).await;
        let Ok(Gated::Applied(Audited { row, event })) = created else {
            panic!("{name}: not applied: {created:?}");
        };
        assert_eq!(
            (
                row.name.as_str(),
                row.profile,
                &row.claim_match_policy,
                row.revision
            ),
            (name, template.profile, &policy, 1)
        );
        assert_eq!(
            (event.action.as_str(), event.outcome.as_str()),
            ("principal_binding.create", "success_widening")
        );
        row
    }

    /// The audited create of `new` by `adm_trust`, in a transaction
    /// committed whatever the outcome.
    async fn try_create(
        &self,
        new: &BindingCreate,
        acknowledge: bool,
        now: SystemTime,
    ) -> Result<Gated<Audited<PrincipalBinding>>, AdminWriteError> {
        let mut transaction = self.pool.begin().await.unwrap();
        let result = admin::create_principal_binding(
            &mut transaction,
            &self.request(TRUST_KEY, now),
            TENANT,
            new,
            acknowledge,
        )
        .await;
        transaction.commit().await.unwrap();
        result
    }

    /// The audited update of the binding `id` at `expected` to `changes`
    /// by `key`, in a transaction committed whatever the outcome, so a
    /// refusal also shows that the write's savepoint left nothing behind.
    async fn update(
        &self,
        key: &str,
        (id, expected): (&str, i64),
        changes: &PrincipalBindingChanges,
        acknowledge: bool,
        now: SystemTime,
    ) -> Result<Gated<Audited<PrincipalBinding>>, AdminWriteError> {
        let mut transaction = self.pool.begin().await.unwrap();
        let result = admin::update_principal_binding(
            &mut transaction,
            &self.request(key, now),
            (TENANT, id, expected),
            changes,
            acknowledge,
        )
        .await;
        transaction.commit().await.unwrap();
        result
    }

    /// [`Flow::update`] of `stored` at its revision, acknowledged, which
    /// must go pending.
    async fn pending(
        &self,
        key: &str,
        stored: &PrincipalBinding,
        changes: &PrincipalBindingChanges,
        now: SystemTime,
    ) -> PendingOperation {
        match self
            .update(key, (&stored.id, stored.revision), changes, true, now)
            .await
        {
            Ok(Gated::Pending(pending)) => pending,
            other => panic!("not pending: {other:?}"),
        }
    }

    /// Turns `widening_second_approver` on through the flow: `adm_gate`
    /// requests it and `adm_sec` approves it.
    async fn gate_on(&self) {
        let revision = registry::get_instance_security_policy(&self.pool)
            .await
            .unwrap()
            .revision;
        let mut transaction = self.pool.begin().await.unwrap();
        let toggle = submit_widening_toggle(
            &mut transaction,
            &Submission {
                public_identity: GATE_KEY,
                acknowledge_widening: true,
                operation_id: "op_gate",
                event_id: "evt_op_gate",
                now: at(2),
            },
            revision,
            true,
        )
        .await
        .unwrap();
        transaction.commit().await.unwrap();
        let Gated::Pending(toggle) = toggle else {
            panic!("the toggle is not pending: {toggle:?}");
        };
        let prepared = self
            .prepare(SEC_KEY, ApprovalScope::Instance, "op_gate", at(3))
            .await
            .unwrap();
        self.approve(SEC_KEY, ApprovalScope::Instance, &prepared, &toggle, at(4))
            .await
            .unwrap();
        let policy = registry::get_instance_security_policy(&self.pool)
            .await
            .unwrap();
        assert_eq!(
            (policy.widening_second_approver, policy.single_actor_mode),
            (true, false)
        );
    }

    async fn prepare(
        &self,
        key: &str,
        scope: ApprovalScope<'_>,
        op: &str,
        now: SystemTime,
    ) -> Result<PreparedApproval, ApprovalError> {
        prepare_approval(&self.pool, key, scope, op, DEFAULT_ALLOWED_ALGORITHMS, now).await
    }

    /// Approves `prepared` by `key` on `scope`, echoing `pending`, with the
    /// clock at `now`, in a transaction committed whatever the outcome. The
    /// IDs it writes are `appr_<op>`, `evt_appr_<op>` and `evt_write_<op>`.
    async fn approve(
        &self,
        key: &str,
        scope: ApprovalScope<'_>,
        prepared: &PreparedApproval,
        pending: &PendingOperation,
        now: SystemTime,
    ) -> Result<(), ApprovalError> {
        let op = prepared.operation_id();
        let (approve_operation_id, approve_event_id, write_event_id) = (
            format!("appr_{op}"),
            format!("evt_appr_{op}"),
            format!("evt_write_{op}"),
        );
        let mut transaction = self.pool.begin().await.unwrap();
        let result = approve_operation(
            &mut transaction,
            key,
            scope,
            prepared,
            &ApprovalEcho {
                request_digest: pending.request_digest,
                expected_revision: pending.expected_revision,
            },
            &ApprovalIds {
                approve_operation_id: &approve_operation_id,
                approve_event_id: &approve_event_id,
                write_event_id: &write_event_id,
            },
            &FixedClock(now),
        )
        .await;
        transaction.commit().await.unwrap();
        result.map(drop)
    }
}

/// The approve's clock, set by the test.
struct FixedClock(SystemTime);

impl Clock for FixedClock {
    fn now(&self) -> SystemTime {
        self.0
    }
}

/// The `github_production` binding of the removal tests: the required set
/// and both optional predicates ([`OPTIONAL`]).
fn with_optional() -> BTreeMap<String, String> {
    let mut policy = GITHUB.complete();
    for (claim, value) in OPTIONAL {
        policy.insert(claim.into(), value.into());
    }
    policy
}

/// The changes that keep `stored` but for `policy`.
fn policy_changes(
    stored: &PrincipalBinding,
    policy: BTreeMap<String, String>,
) -> PrincipalBindingChanges {
    PrincipalBindingChanges {
        name: stored.name.clone(),
        profile: stored.profile,
        claim_match_policy: policy,
        status: stored.status,
    }
}

/// `stored`'s policy without `claims`.
fn dropped(stored: &PrincipalBinding, claims: &[&str]) -> BTreeMap<String, String> {
    let mut policy = stored.claim_match_policy.clone();
    for claim in claims {
        assert!(policy.remove(*claim).is_some(), "{claim} is not stored");
    }
    policy
}

/// Every update of the stored [`with_optional`] binding that removes
/// predicates: each optional one, both, `repository` while disabling the
/// binding (not disable-only, so not exempt), and a move to
/// `generic_production` with only `sub`, which drops every GitHub
/// predicate (on this source also a misfit; see the module docs, "The
/// template fits the source").
fn removals(stored: &PrincipalBinding) -> Vec<(&'static str, PrincipalBindingChanges)> {
    vec![
        (
            "repository removed",
            policy_changes(stored, dropped(stored, &[REPOSITORY])),
        ),
        (
            "job_workflow_ref removed",
            policy_changes(stored, dropped(stored, &[JOB_WORKFLOW_REF])),
        ),
        (
            "both optional predicates removed",
            policy_changes(stored, dropped(stored, &[REPOSITORY, JOB_WORKFLOW_REF])),
        ),
        (
            "repository removed while disabling",
            PrincipalBindingChanges {
                status: Status::Disabled,
                ..policy_changes(stored, dropped(stored, &[REPOSITORY]))
            },
        ),
        (
            "moved to generic_production with only sub",
            PrincipalBindingChanges {
                profile: BindingProfile::GenericProduction,
                ..policy_changes(stored, GENERIC.complete())
            },
        ),
    ]
}

/// An audit event as stored, without its generated ID: actor, action,
/// object, revisions, outcome, and its time in microseconds after
/// [`at`]`(0)`.
type Event = (
    String,
    String,
    String,
    Option<i64>,
    Option<i64>,
    String,
    i64,
);

fn event(
    actor: &str,
    action: &str,
    object_id: &str,
    revisions: (Option<i64>, Option<i64>),
    outcome: &str,
    micros: u64,
) -> Event {
    (
        AuditActor::Operator(actor.into()).canonical_json(),
        action.into(),
        object_id.into(),
        revisions.0,
        revisions.1,
        outcome.into(),
        i64::try_from(micros).unwrap(),
    )
}

/// The events after the sequence `head`, in chain order. Read-only SQL:
/// the registry reads no audit event back.
async fn events_after(pool: &PgPool, head: i64) -> Vec<Event> {
    sqlx::query_as(
        "SELECT actor, action, object_id, previous_revision, new_revision, outcome, \
         (extract(epoch FROM timestamp) * 1000000)::bigint - $2 \
         FROM audit_event WHERE sequence > $1 ORDER BY sequence",
    )
    .bind(head)
    .bind(i64::try_from(T0).unwrap())
    .fetch_all(pool)
    .await
    .unwrap()
}

/// Everything a refused write must leave as it was: the tenant's bindings
/// (every column), every operation and every audit event, each as the
/// text of its whole row, the audit head, and every table's fingerprint
/// (`security::ledger`). Read-only SQL for the operations and events, which
/// the registry does not list.
async fn written(
    pool: &PgPool,
) -> (
    Vec<PrincipalBinding>,
    Vec<String>,
    Vec<String>,
    i64,
    Fingerprint,
) {
    let rows = |table: &str, order: &str| {
        format!("SELECT to_jsonb(t)::text FROM {table} AS t ORDER BY {order}")
    };
    let operations: Vec<String> =
        sqlx::query_scalar(sqlx::AssertSqlSafe(rows("administrative_operation", "id")))
            .fetch_all(pool)
            .await
            .unwrap();
    let events: Vec<String> =
        sqlx::query_scalar(sqlx::AssertSqlSafe(rows("audit_event", "sequence")))
            .fetch_all(pool)
            .await
            .unwrap();
    (
        listed(pool).await,
        operations,
        events,
        audit_head(pool).await,
        fingerprint(pool).await,
    )
}

/// The operation `id`, read under its lock in a transaction rolled back.
async fn operation(pool: &PgPool, id: &str) -> AdministrativeOperation {
    let mut transaction = pool.begin().await.unwrap();
    let row = lock_administrative_operation(&mut transaction, id)
        .await
        .unwrap()
        .unwrap_or_else(|| panic!("no operation {id}"));
    transaction.rollback().await.unwrap();
    row
}

/// The registry refusal inside an audited write's error.
#[track_caller]
fn registry_error<T: Debug>(result: Result<T, AdminWriteError>) -> Result<T, RegistryError> {
    match result {
        Err(AdminWriteError::Registry(err)) => Err(err),
        other => panic!("expected AdminWriteError::Registry: {other:?}"),
    }
}

/// `result` is the error whose `Debug` is `expected` (fixed text per
/// variant: neither error prints a value of the request).
#[track_caller]
fn refused<T: Debug, E: Debug>(result: Result<T, E>, expected: &str) {
    match result {
        Ok(value) => panic!("expected {expected}, got Ok({value:?})"),
        Err(err) => assert_eq!(format!("{err:?}"), expected),
    }
}

/// A grant naming `binding`, so that selection and matching show what its
/// stored policy admits.
async fn grant_for(pool: &PgPool, binding: &PrincipalBinding) {
    registry::test_support::create_service_grant(
        pool,
        &NewServiceGrant {
            id: "grt_release".into(),
            tenant_id: TENANT.into(),
            name: "release".into(),
            actor_principal_id: ACTOR.into(),
            target_service_id: None,
            mode: GrantMode::Direct,
            scopes: strings(&["deploy"]),
            default_scopes: None,
            resource_constraints: JsonObject::new(),
            max_ttl: 300,
            valid_until: None,
            status: Status::Enabled,
            activation_state: ActivationState::NotRequired,
            allowed_binding_ids: vec![binding.id.clone()],
            resource_server_ids: vec![],
        },
    )
    .await
    .unwrap();
}

/// The binding (ID and revision) that the grant's selection matches for
/// verified claims carrying the binding's required predicates, both
/// optional ones with the stored values but `repository` set to
/// `repository`, and GitHub's `sub`: `None` while the binding still pins
/// another `repository`.
async fn matched_for(pool: &PgPool, repository: &str) -> Option<(String, i64)> {
    let selection = select_grant(
        pool,
        TENANT,
        "grt_release",
        GITHUB_SOURCE,
        GrantMode::Direct,
    )
    .await
    .unwrap();
    let mut claims = with_optional();
    claims.insert(REPOSITORY.into(), repository.into());
    claims.insert(
        "sub".into(),
        "repo:acme/renamed:environment:production".into(),
    );
    match_binding(&selection.eligible_bindings, &Evidence::new(claims))
        .map(|binding| (binding.id.clone(), binding.revision))
}

/// Without the widening acknowledgement, every predicate removal is
/// refused with `WideningNotAcknowledged` and writes nothing, by a
/// `trust_admin` alone or one who also holds instance `security_admin`,
/// with the gate off and on; acknowledged, a removal at another revision
/// than the stored one is `StaleRevision` and writes nothing too.
#[tokio::test]
async fn a37_neg_optional_predicate_removal_without_widening_approval_refused() {
    let flow = flow_fixture().await;
    let pool = &flow.pool;
    let stored = flow.create("release", GITHUB, with_optional()).await;
    for gate in [false, true] {
        if gate {
            flow.gate_on().await;
        }
        let before = written(pool).await;
        for (label, changes) in removals(&stored) {
            for key in [TRUST_KEY, BOTH_KEY] {
                refused(
                    flow.update(key, (&stored.id, stored.revision), &changes, false, at(10))
                        .await,
                    "WideningNotAcknowledged",
                );
                assert_eq!(written(pool).await, before, "{label}, gate {gate}");
            }
            for expected in [stored.revision - 1, stored.revision + 1] {
                let result = flow
                    .update(TRUST_KEY, (&stored.id, expected), &changes, true, at(10))
                    .await;
                assert!(
                    matches!(registry_error(result), Err(RegistryError::StaleRevision)),
                    "{label} at {expected}, gate {gate}"
                );
                assert_eq!(written(pool).await, before, "{label}, gate {gate}");
            }
        }
    }
    assert_unchanged(pool, &stored).await;
    flow.db.drop([flow.pool]).await;
}

/// With the gate off, a removal that carries the acknowledgement and the
/// stored revision applies at once: the binding's next revision without
/// the predicate, and one `principal_binding.update` event by the
/// requester with both revisions and the outcome `success_widening`, and
/// no operation. The grant's binding then matches a token of the renamed
/// repository (another `repository`, the same `repository_id`), which it
/// refused before: the removal widened it.
#[tokio::test]
async fn a37_pos_optional_predicate_removal_with_widening_approval_applies() {
    let flow = flow_fixture().await;
    let pool = &flow.pool;
    let stored = flow.create("release", GITHUB, with_optional()).await;
    grant_for(pool, &stored).await;
    assert_eq!(matched_for(pool, "acme/renamed").await, None);
    let before = written(pool).await;

    let changes = policy_changes(&stored, dropped(&stored, &[REPOSITORY]));
    let result = flow
        .update(
            TRUST_KEY,
            (&stored.id, stored.revision),
            &changes,
            true,
            at(10),
        )
        .await;
    let Ok(Gated::Applied(Audited { row, .. })) = result else {
        panic!("not applied: {result:?}");
    };
    let want = PrincipalBinding {
        claim_match_policy: dropped(&stored, &[REPOSITORY]),
        revision: stored.revision + 1,
        ..stored.clone()
    };
    assert_eq!(row, want);
    assert_unchanged(pool, &want).await;
    assert_eq!(
        events_after(pool, before.3).await,
        [event(
            "adm_trust",
            "principal_binding.update",
            &stored.id,
            (Some(stored.revision), Some(stored.revision + 1)),
            "success_widening",
            10,
        )]
    );
    assert_eq!(written(pool).await.1, before.1, "no operation");
    assert_eq!(
        matched_for(pool, "acme/renamed").await,
        Some((stored.id.clone(), stored.revision + 1))
    );
    flow.db.drop([flow.pool]).await;
}

/// With the gate on, an acknowledged removal by the tenant's `trust_admin`
/// writes no binding: it is a pending `principal_binding_update` whose plan
/// shows the approver the removal (`changed` and `prior`), with one
/// `administrative_operation.create` event. A second, distinct instance
/// `security_admin` approves it on the tenant's path: then, in one
/// transaction, the binding's next revision without the predicate, the
/// `administrative_operation.approve` event by the approver and the
/// `principal_binding.update` event by the requester, the approve
/// operation, and the pending operation consumed as `applied`.
#[tokio::test]
async fn a37_pos_gated_optional_predicate_removal_applies_once_a_second_security_admin_approves() {
    let flow = flow_fixture().await;
    let pool = &flow.pool;
    let stored = flow.create("release", GITHUB, with_optional()).await;
    grant_for(pool, &stored).await;
    flow.gate_on().await;
    let head = audit_head(pool).await;

    let new_policy = dropped(&stored, &[REPOSITORY]);
    let changes = policy_changes(&stored, new_policy.clone());
    let pending = flow.pending(TRUST_KEY, &stored, &changes, at(10)).await;
    assert_eq!(
        (pending.kind, pending.expected_revision, pending.expires_at),
        (
            OperationKind::PrincipalBindingUpdate,
            stored.revision,
            at(10 + DAY)
        )
    );
    // Nothing of the binding is written, and it still refuses the token.
    assert_unchanged(pool, &stored).await;
    assert_eq!(matched_for(pool, "acme/renamed").await, None);
    let row = operation(pool, &pending.id).await;
    assert_eq!(
        (
            row.tenant_id.as_deref(),
            row.actor_id.as_str(),
            row.kind.as_str(),
            row.expected_revision,
            row.outcome.as_str(),
            row.expires_at,
            row.consumed_at,
            row.revoked_at,
        ),
        (
            Some(TENANT),
            "adm_trust",
            "principal_binding_update",
            stored.revision,
            "pending",
            Some(at(10 + DAY)),
            None,
            None,
        )
    );
    let policy_json = |policy: &BTreeMap<String, String>| serde_json::to_value(policy).unwrap();
    assert_eq!(
        Value::Object(row.immutable_plan.clone()),
        json!({
            "requester_credential_id": "crd_adm_trust",
            "binding_id": stored.id,
            "name": stored.name,
            "profile": "github_production",
            "claim_match_policy": policy_json(&new_policy),
            "status": "enabled",
            "changed": ["claim_match_policy"],
            "prior": { "claim_match_policy": policy_json(&stored.claim_match_policy) },
        })
    );
    let created = event(
        "adm_trust",
        "administrative_operation.create",
        &pending.id,
        (None, Some(1)),
        "success",
        10,
    );
    assert_eq!(
        events_after(pool, head).await,
        std::slice::from_ref(&created)
    );

    let scope = ApprovalScope::Tenant(TENANT);
    let prepared = flow
        .prepare(SEC_KEY, scope, &pending.id, at(19))
        .await
        .unwrap();
    flow.approve(SEC_KEY, scope, &prepared, &pending, at(20))
        .await
        .unwrap();
    let want = PrincipalBinding {
        claim_match_policy: new_policy,
        revision: stored.revision + 1,
        ..stored.clone()
    };
    assert_unchanged(pool, &want).await;
    assert_eq!(
        events_after(pool, head).await,
        [
            created,
            event(
                "adm_sec",
                "administrative_operation.approve",
                &pending.id,
                (Some(1), Some(2)),
                "success",
                20,
            ),
            event(
                "adm_trust",
                "principal_binding.update",
                &stored.id,
                (Some(stored.revision), Some(stored.revision + 1)),
                "success",
                20,
            ),
        ]
    );
    let row = operation(pool, &pending.id).await;
    assert_eq!(
        (
            row.outcome.as_str(),
            row.consumed_at,
            row.revoked_at,
            row.revision
        ),
        ("applied", Some(at(20)), None, 2)
    );
    let approval = operation(pool, &format!("appr_{}", pending.id)).await;
    assert_eq!(
        (
            approval.tenant_id.as_deref(),
            approval.actor_id.as_str(),
            approval.kind.as_str(),
            approval.approves_operation_id.as_deref(),
            approval.audit_id,
        ),
        (
            Some(TENANT),
            "adm_sec",
            "approve",
            Some(pending.id.as_str()),
            format!("evt_appr_{}", pending.id),
        )
    );
    assert_eq!(
        matched_for(pool, "acme/renamed").await,
        Some((stored.id.clone(), stored.revision + 1))
    );
    flow.db.drop([flow.pool]).await;
}

/// With the gate on, the requester of a pending removal never approves it:
/// one who also holds instance `security_admin` is `SelfApproval`, at the
/// preparation and at the approve, and the tenant's `trust_admin` alone
/// may approve nothing (`Unauthorized`); each writes nothing and leaves the
/// operation pending, and `adm_sec` then approves it.
#[tokio::test]
async fn a37_neg_predicate_removal_cannot_be_self_approved() {
    let flow = flow_fixture().await;
    let pool = &flow.pool;
    let both = flow.create("release", GITHUB, with_optional()).await;
    let trust = flow.create("deploy", GITHUB, with_optional()).await;
    flow.gate_on().await;
    let scope = ApprovalScope::Tenant(TENANT);
    let mut requested = Vec::new();
    for (key, admin, stored, refusal) in [
        (BOTH_KEY, "adm_both", &both, "SelfApproval"),
        (TRUST_KEY, "adm_trust", &trust, "Unauthorized"),
    ] {
        let changes = policy_changes(stored, dropped(stored, &[REPOSITORY]));
        let pending = flow.pending(key, stored, &changes, at(10)).await;
        assert_eq!(operation(pool, &pending.id).await.actor_id, admin);
        let prepared = flow
            .prepare(SEC_KEY, scope, &pending.id, at(11))
            .await
            .unwrap();
        let before = written(pool).await;
        refused(flow.prepare(key, scope, &pending.id, at(12)).await, refusal);
        refused(
            flow.approve(key, scope, &prepared, &pending, at(13)).await,
            refusal,
        );
        assert_eq!(written(pool).await, before, "{admin}");
        let row = operation(pool, &pending.id).await;
        assert_eq!(
            (row.outcome.as_str(), row.consumed_at, row.revoked_at),
            ("pending", None, None),
            "{admin}"
        );
        requested.push((admin, stored, pending, prepared));
    }
    assert_unchanged(pool, &both).await;
    assert_unchanged(pool, &trust).await;

    // A second security_admin may.
    for (admin, stored, pending, prepared) in requested {
        let head = audit_head(pool).await;
        flow.approve(SEC_KEY, scope, &prepared, &pending, at(20))
            .await
            .unwrap();
        assert_unchanged(
            pool,
            &PrincipalBinding {
                claim_match_policy: dropped(stored, &[REPOSITORY]),
                revision: stored.revision + 1,
                ..stored.clone()
            },
        )
        .await;
        let actors: Vec<(String, String)> = events_after(pool, head)
            .await
            .into_iter()
            .map(|(actor, action, ..)| (actor, action))
            .collect();
        assert_eq!(
            actors,
            [
                (
                    AuditActor::Operator("adm_sec".into()).canonical_json(),
                    "administrative_operation.approve".into()
                ),
                (
                    AuditActor::Operator(admin.into()).canonical_json(),
                    "principal_binding.update".into()
                ),
            ]
        );
    }
    flow.db.drop([flow.pool]).await;
}

/// Through the audited writers, with the gate off and on, a binding create
/// without a required predicate or with it empty, and an update that drops
/// or empties one, are refused with the registry's `RequiredPredicate`
/// before anything is written: with the gate on, at the request, so no
/// operation is queued for an approver to apply. Without the
/// acknowledgement the gate's refusal comes first (the pending path's
/// order: the gate, then the predicates), writing nothing either.
#[tokio::test]
async fn a37_neg_required_predicate_removed_through_the_audited_write_refused() {
    let flow = flow_fixture().await;
    let pool = &flow.pool;
    let mut stored = Vec::new();
    for template in TEMPLATES {
        let name = format!("release-{}", template.name);
        stored.push((
            template,
            flow.create(&name, template, template.complete()).await,
        ));
    }
    for gate in [false, true] {
        if gate {
            flow.gate_on().await;
        }
        let before = written(pool).await;
        for (template, binding) in &stored {
            for (claim, _) in template.required {
                for (policy, problem) in [
                    (template.without(claim), "missing"),
                    (template.emptied(claim), "empty"),
                ] {
                    let label = format!("{} {claim} {problem}, gate {gate}", template.name);
                    let changes = policy_changes(binding, policy.clone());
                    for key in [TRUST_KEY, BOTH_KEY] {
                        let at_stored = (binding.id.as_str(), binding.revision);
                        assert_refused(
                            registry_error(
                                flow.update(key, at_stored, &changes, true, at(10)).await,
                            ),
                            &[claim],
                            template.name,
                            problem,
                        );
                        refused(
                            flow.update(key, at_stored, &changes, false, at(10)).await,
                            "WideningNotAcknowledged",
                        );
                        assert_eq!(written(pool).await, before, "update: {label}");
                    }
                    let new = BindingCreate {
                        name: format!("incomplete-{}", template.name),
                        trust_source_id: template.source.into(),
                        profile: template.profile,
                        claim_match_policy: policy,
                        workload_principal_id: ACTOR.into(),
                        status: Status::Enabled,
                    };
                    assert_refused(
                        registry_error(flow.try_create(&new, true, at(10)).await),
                        &[claim],
                        template.name,
                        problem,
                    );
                    assert_eq!(written(pool).await, before, "create: {label}");
                }
            }
        }
    }
    for (_, binding) in &stored {
        assert_unchanged(pool, binding).await;
    }
    flow.db.drop([flow.pool]).await;
}

/// Issuers of each GitHub form that identity-registry §10 names.
const GITHUB_ISSUERS: [&str; 3] = [
    "https://token.actions.githubusercontent.com/acme",
    "https://token.actions.acme.ghe.com",
    "https://ghes.example/_services/token",
];

/// The stored source `id`.
async fn source(pool: &PgPool, id: &str) -> TrustSource {
    registry::get_trust_source(pool, TENANT, id).await.unwrap()
}

/// The mutable columns of `source`, unchanged.
fn unchanged(source: &TrustSource) -> TrustSourceChanges {
    TrustSourceChanges {
        name: source.name.clone(),
        exact_issuer: source.exact_issuer.clone(),
        discovery_url: source.discovery_url.clone(),
        token_review_endpoint: source.token_review_endpoint.clone(),
        ca_bundle_ref: source.ca_bundle_ref.clone(),
        ca_fingerprint: source.ca_fingerprint.clone(),
        reviewer_credential_ref: source.reviewer_credential_ref.clone(),
        review_timeout_ms: source.review_timeout_ms,
        audiences: source.audiences.clone(),
        algorithms: source.algorithms.clone(),
        proof_bounds: source.proof_bounds.clone(),
        assertion_profile: source.assertion_profile,
        stale_revocation_acknowledged: source.stale_revocation_acknowledged,
        replay_mode: source.replay_mode,
        status: source.status,
    }
}

/// `source` moved to the issuer `issuer`.
fn to_issuer(source: &TrustSource, issuer: &str) -> TrustSourceChanges {
    TrustSourceChanges {
        exact_issuer: issuer.into(),
        ..unchanged(source)
    }
}

/// `source` moved to `projected_service_account`.
fn to_service_accounts(source: &TrustSource) -> TrustSourceChanges {
    TrustSourceChanges {
        assertion_profile: AssertionProfile::ProjectedServiceAccount,
        stale_revocation_acknowledged: Some(true),
        ..unchanged(source)
    }
}

#[track_caller]
fn assert_misfit<T: Debug>(result: Result<T, RegistryError>, label: &str) {
    assert!(
        matches!(result, Err(RegistryError::TemplateMisfit)),
        "{label}: {result:?}"
    );
}

impl Flow {
    /// The update of `source` to `changes` by `adm_trust`, acknowledged, in
    /// a transaction committed whatever the outcome.
    async fn update_source(
        &self,
        source: &TrustSource,
        changes: &TrustSourceChanges,
    ) -> Result<Gated<TrustSource>, SourceWriteError> {
        let mut transaction = self.pool.begin().await.unwrap();
        let result = submit_update_source(
            &mut transaction,
            &Submission {
                public_identity: TRUST_KEY,
                acknowledge_widening: true,
                operation_id: "op_source",
                event_id: "evt_op_source",
                now: at(10),
            },
            TENANT,
            &source.id,
            source.revision,
            changes,
        )
        .await;
        transaction.commit().await.unwrap();
        result
    }
}

/// On the GitHub source, the audited create of a binding of another
/// template, and the audited update of a `github_production` binding to one
/// (to `generic_production`, a policy of only `sub`), are refused though
/// acknowledged, gate off and on, and write nothing.
#[tokio::test]
async fn a37_neg_template_misfitting_the_github_source_refused() {
    let flow = flow_fixture().await;
    let pool = &flow.pool;
    let stored = flow.create("release", GITHUB, GITHUB.complete()).await;
    for gate in [false, true] {
        if gate {
            flow.gate_on().await;
        }
        let before = written(pool).await;
        for target in [GENERIC, KUBERNETES] {
            let label = format!("{}, gate {gate}", target.name);
            let new = BindingCreate {
                name: format!("misfit-{}", target.name),
                trust_source_id: GITHUB_SOURCE.into(),
                profile: target.profile,
                claim_match_policy: target.complete(),
                workload_principal_id: ACTOR.into(),
                status: Status::Enabled,
            };
            assert_misfit(
                registry_error(flow.try_create(&new, true, at(10)).await),
                &label,
            );
            assert_eq!(written(pool).await, before, "create: {label}");
            let changes = PrincipalBindingChanges {
                profile: target.profile,
                ..policy_changes(&stored, target.complete())
            };
            for key in [TRUST_KEY, BOTH_KEY] {
                let at_stored = (stored.id.as_str(), stored.revision);
                assert_misfit(
                    registry_error(flow.update(key, at_stored, &changes, true, at(10)).await),
                    &label,
                );
                assert_eq!(written(pool).await, before, "update: {label}");
            }
        }
    }
    assert_unchanged(pool, &stored).await;
    flow.db.drop([flow.pool]).await;
}

/// A source update that would leave a `generic_production` binding on a
/// GitHub issuer (each form), or on a `projected_service_account` source, is
/// refused, gate off and on, and writes nothing: the source keeps its
/// columns and no operation is queued.
#[tokio::test]
async fn a37_neg_source_move_under_a_misfit_binding_refused() {
    let flow = flow_fixture().await;
    let pool = &flow.pool;
    flow.create("release", GENERIC, GENERIC.complete()).await;
    let stored = source(pool, GENERIC_SOURCE).await;
    let mut moves: Vec<(&str, TrustSourceChanges)> = GITHUB_ISSUERS
        .into_iter()
        .map(|issuer| (issuer, to_issuer(&stored, issuer)))
        .collect();
    moves.push(("projected_service_account", to_service_accounts(&stored)));
    for gate in [false, true] {
        if gate {
            flow.gate_on().await;
        }
        let before = written(pool).await;
        for (label, changes) in &moves {
            match flow.update_source(&stored, changes).await {
                Err(SourceWriteError::Registry(RegistryError::TemplateMisfit)) => {}
                other => panic!("{label}, gate {gate}: {other:?}"),
            }
            assert_eq!(written(pool).await, before, "{label}, gate {gate}");
        }
    }
    assert_eq!(source(pool, GENERIC_SOURCE).await, stored);
    flow.db.drop([flow.pool]).await;
}

/// The refusals above come from the binding: the same source moves apply
/// where the source's binding fits the result.
#[tokio::test]
async fn a37_pos_source_move_applies_when_every_binding_fits() {
    let on_generic = Template {
        source: GENERIC_SOURCE,
        ..GITHUB
    };
    for (template, issuer) in [(on_generic, Some(GITHUB_ISSUERS[1])), (KUBERNETES, None)] {
        let flow = flow_fixture().await;
        let pool = &flow.pool;
        flow.create("release", template, template.complete()).await;
        let stored = source(pool, GENERIC_SOURCE).await;
        let changes = match issuer {
            Some(issuer) => to_issuer(&stored, issuer),
            None => to_service_accounts(&stored),
        };
        let result = flow.update_source(&stored, &changes).await;
        let Ok(Gated::Applied(row)) = result else {
            panic!("{}: not applied: {result:?}", template.name);
        };
        assert_eq!(
            (row.exact_issuer, row.assertion_profile, row.revision),
            (
                changes.exact_issuer,
                changes.assertion_profile,
                stored.revision + 1
            )
        );
        flow.db.drop([flow.pool]).await;
    }
}

/// A `generic_production` binding already on the GitHub source (stored by
/// the bare registry writer) takes no audited update but a disable, which
/// applies without the acknowledgement; so does the disable of its source.
#[tokio::test]
async fn a37_neg_misfit_binding_takes_only_a_disable() {
    let flow = flow_fixture().await;
    let pool = &flow.pool;
    let on_github = Template {
        source: GITHUB_SOURCE,
        ..GENERIC
    };
    let new = binding("bnd_misfit", on_github, GENERIC.complete(), Status::Enabled);
    let stored = assert_stored(pool, &new).await;
    let rename = PrincipalBindingChanges {
        name: "renamed".into(),
        ..policy_changes(&stored, stored.claim_match_policy.clone())
    };
    let disable = PrincipalBindingChanges {
        status: Status::Disabled,
        ..policy_changes(&stored, stored.claim_match_policy.clone())
    };
    let before = written(pool).await;
    let at_stored = (stored.id.as_str(), stored.revision);
    for changes in [
        &rename,
        &PrincipalBindingChanges {
            status: Status::Disabled,
            ..rename.clone()
        },
    ] {
        assert_misfit(
            registry_error(
                flow.update(TRUST_KEY, at_stored, changes, true, at(10))
                    .await,
            ),
            &changes.name,
        );
        assert_eq!(written(pool).await, before);
    }

    let result = flow
        .update(TRUST_KEY, at_stored, &disable, false, at(11))
        .await;
    let Ok(Gated::Applied(Audited { row, .. })) = result else {
        panic!("the disable is not applied: {result:?}");
    };
    assert_eq!(
        (row.status, row.revision),
        (Status::Disabled, stored.revision + 1)
    );
    let enable = PrincipalBindingChanges {
        status: Status::Enabled,
        ..disable.clone()
    };
    let before = written(pool).await;
    assert_misfit(
        registry_error(
            flow.update(TRUST_KEY, (&row.id, row.revision), &enable, true, at(12))
                .await,
        ),
        "enable",
    );
    assert_eq!(written(pool).await, before);

    let github = source(pool, GITHUB_SOURCE).await;
    let changes = TrustSourceChanges {
        status: Status::Disabled,
        ..unchanged(&github)
    };
    let result = flow.update_source(&github, &changes).await;
    let Ok(Gated::Applied(row)) = result else {
        panic!("the source disable is not applied: {result:?}");
    };
    assert_eq!(row.status, Status::Disabled);
    flow.db.drop([flow.pool]).await;
}
