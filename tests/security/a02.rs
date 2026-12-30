//! A02: GitHub event-context escalation. Expected: an otherwise-matching
//! non-push or missing event, and a wrong owner, repository, ref,
//! environment or workflow, are denied; a production binding cannot be
//! satisfied by pull request, dispatch, comment or `workflow_run` context
//! (tasks §8; T12.2, T12.7, T22.5, T52.2).
//!
//! **A02 M1a: these tests are the evidence of A02's implemented M1a stage
//! ("policy matcher decision over claim maps supplied as evidence ..."), on
//! the `scenarios-pg/x86_64` leg.** They test exactly that scope, with no
//! signed token: `registry::select_grant`, then `policy::match_binding`
//! (ADR-015 item 4 steps 1, 3 and 4; design section 5.3 and section 5.7; ADR-016 item 1)
//! against a real PostgreSQL, one fresh database per test, seeded through
//! the typed registry API by the shared fixture
//! (`tests/security/selection_fixture.rs`). Every test runs in both
//! tenants, for each of the four grants of a tenant, on both GitHub-issuer
//! sources (`src_gh` and `src_alt`), where each grant has exactly one
//! eligible `github_production` binding.
//!
//! **The evidence is an inferred shape, and nothing verifies it.**
//! `policy::Evidence` is a map of claim name to string value, which
//! `service/src/policy/matching.rs` marks inferred: "the verifier, T11.x,
//! does not exist yet, so this is the smallest shape matching needs". The
//! claim sets here are written by hand as the verified claims a GitHub
//! verifier is expected to hand over, not decoded from any token. That
//! verifier (T22.2: issuer, signature, audience and time; immutable owner
//! and repository IDs; explicit event, ref, environment, workflow and
//! reusable-workflow context) comes after the M1a gate (tasks, "Workload
//! federation (M2)"), and mock GitHub token issuance stays M2 (layout §4,
//! M1a row); both are tracked in M2. A real token's claim names, value
//! spellings and types (a number-valued ID, for instance) may differ from
//! these strings; when the verifier exists (T22.2, M2), these tables must
//! be rebuilt from its output.
//!
//! **The claim-mutation table.** The push claim set ([`PUSH_CLAIMS`]) is
//! the binding's policy, written out here and pinned against the stored
//! binding, so a fixture change fails these tests rather than move them:
//! a push to `refs/heads/main` of `example/release` (owner ID `123456`,
//! repository ID `987654`) in the `production` environment, by the
//! `deploy.yml` workflow at `refs/heads/main`. Each case changes or removes
//! only the claims it names and keeps every other claim equal, so each
//! negative is "otherwise matching" (T22.5): a real `pull_request` token
//! differs at least in `ref` as well as in the event, but then the `ref`
//! predicate alone would deny it and the `event_name` predicate would go
//! untested.
//! Every case runs on two bases: the push claim set with the ordinary
//! job's `job_workflow_ref` ([`bases`]), and the same with claims no
//! predicate names ([`UNNAMED_CLAIMS`]), as a real token has. Each test
//! first matches the unchanged base (the in-test control), so a no-match
//! can only come from the change.
//!
//! - **Positive.** The exact push claim set, and the same with unnamed
//!   claims, match the grant's own binding, as stored (ID, policy and
//!   revision) (`a02_pos_push_claims_match_the_push_binding`).
//! - **Negative.** Each is a `match_binding` call over the one-element
//!   list of the grant's eligible binding that gives no binding, `None`:
//!   `event_name` set to
//!   `pull_request` (`a02_neg_pull_request_against_push_binding`),
//!   `pull_request_target`
//!   (`a02_neg_pull_request_target_against_push_binding`),
//!   `workflow_dispatch` (`a02_neg_workflow_dispatch_against_push_binding`),
//!   `issue_comment` (`a02_neg_issue_comment_against_push_binding`) or
//!   `workflow_run` (`a02_neg_workflow_run_against_push_binding`);
//!   `event_name` absent or empty
//!   (`a02_neg_missing_event_name_against_push_binding`); the case variant
//!   `Push` (`a02_neg_event_name_case_variant_against_push_binding`); a
//!   wrong or absent owner ID, another owner in `repository`, or a
//!   same-named repository of another owner
//!   (`a02_neg_wrong_owner_against_push_binding`); a wrong or absent
//!   repository ID, another or absent repository name, or a sibling
//!   repository (`a02_neg_wrong_repo_against_push_binding`); another
//!   branch, a branch name that extends the bound one
//!   (`refs/heads/main-next`), a tag (`event_name` still `push`), a pull
//!   request merge ref, the short `main`, or no `ref`
//!   (`a02_neg_wrong_ref_against_push_binding`); another environment, one
//!   that extends the bound one (`production-preview`), a case variant or
//!   none (`a02_neg_wrong_environment_against_push_binding`); and another
//!   workflow file, the same file at another ref, at a ref that extends the
//!   bound one (`@refs/heads/main-next`) or in another repository, or no
//!   `workflow_ref` (`a02_neg_wrong_workflow_against_push_binding`).
//! - **Reusable-workflow identity.** A `github_production` binding that
//!   also pins `job_workflow_ref` (ADR-016 item 3; the optional predicate of
//!   `predicate.rs` `GITHUB_JOB_WORKFLOW_REF`) matches the exact pinned value
//!   as stored, and gives no binding for another reusable workflow, an
//!   absent or empty `job_workflow_ref`, a value that only extends the
//!   pinned one or a case variant. It is written through the registry API and
//!   matched directly, without `select_grant`, in both tenants
//!   (`a02_neg_reusable_workflow_identity_pinned_by_binding`).
//! - **Whitespace.** A `ref` or `event_name` padded with a space, a tab, a
//!   newline, a CRLF or a lone carriage return (`push\r`, a `ref` with a
//!   leading or trailing `\r`), before or after the bound value, gives no
//!   binding: no trimming, no stripping of `\r`
//!   (`a02_neg_whitespace_padded_claims_against_push_binding`).
//! - **Empty policy.** A binding with an empty `claim_match_policy`
//!   matches nothing, not the push claims, not an empty claim map, and it
//!   never displaces the grant's own binding when its ID sorts first. The
//!   registry refuses an empty policy on create and on update, for a
//!   `github_production` and a `generic_production` binding alike
//!   (`RequiredPredicate` for the profile's first required predicate,
//!   before any statement; the `0004` check stands behind it), and the
//!   refused update leaves the binding unchanged. So the empty binding is
//!   built by hand from the selected one
//!   (`a02_neg_empty_policy_binding_matches_nothing`).
//!
//! **T12.7's cross-actor clause.** T12.7 is one of A02's owners, and its
//! clause that an allowed-binding reference to another actor's binding is
//! rejected is tested by A50's M1a stage, which keeps those tests:
//! `a50_neg_grant_listing_another_actors_binding_is_refused` and
//! `a50_neg_adding_another_actors_binding_to_a_grant_is_refused`
//! (`tests/security/a50.rs`).
//!
//! Byte-wise exact comparison (the case-variant `event_name` and
//! environment, the short `main`, and the values that only extend the
//! bound ones, which a prefix match would accept) is ADR-016 item 1 and
//! design section 5.3: no case folding, prefix or wildcard. The textual
//! `repository` name is optional when a production binding is defined, and
//! A37 covers a binding that omits it
//! (`a37_pos_optional_predicate_omitted_is_unconstrained`); the fixture's
//! bindings name it, as well as `repository_id`, so here an absent
//! `repository` denies like any configured claim absent from the evidence
//! (T12.2, ADR-016 item 1). The generic near-miss matrices (case, trailing
//! space, near-miss claim names; whitespace on `ref` and `event_name` is
//! pinned above too) are A50's and the service tests'
//! (`service/tests/registry_selection.rs`); that a `github_production`
//! binding cannot omit its required predicates is A37's.
//!
//! **What this covers, and what it does not.** It covers the policy
//! matcher over hand-written claim maps: the mutation table above. The maps
//! are not verified signed-token output, so the M1a claim is the matcher's
//! decision over evidence supplied to it, not a claim about verified
//! tokens. Not covered here: the whole-token shape, since each case changes
//! only the claims it names, while a realistic `pull_request` token also
//! differs in `ref`, `event_name` and other claims; and a token whose
//! `job_workflow_ref` differs from its `workflow_ref` matched against a
//! binding that does not pin it (matching should require a pin then;
//! `predicate.rs` `GITHUB_JOB_WORKFLOW_REF`; A37 records the current
//! acceptance), which is T22.2's reusable-workflow context.
//!
//! Tracked in M2: signed-token verification and the claim shapes it
//! produces (T22.2), from whose output these maps must then be rebuilt,
//! with the whole-token shape and the reusable-workflow context;
//! mock GitHub token issuance (the GH harness component); the fork and
//! pull-request context of T22.5 beyond `event_name`; the exchange and its
//! wire denial (`invalid_grant`); and the live negative, the real token of
//! a `schedule` or `workflow_dispatch` run denied by the push-only binding
//! in `live-wif-negative`.

use std::collections::BTreeMap;

use skyoauth_service::{
    persistence::{
        PgPool,
        registry::{
            self, BindingProfile, NewPrincipalBinding, PredicateProblem, PrincipalBindingChanges,
            RegistryError, Selection, Status, select_grant,
        },
    },
    policy::{EligibleBinding, EligibleBindings, Evidence, match_binding},
};

use super::selection_fixture::{A, B, GRANTS, Grant, Side, Source, two_tenants};

/// The push claim set: the predicates of every `github_production` binding
/// of the fixture, a push to `main` of `example/release` in `production`.
/// Written out here, not read from the fixture.
const PUSH_CLAIMS: [(&str, &str); 7] = [
    ("repository_owner_id", "123456"),
    ("repository_id", "987654"),
    ("repository", "example/release"),
    ("event_name", "push"),
    ("ref", "refs/heads/main"),
    ("environment", "production"),
    (
        "workflow_ref",
        "example/release/.github/workflows/deploy.yml@refs/heads/main",
    ),
];

/// Claims of a push token that no predicate names.
const UNNAMED_CLAIMS: [(&str, &str); 3] = [
    ("sub", "repo:example/release:environment:production"),
    ("actor", "octocat"),
    ("run_id", "4711"),
];

/// The GitHub-issuer sources, each with one eligible `github_production`
/// binding per grant.
const GITHUB_SOURCES: [Source; 2] = [Source::Github, Source::Alt];

/// `bindings`, built by hand, as a selection on a GitHub-issuer source
/// carries them.
fn on_github(bindings: &[EligibleBinding]) -> EligibleBindings {
    EligibleBindings::on_source(
        "https://token.actions.githubusercontent.com",
        bindings.to_vec(),
    )
}

fn claims(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(claim, value)| (claim.to_string(), value.to_string()))
        .collect()
}

/// The bases every case is applied to: (name, claims). Each is an ordinary
/// job's push token: GitHub sends `job_workflow_ref`, equal to
/// `workflow_ref`, when no reusable workflow runs, and no push binding names
/// it (docs/proposals/m2-decision-record.md, "Bindings").
fn bases() -> [(&'static str, BTreeMap<String, String>); 2] {
    let mut push = claims(&PUSH_CLAIMS);
    push.insert("job_workflow_ref".into(), push["workflow_ref"].clone());
    let mut with_unnamed = push.clone();
    with_unnamed.extend(claims(&UNNAMED_CLAIMS));
    [
        ("exact push claims", push),
        ("push claims with unnamed claims", with_unnamed),
    ]
}

/// One change to a claim set.
#[derive(Clone, Copy, Debug)]
enum Change {
    /// Set the claim to this value.
    Set(&'static str, &'static str),
    /// Remove the claim.
    Remove(&'static str),
}

impl Change {
    fn claim(self) -> &'static str {
        match self {
            Self::Set(claim, _) | Self::Remove(claim) => claim,
        }
    }
}

/// A row of the claim-mutation table: a name and its changes.
type Case = (&'static str, &'static [Change]);

/// `base` with `changes` applied. The job stays an ordinary one: its
/// `job_workflow_ref` follows a changed `workflow_ref`, so that a case is
/// refused for its `workflow_ref` and not for a reusable workflow.
fn mutated(base: &BTreeMap<String, String>, changes: &[Change]) -> BTreeMap<String, String> {
    let mut claims = base.clone();
    for change in changes {
        match *change {
            Change::Set(claim, value) => {
                claims.insert(claim.into(), value.into());
            }
            Change::Remove(claim) => {
                claims.remove(claim);
            }
        }
    }
    if claims.get("workflow_ref") != base.get("workflow_ref") {
        match claims.get("workflow_ref").cloned() {
            Some(value) => claims.insert("job_workflow_ref".into(), value),
            None => claims.remove("job_workflow_ref"),
        };
    }
    claims
}

/// The claims whose value differs between `a` and `b`, present in one only
/// included.
fn differing(a: &BTreeMap<String, String>, b: &BTreeMap<String, String>) -> Vec<String> {
    let mut names: Vec<String> = a
        .keys()
        .chain(b.keys())
        .filter(|claim| a.get(*claim) != b.get(*claim))
        .cloned()
        .collect();
    names.sort();
    names.dedup();
    names
}

/// A grant of the fixture selected on a GitHub-issuer source, with the
/// stored binding it must match.
struct Target {
    /// Tenant, grant and source, for messages.
    label: String,
    selection: Selection,
    /// The stored binding as an eligible binding carries it.
    binding: EligibleBinding,
}

/// Selects `grant` of `side` on `source` and checks the fixture's
/// preconditions: the selection succeeds with exactly one eligible binding,
/// the grant's own, a stored, enabled `github_production` binding of the
/// grant's actor whose policy is exactly [`PUSH_CLAIMS`].
async fn target(pool: &PgPool, side: Side, grant: Grant, source: Source) -> Target {
    let label = format!("{} {} {}", side.tenant, side.id(grant.id), source.id(side));
    let selection = select_grant(
        pool,
        side.tenant,
        &side.id(grant.id),
        &source.id(side),
        grant.mode,
    )
    .await
    .unwrap_or_else(|err| panic!("{label}: {err:?}"));
    let stored =
        registry::get_principal_binding(pool, side.tenant, &side.id(grant.eligible_on(source)))
            .await
            .unwrap();
    assert_eq!(stored.profile, BindingProfile::GithubProduction, "{label}");
    assert_eq!(stored.status, Status::Enabled, "{label}");
    assert_eq!(
        stored.workload_principal_id,
        side.id(grant.actor),
        "{label}"
    );
    assert_eq!(stored.trust_source_id, source.id(side), "{label}");
    assert_eq!(stored.claim_match_policy, claims(&PUSH_CLAIMS), "{label}");
    assert_eq!(stored.claim_match_policy["event_name"], "push", "{label}");
    let binding = EligibleBinding {
        id: stored.id,
        claim_match_policy: stored.claim_match_policy,
        revision: stored.revision,
    };
    assert_eq!(
        selection.eligible_bindings,
        std::slice::from_ref(&binding),
        "{label}"
    );
    Target {
        label,
        selection,
        binding,
    }
}

/// Every grant of both tenants on both GitHub-issuer sources.
async fn targets(pool: &PgPool) -> Vec<Target> {
    let mut targets = Vec::new();
    for side in [A, B] {
        for grant in GRANTS {
            for source in GITHUB_SOURCES {
                targets.push(target(pool, side, grant, source).await);
            }
        }
    }
    targets
}

/// For every target and base: the unchanged base matches the target's
/// binding (the control), and each case, which differs from the base in
/// exactly the claims it names, matches nothing.
async fn assert_every_case_matches_nothing(cases: &[Case]) {
    let (db, pool) = two_tenants().await;
    let targets = targets(&pool).await;
    assert_eq!(targets.len(), 16);
    for target in &targets {
        let eligible = &target.selection.eligible_bindings;
        for (base_name, base) in bases() {
            let label = format!("{} {base_name}", target.label);
            assert_eq!(
                match_binding(eligible, &Evidence::new(base.clone())),
                Some(&target.binding),
                "{label}: control"
            );
            for (name, changes) in cases {
                let changed = mutated(&base, changes);
                let mut named: Vec<String> = changes
                    .iter()
                    .map(|change| change.claim().to_string())
                    .collect();
                if named.iter().any(|claim| claim == "workflow_ref") {
                    named.push("job_workflow_ref".to_owned());
                }
                named.sort();
                named.dedup();
                assert_eq!(differing(&base, &changed), named, "{label} {name}");
                assert_eq!(
                    match_binding(eligible, &Evidence::new(changed)),
                    None,
                    "{label} {name}"
                );
            }
        }
    }
    db.drop([pool]).await;
}

/// The exact push claim set, and the same with claims no predicate names,
/// match the grant's own push binding, as stored, for every grant of both
/// tenants on both GitHub-issuer sources.
#[tokio::test]
async fn a02_pos_push_claims_match_the_push_binding() {
    let (db, pool) = two_tenants().await;
    let targets = targets(&pool).await;
    assert_eq!(targets.len(), 16);
    for target in &targets {
        for (base_name, base) in bases() {
            assert_eq!(base["event_name"], "push");
            assert_eq!(
                match_binding(&target.selection.eligible_bindings, &Evidence::new(base)),
                Some(&target.binding),
                "{} {base_name}",
                target.label
            );
        }
    }
    db.drop([pool]).await;
}

#[tokio::test]
async fn a02_neg_pull_request_against_push_binding() {
    assert_every_case_matches_nothing(&[(
        "pull_request",
        &[Change::Set("event_name", "pull_request")],
    )])
    .await;
}

#[tokio::test]
async fn a02_neg_pull_request_target_against_push_binding() {
    assert_every_case_matches_nothing(&[(
        "pull_request_target",
        &[Change::Set("event_name", "pull_request_target")],
    )])
    .await;
}

#[tokio::test]
async fn a02_neg_workflow_dispatch_against_push_binding() {
    assert_every_case_matches_nothing(&[(
        "workflow_dispatch",
        &[Change::Set("event_name", "workflow_dispatch")],
    )])
    .await;
}

#[tokio::test]
async fn a02_neg_issue_comment_against_push_binding() {
    assert_every_case_matches_nothing(&[(
        "issue_comment",
        &[Change::Set("event_name", "issue_comment")],
    )])
    .await;
}

#[tokio::test]
async fn a02_neg_workflow_run_against_push_binding() {
    assert_every_case_matches_nothing(&[(
        "workflow_run",
        &[Change::Set("event_name", "workflow_run")],
    )])
    .await;
}

#[tokio::test]
async fn a02_neg_missing_event_name_against_push_binding() {
    assert_every_case_matches_nothing(&[
        ("event_name absent", &[Change::Remove("event_name")]),
        ("event_name empty", &[Change::Set("event_name", "")]),
    ])
    .await;
}

#[tokio::test]
async fn a02_neg_event_name_case_variant_against_push_binding() {
    assert_every_case_matches_nothing(&[(
        "case-variant event_name",
        &[Change::Set("event_name", "Push")],
    )])
    .await;
}

#[tokio::test]
async fn a02_neg_wrong_owner_against_push_binding() {
    assert_every_case_matches_nothing(&[
        (
            "other owner ID",
            &[Change::Set("repository_owner_id", "654321")],
        ),
        ("owner ID absent", &[Change::Remove("repository_owner_id")]),
        (
            "other owner in repository",
            &[Change::Set("repository", "attacker/release")],
        ),
        (
            "same-named repository of another owner",
            &[
                Change::Set("repository_owner_id", "654321"),
                Change::Set("repository_id", "135791"),
                Change::Set("repository", "attacker/release"),
                Change::Set(
                    "workflow_ref",
                    "attacker/release/.github/workflows/deploy.yml@refs/heads/main",
                ),
            ],
        ),
    ])
    .await;
}

#[tokio::test]
async fn a02_neg_wrong_repo_against_push_binding() {
    assert_every_case_matches_nothing(&[
        (
            "other repository ID",
            &[Change::Set("repository_id", "987655")],
        ),
        ("repository ID absent", &[Change::Remove("repository_id")]),
        ("repository name absent", &[Change::Remove("repository")]),
        (
            "other repository name",
            &[Change::Set("repository", "example/release-fork")],
        ),
        (
            "sibling repository of the same owner",
            &[
                Change::Set("repository_id", "975318"),
                Change::Set("repository", "example/tools"),
                Change::Set(
                    "workflow_ref",
                    "example/tools/.github/workflows/deploy.yml@refs/heads/main",
                ),
            ],
        ),
    ])
    .await;
}

#[tokio::test]
async fn a02_neg_wrong_ref_against_push_binding() {
    assert_every_case_matches_nothing(&[
        ("other branch", &[Change::Set("ref", "refs/heads/dev")]),
        (
            "branch name that extends the bound one",
            &[Change::Set("ref", "refs/heads/main-next")],
        ),
        ("tag push", &[Change::Set("ref", "refs/tags/v1.0.0")]),
        (
            "pull request merge ref",
            &[Change::Set("ref", "refs/pull/1/merge")],
        ),
        ("short branch name", &[Change::Set("ref", "main")]),
        ("ref absent", &[Change::Remove("ref")]),
    ])
    .await;
}

#[tokio::test]
async fn a02_neg_wrong_environment_against_push_binding() {
    assert_every_case_matches_nothing(&[
        (
            "other environment",
            &[Change::Set("environment", "staging")],
        ),
        (
            "environment that extends the bound one",
            &[Change::Set("environment", "production-preview")],
        ),
        (
            "case-variant environment",
            &[Change::Set("environment", "Production")],
        ),
        ("environment absent", &[Change::Remove("environment")]),
    ])
    .await;
}

#[tokio::test]
async fn a02_neg_wrong_workflow_against_push_binding() {
    assert_every_case_matches_nothing(&[
        (
            "other workflow file",
            &[Change::Set(
                "workflow_ref",
                "example/release/.github/workflows/other.yml@refs/heads/main",
            )],
        ),
        (
            "same workflow at another ref",
            &[Change::Set(
                "workflow_ref",
                "example/release/.github/workflows/deploy.yml@refs/heads/dev",
            )],
        ),
        (
            "same workflow at a ref that extends the bound one",
            &[Change::Set(
                "workflow_ref",
                "example/release/.github/workflows/deploy.yml@refs/heads/main-next",
            )],
        ),
        (
            "same workflow path in another repository",
            &[Change::Set(
                "workflow_ref",
                "example/tools/.github/workflows/deploy.yml@refs/heads/main",
            )],
        ),
        ("workflow_ref absent", &[Change::Remove("workflow_ref")]),
    ])
    .await;
}

/// The reusable-workflow identity a binding pins in
/// [`a02_neg_reusable_workflow_identity_pinned_by_binding`].
const JOB_WORKFLOW_REF: &str = "example/release/.github/workflows/reusable.yml@refs/heads/main";

/// A `github_production` binding that pins `job_workflow_ref` (ADR-016
/// item 3; the optional predicate of `predicate.rs`
/// `GITHUB_JOB_WORKFLOW_REF`) in addition to the push claim set matches
/// only a token whose `job_workflow_ref` is exactly the pinned value: a
/// different, absent, empty, case-variant or only-extended value gives no
/// binding, in both tenants. A token that carries the pinned value but no
/// `workflow_ref` gives none either. The binding is written through the
/// registry API and matched directly (`policy::match_binding`), without
/// `select_grant`, since the shared fixture's grants list only its own
/// bindings. The control is the pinned value, which matches the binding as
/// stored.
#[tokio::test]
async fn a02_neg_reusable_workflow_identity_pinned_by_binding() {
    let (db, pool) = two_tenants().await;
    for side in [A, B] {
        let mut policy = claims(&PUSH_CLAIMS);
        policy.insert("job_workflow_ref".into(), JOB_WORKFLOW_REF.into());
        registry::test_support::create_principal_binding(
            &pool,
            &NewPrincipalBinding {
                id: side.id("bnd_a02_reusable"),
                tenant_id: side.tenant.into(),
                name: "a02-reusable".into(),
                trust_source_id: Source::Github.id(side),
                profile: BindingProfile::GithubProduction,
                claim_match_policy: policy,
                workload_principal_id: side.id("wld_a"),
                status: Status::Enabled,
            },
        )
        .await
        .unwrap();
        let stored =
            registry::get_principal_binding(&pool, side.tenant, &side.id("bnd_a02_reusable"))
                .await
                .unwrap();
        assert_eq!(
            stored.claim_match_policy["job_workflow_ref"], JOB_WORKFLOW_REF,
            "{}",
            side.tenant
        );
        let binding = EligibleBinding {
            id: stored.id,
            claim_match_policy: stored.claim_match_policy,
            revision: stored.revision,
        };
        let eligible = &on_github(std::slice::from_ref(&binding));
        for (base_name, base) in bases() {
            let label = format!("{} {base_name}", side.tenant);
            let with = |change: Option<&str>| {
                let mut claims = base.clone();
                match change {
                    Some(value) => claims.insert("job_workflow_ref".into(), value.into()),
                    None => claims.remove("job_workflow_ref"),
                };
                Evidence::new(claims)
            };
            assert_eq!(
                match_binding(eligible, &with(Some(JOB_WORKFLOW_REF))),
                Some(&binding),
                "{label}: control"
            );
            let mut without_workflow_ref = base.clone();
            without_workflow_ref.insert("job_workflow_ref".into(), JOB_WORKFLOW_REF.into());
            without_workflow_ref.remove("workflow_ref");
            assert_eq!(
                match_binding(eligible, &Evidence::new(without_workflow_ref)),
                None,
                "{label} workflow_ref absent"
            );
            let longer = format!("{JOB_WORKFLOW_REF}2");
            let upper = JOB_WORKFLOW_REF.to_uppercase();
            for (name, value) in [
                (
                    "a different reusable workflow",
                    Some("example/release/.github/workflows/other.yml@refs/heads/main"),
                ),
                ("absent", None),
                ("empty", Some("")),
                ("only extends the pinned value", Some(longer.as_str())),
                ("case variant", Some(upper.as_str())),
            ] {
                assert_eq!(
                    match_binding(eligible, &with(value)),
                    None,
                    "{label} {name}"
                );
            }
        }
    }
    db.drop([pool]).await;
}

/// Whitespace in a claim value is significant: a `ref` or `event_name`
/// padded with a space, a tab, a newline, a CRLF or a lone carriage return
/// (`push\r`, a `ref` with a leading or trailing `\r`), before or after the
/// bound value, gives no binding (byte-wise comparison with no trimming and
/// no stripping, ADR-016 item 1). The exact values match (the in-test control),
/// for every grant of both tenants on both GitHub-issuer sources.
#[tokio::test]
async fn a02_neg_whitespace_padded_claims_against_push_binding() {
    assert_every_case_matches_nothing(&[
        (
            "ref with a trailing space",
            &[Change::Set("ref", "refs/heads/main ")],
        ),
        (
            "ref with a leading tab",
            &[Change::Set("ref", "\trefs/heads/main")],
        ),
        (
            "ref with a trailing newline",
            &[Change::Set("ref", "refs/heads/main\n")],
        ),
        (
            "event_name with a leading space",
            &[Change::Set("event_name", " push")],
        ),
        (
            "event_name with a trailing tab",
            &[Change::Set("event_name", "push\t")],
        ),
        (
            "event_name with a trailing CRLF",
            &[Change::Set("event_name", "push\r\n")],
        ),
        // A lone carriage return: a matcher that strips `\r` from the
        // evidence would accept these, while the CRLF above, which keeps a
        // newline after stripping, would not show it.
        (
            "event_name with a trailing carriage return",
            &[Change::Set("event_name", "push\r")],
        ),
        (
            "ref with a trailing carriage return",
            &[Change::Set("ref", "refs/heads/main\r")],
        ),
        (
            "ref with a leading carriage return",
            &[Change::Set("ref", "\rrefs/heads/main")],
        ),
        (
            "ref and event_name both padded",
            &[
                Change::Set("ref", " refs/heads/main"),
                Change::Set("event_name", "push "),
            ],
        ),
    ])
    .await;
}

/// A binding whose `claim_match_policy` is empty matches no evidence: not
/// the push claim set, not the same with unnamed claims, not an empty claim
/// map, and, listed next to the grant's own binding with an ID that sorts
/// before it, it never displaces it. The registry never stores such a
/// binding: an empty policy is refused, for a `github_production` binding
/// on `src_gh` and a `generic_production` binding on `src_gen` alike, on
/// create and on update (of the grant's own binding on that source) with
/// `RequiredPredicate` for the first predicate the profile requires, before
/// any statement runs, and writes nothing: no binding is created, and the
/// updated one is unchanged; the `0004` check that refuses `'{}'` stands
/// behind it. So the empty binding is built by hand, from the grant's own
/// selected binding with its policy removed. Control: the same binding with
/// its stored policy matches. Every grant of both tenants on both
/// GitHub-issuer sources.
#[tokio::test]
async fn a02_neg_empty_policy_binding_matches_nothing() {
    let (db, pool) = two_tenants().await;
    // The registry refuses an empty policy, on create and on update.
    for side in [A, B] {
        for (profile, source) in [
            (BindingProfile::GithubProduction, Source::Github),
            (BindingProfile::GenericProduction, Source::Generic),
        ] {
            let case = format!("{} {profile:?}", side.tenant);
            let id = side.id("bnd_a02_empty");
            let result = registry::test_support::create_principal_binding(
                &pool,
                &NewPrincipalBinding {
                    id: id.clone(),
                    tenant_id: side.tenant.into(),
                    name: "a02-empty".into(),
                    trust_source_id: source.id(side),
                    profile,
                    claim_match_policy: BTreeMap::new(),
                    workload_principal_id: side.id("wld_a"),
                    status: Status::Enabled,
                },
            )
            .await;
            assert_empty_policy_refused(result, profile, &case);
            assert!(
                matches!(
                    registry::get_principal_binding(&pool, side.tenant, &id).await,
                    Err(RegistryError::NotFound)
                ),
                "{case}"
            );
        }
        // The grant's own binding on each source: `github_production` on
        // `src_gh`, `generic_production` on `src_gen`.
        for (profile, source) in [
            (BindingProfile::GithubProduction, Source::Github),
            (BindingProfile::GenericProduction, Source::Generic),
        ] {
            let case = format!("{} {profile:?} update", side.tenant);
            let own = side.id(GRANTS[0].eligible_on(source));
            let stored = registry::get_principal_binding(&pool, side.tenant, &own)
                .await
                .unwrap();
            assert_eq!(stored.profile, profile, "{case}");
            assert_eq!(stored.trust_source_id, source.id(side), "{case}");
            assert!(!stored.claim_match_policy.is_empty(), "{case}");
            let result = registry::test_support::update_principal_binding(
                &pool,
                side.tenant,
                &own,
                stored.revision,
                &PrincipalBindingChanges {
                    name: stored.name.clone(),
                    profile: stored.profile,
                    claim_match_policy: BTreeMap::new(),
                    status: stored.status,
                },
            )
            .await;
            assert_empty_policy_refused(result, profile, &case);
            assert_eq!(
                registry::get_principal_binding(&pool, side.tenant, &own)
                    .await
                    .unwrap(),
                stored,
                "{case}"
            );
        }
    }

    let targets = targets(&pool).await;
    assert_eq!(targets.len(), 16);
    for target in &targets {
        let empty = EligibleBinding {
            claim_match_policy: BTreeMap::new(),
            ..target.binding.clone()
        };
        // Sorts before the grant's own binding, so a matcher that let it
        // match would pick it.
        let empty_first = EligibleBinding {
            id: "bnd_0_0_empty".into(),
            ..empty.clone()
        };
        assert!(empty_first.id.as_bytes() < target.binding.id.as_bytes());
        let mut evidences: Vec<(&str, BTreeMap<String, String>)> = bases().into_iter().collect();
        evidences.push(("no claims", BTreeMap::new()));
        for (name, claims) in evidences {
            let label = format!("{} {name}", target.label);
            let evidence = Evidence::new(claims.clone());
            assert_eq!(
                match_binding(&on_github(std::slice::from_ref(&empty)), &evidence),
                None,
                "{label}"
            );
            assert!(!empty.matches(&evidence), "{label}");
            // Control: the same binding with its stored policy matches every
            // base, and nothing matches no claims.
            let expected = (!claims.is_empty()).then_some(&target.binding);
            assert_eq!(
                match_binding(&on_github(std::slice::from_ref(&target.binding)), &evidence),
                expected,
                "{label}: control"
            );
            let both = on_github(&[empty_first.clone(), target.binding.clone()]);
            assert_eq!(
                match_binding(&both, &evidence),
                expected.map(|_| &both[1]),
                "{label}: beside the grant's own"
            );
        }
    }
    db.drop([pool]).await;
}

/// The registry's refusal of an empty policy for `profile`: the first
/// predicate it requires, missing.
#[track_caller]
fn assert_empty_policy_refused<T: std::fmt::Debug>(
    result: Result<T, RegistryError>,
    profile: BindingProfile,
    case: &str,
) {
    match result {
        Err(RegistryError::RequiredPredicate { claim, problem }) => assert_eq!(
            (claim, problem),
            (
                registry::required_claims(profile)[0],
                PredicateProblem::Missing
            ),
            "{case}"
        ),
        other => panic!("{case}: expected RequiredPredicate: {other:?}"),
    }
}
