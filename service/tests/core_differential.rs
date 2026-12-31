//! The service's decisions and the verified core's (`skyoauth-core`,
//! AIP-0001 step 2) on the same in-memory facts: scope resolution, binding
//! selection and required predicates, the first two also as
//! `decide_exchange` takes them. No database and no production caller
//! of the core: this compares the two off the write path.
//!
//! Each case is written once as strings and converted to both inputs. The
//! cases are every combination within the small bounds each test states, so
//! a run is the same every time. The inputs only the core can be given
//! (repeated names and IDs, an allowlist) are tested apart, with what each
//! side answers.

use std::collections::BTreeMap;

use skyoauth_core::approval::{ActivationState, GrantMode, Status};
use skyoauth_core::binding::{
    Binding, Claim, is_github_issuer as core_is_github_issuer, select_binding,
};
use skyoauth_core::exchange::{
    AssertionProfile, AssignmentRow, Authority, BindingProfile as CoreBindingProfile, BindingRow,
    Decision, ExchangeRequest, GrantRefusal, GrantRow, PrincipalRow, PrincipalType, Proof, Refusal,
    ReplayFacts, ReplayMode, ResourceServerRow, SchemaDimension, ServiceRow, SourceRow, SourceType,
    TenantRow, VerifiedEvidence, VerifiedToken, decide_exchange,
};
use skyoauth_core::issuance::{Dimension, ExchangeMode};
use skyoauth_core::opaque::{BindingId, Microseconds, Opaque, Revision, ScopeToken, Seconds};
use skyoauth_core::predicate as core_predicate;
use skyoauth_core::scope as core_scope;
use skyoauth_service::persistence::registry::{
    BindingProfile, PredicateProblem, RegistryError, required_claims, validate_claim_match_policy,
};
use skyoauth_service::policy::{
    EligibleBinding, EligibleBindings, Evidence, ScopeCeilings, ScopeRequest, is_github_issuer,
    match_binding, resolve_scopes,
};

/// Every sequence of up to `length` of `alphabet`, repeats included.
fn sequences<T: Clone>(alphabet: &[T], length: usize) -> Vec<Vec<T>> {
    let mut all = vec![Vec::new()];
    let mut from = 0;
    for _ in 0..length {
        let to = all.len();
        for at in from..to {
            for item in alphabet {
                let mut next = all[at].clone();
                next.push(item.clone());
                all.push(next);
            }
        }
        from = to;
    }
    all
}

fn opaque<Kind>(text: &str) -> Opaque<Kind> {
    Opaque::new(text.as_bytes().to_vec())
}

// Scope resolution.

/// The facts of one scope decision.
#[derive(Debug, Clone, Default)]
struct Scopes<'a> {
    /// `None` is an omitted `scope`.
    request: Option<Vec<&'a str>>,
    defaults: Option<Vec<&'a str>>,
    resource_server: Vec<&'a str>,
    assignment: Vec<&'a str>,
    grant: Vec<&'a str>,
    target_service: Option<Vec<&'a str>>,
}

fn strings(list: &[&str]) -> Vec<String> {
    list.iter().map(|text| text.to_string()).collect()
}

fn tokens(list: &[&str]) -> Vec<ScopeToken> {
    list.iter().map(|text| opaque(text)).collect()
}

/// The answer of both sides, which must be the same: the resolved scopes, or
/// `None` for a refusal.
#[track_caller]
fn resolve(facts: &Scopes) -> Option<Vec<String>> {
    let old = resolve_scopes(
        &match &facts.request {
            None => ScopeRequest::Omitted,
            Some(list) => ScopeRequest::Explicit(strings(list)),
        },
        facts.defaults.as_deref().map(strings).as_deref(),
        &ScopeCeilings {
            resource_server: strings(&facts.resource_server),
            assignment: strings(&facts.assignment),
            grant: strings(&facts.grant),
            target_service: facts.target_service.as_deref().map(strings),
        },
    )
    .ok();
    let new = core_scope::resolve_scopes(
        &match &facts.request {
            None => core_scope::ScopeRequest::Omitted,
            Some(list) => core_scope::ScopeRequest::Explicit(tokens(list)),
        },
        facts.defaults.as_deref().map(tokens).as_ref(),
        &core_scope::ScopeCeilings {
            resource_server: tokens(&facts.resource_server),
            assignment: tokens(&facts.assignment),
            grant: tokens(&facts.grant),
            target_service: facts.target_service.as_deref().map(tokens),
        },
    )
    .ok()
    .map(|resolved| {
        resolved
            .into_iter()
            .map(|token| String::from_utf8(token.bytes).expect("a scope is ASCII"))
            .collect::<Vec<_>>()
    });
    assert_eq!(old, new, "{facts:?}");
    old
}

/// How many cases resolved and how many were refused.
#[derive(Default)]
struct Outcomes {
    resolved: usize,
    refused: usize,
}

impl Outcomes {
    fn count(&mut self, answer: Option<Vec<String>>) {
        match answer {
            Some(_) => self.resolved += 1,
            None => self.refused += 1,
        }
    }
}

/// Every request and every default list of up to three tokens, among them
/// two that are no `scope-token`, against ceilings that hold all, some or
/// none of them.
#[test]
fn scopes_agree_over_every_short_list() {
    let universe = ["a", "B", "a b", ""];
    let lists = sequences(&universe, 3);
    let optional: Vec<Option<Vec<&str>>> = std::iter::once(None)
        .chain(lists.into_iter().map(Some))
        .collect();
    let ceilings: [&[&str]; 4] = [&universe, &["a", "B"], &["a"], &[]];
    let mut outcomes = Outcomes::default();
    for request in &optional {
        for defaults in &optional {
            for ceiling in ceilings {
                outcomes.count(resolve(&Scopes {
                    request: request.clone(),
                    defaults: defaults.clone(),
                    resource_server: ceiling.to_vec(),
                    assignment: ceiling.to_vec(),
                    grant: ceiling.to_vec(),
                    target_service: None,
                }));
            }
        }
    }
    assert!(outcomes.resolved > 0 && outcomes.refused > 0);
}

/// Every choice of the four ceilings over two tokens that differ only in
/// case, the target service absent too, so each ceiling refuses on its own
/// and none takes one token for the other.
#[test]
fn scopes_agree_over_every_ceiling_choice() {
    let subsets: [Vec<&str>; 4] = [vec![], vec!["a"], vec!["A"], vec!["a", "A"]];
    let targets: Vec<Option<Vec<&str>>> = std::iter::once(None)
        .chain(subsets.iter().cloned().map(Some))
        .collect();
    let lists: Vec<Option<Vec<&str>>> = std::iter::once(None)
        .chain(sequences(&["a", "A"], 2).into_iter().map(Some))
        .collect();
    let mut outcomes = Outcomes::default();
    for resource_server in &subsets {
        for assignment in &subsets {
            for grant in &subsets {
                for target_service in &targets {
                    for request in &lists {
                        for defaults in &lists {
                            outcomes.count(resolve(&Scopes {
                                request: request.clone(),
                                defaults: defaults.clone(),
                                resource_server: resource_server.clone(),
                                assignment: assignment.clone(),
                                grant: grant.clone(),
                                target_service: target_service.clone(),
                            }));
                        }
                    }
                }
            }
        }
    }
    assert!(outcomes.resolved > 0 && outcomes.refused > 0);
}

/// Each ASCII character, and one beyond it, alone and inside a token, held
/// by every ceiling: the grammar alone decides.
#[test]
fn scopes_agree_on_the_token_grammar() {
    let mut outcomes = Outcomes::default();
    for character in (0u8..128).map(char::from).chain(['é']) {
        for token in [character.to_string(), format!("a{character}z")] {
            let held = vec![token.as_str()];
            outcomes.count(resolve(&Scopes {
                request: Some(held.clone()),
                resource_server: held.clone(),
                assignment: held.clone(),
                grant: held,
                ..Scopes::default()
            }));
        }
    }
    // 92 characters are token characters, in both positions.
    assert_eq!((outcomes.resolved, outcomes.refused), (184, 74));
}

// Binding selection.

type Claims<'a> = Vec<(&'a str, &'a str)>;

fn map(claims: &[(&str, &str)]) -> BTreeMap<String, String> {
    claims
        .iter()
        .map(|(name, value)| (name.to_string(), value.to_string()))
        .collect()
}

fn claim_list(claims: &[(&str, &str)]) -> Vec<Claim> {
    claims
        .iter()
        .map(|(name, value)| Claim {
            name: opaque(name),
            value: opaque(value),
        })
        .collect()
}

/// Every claim map over two names, each absent, empty, or one of two values
/// that differ only in case.
fn claim_maps() -> Vec<Claims<'static>> {
    let states = [None, Some(""), Some("x"), Some("X")];
    let mut maps = Vec::new();
    for first in states {
        for second in states {
            let claims = [("sub", first), ("ref", second)];
            maps.push(
                claims
                    .into_iter()
                    .filter_map(|(name, value)| Some((name, value?)))
                    .collect(),
            );
        }
    }
    maps
}

/// The selected row's place in the input.
#[derive(Debug, PartialEq, Eq)]
struct Selected(Option<usize>);

fn old_select(rows: &[(&str, Claims)], evidence: &[(&str, &str)]) -> Selected {
    let eligible: Vec<EligibleBinding> = rows
        .iter()
        .enumerate()
        .map(|(at, (id, policy))| EligibleBinding {
            id: id.to_string(),
            claim_match_policy: map(policy),
            revision: 10 + at as i64,
        })
        .collect();
    let evidence = Evidence::new(map(evidence));
    // The core's `select_binding` knows no source, so neither does this.
    let eligible = EligibleBindings::on_source("https://issuer.example", eligible);
    Selected(match_binding(&eligible, &evidence).map(|selected| {
        let at = eligible
            .iter()
            .position(|row| std::ptr::eq(row, selected))
            .expect("the selected binding is one of the input");
        assert_eq!(selected.id, rows[at].0);
        assert_eq!(selected.revision, 10 + at as i64);
        at
    }))
}

/// `None` is a refusal of the input.
fn core_select(
    allowed: &[&str],
    rows: &[(&str, Claims)],
    evidence: &[(&str, &str)],
) -> Option<Selected> {
    let allowed: Vec<BindingId> = allowed.iter().map(|id| opaque(id)).collect();
    let input: Vec<Binding> = rows
        .iter()
        .enumerate()
        .map(|(at, (id, policy))| Binding {
            id: opaque(id),
            policy: claim_list(policy),
            revision: Revision(10 + at as i64),
        })
        .collect();
    let selected = select_binding(&allowed, &input, &claim_list(evidence)).ok()?;
    Some(Selected(selected.map(|selected| {
        let at = input
            .iter()
            .position(|row| std::ptr::eq(row, selected))
            .expect("the selected binding is one of the input");
        assert_eq!(selected.id.bytes, rows[at].0.as_bytes());
        assert_eq!(selected.revision.0, 10 + at as i64);
        at
    })))
}

/// Every order of every choice of distinct `ids`, none included.
fn distinct_orders<'a>(ids: &[&'a str]) -> Vec<Vec<&'a str>> {
    let mut orders = sequences(ids, ids.len());
    orders.retain(|order| {
        order
            .iter()
            .enumerate()
            .all(|(at, id)| !order[..at].contains(id))
    });
    orders
}

/// Up to three rows with distinct IDs, in every order, every policy and
/// every evidence of [`claim_maps`]. Both sides select the same input row,
/// with its ID and revision, or none.
#[test]
fn bindings_agree_over_every_small_grant() {
    // Byte order is `B`, `a`, `ab`: not the order below, nor a
    // case-insensitive one.
    let ids = ["a", "ab", "B"];
    let maps = claim_maps();
    let orders = distinct_orders(&ids);
    // None, one, two and three of three.
    assert_eq!(orders.len(), 1 + 3 + 6 + 6);
    let places: Vec<usize> = (0..maps.len()).collect();
    let policies = sequences(&places, 3);
    let (mut selected, mut none) = (0, 0);
    for order in &orders {
        for chosen in policies.iter().filter(|chosen| chosen.len() == order.len()) {
            let rows: Vec<(&str, Claims)> = order
                .iter()
                .zip(chosen)
                .map(|(id, policy)| (*id, maps[*policy].clone()))
                .collect();
            for evidence in &maps {
                let old = old_select(&rows, evidence);
                // An allowlist wider than the rows changes nothing.
                let new = core_select(&ids, &rows, evidence);
                match old.0 {
                    Some(_) => selected += 1,
                    None => none += 1,
                }
                assert_eq!(Some(old), new, "{rows:?} {evidence:?}");
            }
        }
    }
    assert!(selected > 0 && none > 0);
}

/// What only the core is given: an allowlist, and rows or claims with a
/// repeated identity. It refuses each; the service's matching has no such
/// check, since its SQL and its maps keep these from arising.
#[test]
fn the_core_alone_refuses_repeats_and_unlisted_rows() {
    let policy: Claims = vec![("sub", "x")];
    let evidence: Claims = vec![("sub", "x")];
    let one = [("a", policy.clone())];
    assert_eq!(old_select(&one, &evidence), Selected(Some(0)));
    assert_eq!(
        core_select(&["a"], &one, &evidence),
        Some(Selected(Some(0)))
    );

    // A row outside the allowlist, and a repeated ID in the allowlist.
    assert_eq!(core_select(&["b"], &one, &evidence), None);
    assert_eq!(core_select(&["a", "a"], &one, &evidence), None);

    // Two rows with one ID: the service takes the first it meets.
    let twice = [("a", policy.clone()), ("a", policy.clone())];
    assert_eq!(old_select(&twice, &evidence), Selected(Some(0)));
    assert_eq!(core_select(&["a"], &twice, &evidence), None);

    // A claim named twice, in the evidence or in a policy. The service's
    // maps cannot hold it (its verifier is to reject it first), so only the
    // core is given the pair.
    let repeated: Claims = vec![("sub", "y"), ("sub", "x")];
    assert_eq!(core_select(&["a"], &one, &repeated), None);
    assert_eq!(core_select(&["a"], &[("a", repeated)], &evidence), None);
}

// Required predicates.

const PROFILES: [(BindingProfile, core_predicate::Profile); 3] = [
    (
        BindingProfile::GithubProduction,
        core_predicate::Profile::GithubProduction,
    ),
    (
        BindingProfile::KubernetesProduction,
        core_predicate::Profile::KubernetesProduction,
    ),
    (
        BindingProfile::GenericProduction,
        core_predicate::Profile::GenericProduction,
    ),
];

/// An unmet claim and whether it is empty, not missing.
type Unmet = Option<(&'static [u8], PredicateProblem)>;

#[track_caller]
fn check(
    (old_profile, new_profile): &(BindingProfile, core_predicate::Profile),
    policy: &[(&str, &str)],
) -> Unmet {
    let old = match validate_claim_match_policy(*old_profile, &map(policy)) {
        Ok(()) => None,
        Err(RegistryError::RequiredPredicate { claim, problem }) => {
            Some((claim.as_bytes(), problem))
        }
        Err(other) => panic!("{other:?}"),
    };
    let new = match core_predicate::check_required(new_profile, &claim_list(policy)) {
        Ok(()) => None,
        Err(core_predicate::PolicyError::Unmet { claim, problem }) => Some((
            claim,
            match problem {
                core_predicate::Problem::Missing => PredicateProblem::Missing,
                core_predicate::Problem::Empty => PredicateProblem::Empty,
            },
        )),
        Err(core_predicate::PolicyError::Malformed) => panic!("{policy:?} is well formed"),
    };
    assert_eq!(old, new, "{old_profile} {policy:?}");
    old
}

/// Each required claim of each profile missing, empty, blank or set, in
/// every combination, with and without a claim outside the set, in both
/// orders.
#[test]
fn required_predicates_agree_over_every_combination() {
    for profile in &PROFILES {
        let required = required_claims(profile.0);
        let core: Vec<&[u8]> = core_predicate::required_claims(&profile.1);
        assert!(required.iter().map(|claim| claim.as_bytes()).eq(core));

        let states = [None, Some(""), Some(" "), Some("v")];
        let (mut met, mut missing, mut empty) = (0, 0, 0);
        for chosen in sequences(&states, required.len())
            .into_iter()
            .filter(|chosen| chosen.len() == required.len())
        {
            let mut policy: Claims = required
                .iter()
                .zip(chosen)
                .filter_map(|(claim, value)| Some((*claim, value?)))
                .collect();
            for extra in [None, Some(("job_workflow_ref", ""))] {
                policy.extend(extra);
                match check(profile, &policy) {
                    None => met += 1,
                    Some((_, PredicateProblem::Missing)) => missing += 1,
                    Some((_, PredicateProblem::Empty)) => empty += 1,
                }
                policy.reverse();
                check(profile, &policy);
                policy.reverse();
                if extra.is_some() {
                    policy.pop();
                }
            }
        }
        assert!(met > 0 && missing > 0 && empty > 0, "{}", profile.0);
    }
}

/// A claim whose name differs from a required one by a byte is missing to
/// both.
#[test]
fn a_near_claim_name_meets_nothing() {
    for name in ["Sub", "sub ", "su", ""] {
        assert_eq!(
            check(&PROFILES[2], &[(name, "v")]),
            Some((&b"sub"[..], PredicateProblem::Missing))
        );
    }
}

/// A policy naming a claim twice reaches only the core, which refuses it.
#[test]
fn the_core_alone_refuses_a_repeated_claim_name() {
    // With the claim once, both pass it.
    assert_eq!(check(&PROFILES[2], &[("sub", "v")]), None);
    assert!(matches!(
        core_predicate::check_required(&PROFILES[2].1, &claim_list(&[("sub", ""), ("sub", "v")])),
        Err(core_predicate::PolicyError::Malformed)
    ));
}

// GitHub sources.

/// The service and the core classify the same issuers as GitHub sources:
/// the record's issuers, near misses of each, and every issuer of up to
/// four parts from pieces of them.
#[test]
fn github_issuers_agree() {
    let named = [
        "",
        "https://token.actions.githubusercontent.com",
        "https://token.actions.githubusercontent.com/",
        "https://token.actions.githubusercontent.com/octo-enterprise",
        "https://token.actions.githubusercontent.co",
        "https://token.actions.githubusercontent.comx",
        "https://token.actions.githubusercontent.com.example",
        "HTTPS://token.actions.githubusercontent.com",
        "http://token.actions.githubusercontent.com",
        "https://token.actions.octo.ghe.com",
        "https://token.actions.octo.ghe.com/",
        "https://token.actions.octo.ghe.com/slug",
        "https://token.actions..ghe.com",
        "https://token.actions.ghe.com",
        "https://token.actions.a.b.ghe.com",
        "https://token.actions.octo.ghe.com.example",
        "https://token.actions.octo.ghe.co",
        "https://example.com/token.actions.octo.ghe.com",
        "https://ghes.example/_services/token",
        "https://ghes.example/_services/token/",
        "https://ghes.example/_services/tokens",
        "/_services/token",
        "_services/token",
        "https://issuer.example",
    ];
    for issuer in named {
        assert_eq!(
            is_github_issuer(issuer),
            core_is_github_issuer(issuer.as_bytes()),
            "{issuer:?}"
        );
    }
    let pieces = [
        "https://token.actions.",
        "githubusercontent.com",
        "octo",
        ".ghe.com",
        "/",
        "/_services/token",
        "x",
    ];
    for parts in sequences(&pieces, 4) {
        let issuer = parts.concat();
        assert_eq!(
            is_github_issuer(&issuer),
            core_is_github_issuer(issuer.as_bytes()),
            "{issuer:?}"
        );
    }
}

// The exchange decision (V2), which selects and resolves for itself.

const GITHUB: &str = "https://token.actions.githubusercontent.com";

/// A direct exchange that holds every rule but what the case sets: the
/// source's issuer, the bindings (row `at` has revision `10 + at`), the
/// evidence, the requested and default scopes and the ceilings.
fn exchange(
    issuer: &str,
    rows: &[(&str, Claims)],
    evidence: &[(&str, &str)],
    scopes: &Scopes,
) -> Decision {
    let delegation = scopes.target_service.is_some();
    let dimensions = || {
        vec![Dimension {
            name: opaque("projects"),
            values: vec![opaque("a")],
        }]
    };
    let principal = |id: &str, kind| PrincipalRow {
        id: opaque(id),
        tenant: opaque("ten"),
        kind,
        status: Status::Enabled,
        revision: Revision(1),
    };
    let request = ExchangeRequest {
        mode: if delegation {
            ExchangeMode::Delegation
        } else {
            ExchangeMode::Direct
        },
        source: opaque("src"),
        grant: opaque("grant"),
        audience: opaque("api://backend"),
        scope: match &scopes.request {
            None => core_scope::ScopeRequest::Omitted,
            Some(list) => core_scope::ScopeRequest::Explicit(tokens(list)),
        },
    };
    let verified = VerifiedEvidence {
        source: opaque("src"),
        tenant: opaque("ten"),
        source_revision: Revision(1),
        claims: claim_list(evidence),
        proof: Proof::Token(VerifiedToken {
            exp: Seconds(2_000),
            jti: None,
            key_version: None,
        }),
    };
    let authority = Authority {
        tenant: Some(TenantRow {
            id: opaque("ten"),
            status: Status::Enabled,
            revision: Revision(1),
        }),
        source: Some(SourceRow {
            id: opaque("src"),
            tenant: opaque("ten"),
            kind: SourceType::OidcDiscovery,
            exact_issuer: opaque(issuer),
            assertion_profile: AssertionProfile::ReusableJwt,
            replay_mode: ReplayMode::Reusable,
            status: Status::Enabled,
            revision: Revision(1),
        }),
        grant: Some(GrantRow {
            id: opaque("grant"),
            tenant: opaque("ten"),
            actor: opaque("workload"),
            target_service: delegation.then(|| opaque("service")),
            mode: if delegation {
                GrantMode::Delegation
            } else {
                GrantMode::Direct
            },
            scopes: tokens(&scopes.grant),
            default_scopes: scopes.defaults.as_deref().map(tokens),
            resource_constraints: dimensions(),
            max_ttl: 300,
            valid_until: None,
            status: Status::Enabled,
            activation_state: ActivationState::NotRequired,
            allowed_binding_ids: rows.iter().map(|(id, _)| opaque(id)).collect(),
            resource_server_ids: vec![opaque("rs")],
            revision: Revision(1),
        }),
        actor: Some(principal("workload", PrincipalType::Workload)),
        service: scopes.target_service.as_deref().map(|ceiling| ServiceRow {
            id: opaque("service"),
            tenant: opaque("ten"),
            max_scopes: tokens(ceiling),
            max_resource_constraints: dimensions(),
            resource_server_ids: vec![opaque("rs")],
            status: Status::Enabled,
            revision: Revision(1),
        }),
        service_principal: delegation.then(|| principal("service", PrincipalType::Service)),
        bindings: rows
            .iter()
            .enumerate()
            .map(|(at, (id, policy))| BindingRow {
                binding: Binding {
                    id: opaque(id),
                    policy: claim_list(policy),
                    revision: Revision(10 + at as i64),
                },
                // Fits both of the issuers compared here, so the two
                // selections face the same bindings.
                profile: CoreBindingProfile::GithubProduction,
                tenant: opaque("ten"),
                source: opaque("src"),
                workload: opaque("workload"),
                status: Status::Enabled,
            })
            .collect(),
        resource_server: Some(ResourceServerRow {
            id: opaque("rs"),
            audience: opaque("api://backend"),
            allows_wif: true,
            scopes: tokens(&scopes.resource_server),
            schema: Some(vec![SchemaDimension {
                name: opaque("projects"),
                required: true,
            }]),
            status: Status::Enabled,
            revision: Revision(1),
        }),
        assignment: Some(AssignmentRow {
            id: opaque("assignment"),
            resource_server: opaque("rs"),
            tenant: opaque("ten"),
            allows_wif: true,
            allowed_scopes: tokens(&scopes.assignment),
            admits_version_1: true,
            status: Status::Enabled,
            revision: Revision(1),
        }),
        keyset: None,
        key_version: None,
    };
    decide_exchange(
        &request,
        &verified,
        &authority,
        Microseconds(1_000_000_000),
        opaque("jti"),
        &ReplayFacts { skew: 60 },
    )
}

/// On a GitHub source and on another, the decision selects the binding the
/// service's matcher does, with its revision: over pinned and unpinned
/// bindings in every order, and evidence of an ordinary and a reusable
/// workflow's job, some without the claims the GitHub rule reads.
#[test]
fn the_exchange_selects_the_binding_the_service_does() {
    let ordinary = "o/r/.github/workflows/w.yml@refs/heads/main";
    let reusable = "o/shared/.github/workflows/s.yml@v1";
    let policies: [Claims; 4] = [
        vec![("repository", "o/r")],
        vec![("job_workflow_ref", ordinary), ("repository", "o/r")],
        vec![("job_workflow_ref", reusable), ("repository", "o/r")],
        vec![("repository", "o/other")],
    ];
    let mut evidence = Vec::new();
    for job in [None, Some(""), Some(ordinary), Some(reusable)] {
        for workflow in [None, Some(""), Some(ordinary)] {
            let claims = [
                ("job_workflow_ref", job),
                ("repository", Some("o/r")),
                ("workflow_ref", workflow),
            ];
            evidence.push(
                claims
                    .into_iter()
                    .filter_map(|(name, value)| Some((name, value?)))
                    .collect::<Claims>(),
            );
        }
    }
    let scopes = Scopes {
        request: Some(vec!["a"]),
        resource_server: vec!["a"],
        assignment: vec!["a"],
        grant: vec!["a"],
        ..Scopes::default()
    };
    let (mut selected, mut none) = (0, 0);
    let mut orders = distinct_orders(&["b1", "b2", "b3"]);
    orders.retain(|order| order.len() == 3);
    assert_eq!(orders.len(), 6);
    for order in &orders {
        for first in &policies {
            for second in &policies {
                for third in &policies {
                    let rows = [
                        (order[0], first.clone()),
                        (order[1], second.clone()),
                        (order[2], third.clone()),
                    ];
                    for claims in &evidence {
                        for issuer in [GITHUB, "https://issuer.example"] {
                            let eligible = rows
                                .iter()
                                .enumerate()
                                .map(|(at, (id, policy))| EligibleBinding {
                                    id: id.to_string(),
                                    claim_match_policy: map(policy),
                                    revision: 10 + at as i64,
                                })
                                .collect();
                            let eligible = EligibleBindings::on_source(issuer, eligible);
                            let service = match_binding(&eligible, &Evidence::new(map(claims)))
                                .map(|binding| (binding.id.clone().into_bytes(), binding.revision));
                            let core = match exchange(issuer, &rows, claims, &scopes) {
                                Decision::Reusable(candidate) => {
                                    let binding = &candidate.dependencies().binding;
                                    Some((binding.id.bytes.clone(), binding.revision.0))
                                }
                                Decision::Refused(Refusal::Grant(GrantRefusal::Binding)) => None,
                                _ => panic!("another outcome: {issuer} {rows:?} {claims:?}"),
                            };
                            assert_eq!(service, core, "{issuer} {rows:?} {claims:?}");
                            match service {
                                Some(_) => selected += 1,
                                None => none += 1,
                            }
                        }
                    }
                }
            }
        }
    }
    assert!(selected > 0 && none > 0);
}

/// The decision issues the scopes both resolvers answer, and refuses the
/// scope when they do: every choice of the ceilings, the target service
/// absent too, and of the requested and default scopes, over two tokens that
/// differ only in case.
#[test]
fn the_exchange_issues_the_scopes_the_resolvers_answer() {
    let subsets: [Vec<&str>; 4] = [vec![], vec!["a"], vec!["A"], vec!["a", "A"]];
    let targets: Vec<Option<Vec<&str>>> = std::iter::once(None)
        .chain(subsets.iter().cloned().map(Some))
        .collect();
    let lists: Vec<Option<Vec<&str>>> = std::iter::once(None)
        .chain(sequences(&["a", "A"], 2).into_iter().map(Some))
        .collect();
    let rows = [("b1", vec![("sub", "x")])];
    let mut outcomes = Outcomes::default();
    for resource_server in &subsets {
        for assignment in &subsets {
            for grant in &subsets {
                for target_service in &targets {
                    for request in &lists {
                        for defaults in &lists {
                            let facts = Scopes {
                                request: request.clone(),
                                defaults: defaults.clone(),
                                resource_server: resource_server.clone(),
                                assignment: assignment.clone(),
                                grant: grant.clone(),
                                target_service: target_service.clone(),
                            };
                            let expected = resolve(&facts);
                            let decision =
                                exchange("https://issuer.example", &rows, &[("sub", "x")], &facts);
                            let issued = match decision {
                                Decision::Reusable(candidate) => Some(
                                    candidate
                                        .proposed()
                                        .scope
                                        .iter()
                                        .map(|token| {
                                            String::from_utf8(token.bytes.clone())
                                                .expect("a scope is ASCII")
                                        })
                                        .collect::<Vec<_>>(),
                                ),
                                Decision::Refused(Refusal::Scope) => None,
                                _ => panic!("another outcome: {facts:?}"),
                            };
                            assert_eq!(issued, expected, "{facts:?}");
                            outcomes.count(expected);
                        }
                    }
                }
            }
        }
    }
    assert!(outcomes.resolved > 0 && outcomes.refused > 0);
}
