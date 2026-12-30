//! The three decisions, run as ordinary Rust. Verus proves them against the
//! specifications beside the code; these cases check that the specifications
//! say what the requirements do.

mod approval;
mod exchange;
mod finish;
mod issuance;

use core::any::TypeId;

use crate::binding::{Binding, Claim, select_binding};
use crate::opaque::{
    AdminId, AssignmentId, Audience, BindingId, ClaimName, ClaimValue, Digest, DimensionName,
    DimensionValue, GrantId, GrantName, Issuer, Jti, KeyVersionId, OperationId, PolicyRevisionId,
    PrincipalId, ResourceServerId, Revision, ScopeToken, SourceId, TenantId,
};
use crate::predicate::{PolicyError, Problem, Profile, check_required, required_claims};
use crate::scope::{ScopeCeilings, ScopeRequest, resolve_scopes};

fn list(tokens: &[&str]) -> Vec<ScopeToken> {
    tokens
        .iter()
        .map(|token| ScopeToken::new(token.as_bytes().to_vec()))
        .collect()
}

/// The resolved tokens as strings of bytes, or `None` when refused.
fn resolved(
    request: &ScopeRequest,
    defaults: Option<&Vec<ScopeToken>>,
    within: &ScopeCeilings,
) -> Option<Vec<Vec<u8>>> {
    resolve_scopes(request, defaults, within)
        .ok()
        .map(|scopes| scopes.into_iter().map(|scope| scope.bytes).collect())
}

fn strings(tokens: &[&str]) -> Vec<Vec<u8>> {
    tokens
        .iter()
        .map(|token| token.as_bytes().to_vec())
        .collect()
}

/// Ceilings that each hold exactly `tokens`, for a direct grant.
fn ceilings(tokens: &[&str]) -> ScopeCeilings {
    ScopeCeilings {
        resource_server: list(tokens),
        assignment: list(tokens),
        grant: list(tokens),
        target_service: None,
    }
}

fn explicit(tokens: &[&str], within: &ScopeCeilings) -> Option<Vec<Vec<u8>>> {
    resolved(&ScopeRequest::Explicit(list(tokens)), None, within)
}

#[test]
fn an_explicit_request_takes_exactly_its_list_sorted_without_repeats() {
    let within = ceilings(&["a", "aa", "b", "c"]);
    assert_eq!(
        explicit(&["b", "aa", "b", "a", "aa"], &within),
        Some(strings(&["a", "aa", "b"]))
    );
    assert_eq!(
        explicit(&["c", "b", "a"], &within),
        Some(strings(&["a", "b", "c"]))
    );
}

#[test]
fn an_omitted_scope_takes_the_defaults_and_nothing_else() {
    let within = ceilings(&["read", "write"]);
    let defaults = list(&["read"]);
    let answer = resolved(&ScopeRequest::Omitted, Some(&defaults), &within);
    assert_eq!(answer, Some(strings(&["read"])));
    assert!(resolve_scopes(&ScopeRequest::Omitted, None, &within).is_err());
    assert!(resolve_scopes(&ScopeRequest::Omitted, Some(&Vec::new()), &within).is_err());
}

#[test]
fn an_empty_explicit_request_does_not_fall_back_to_the_defaults() {
    let defaults = list(&["read"]);
    let request = ScopeRequest::Explicit(Vec::new());
    assert!(resolve_scopes(&request, Some(&defaults), &ceilings(&["read"])).is_err());
}

#[test]
fn a_default_outside_a_ceiling_is_refused_not_trimmed() {
    let defaults = list(&["read", "write"]);
    let answer = resolve_scopes(
        &ScopeRequest::Omitted,
        Some(&defaults),
        &ceilings(&["read"]),
    );
    assert!(answer.is_err());
}

#[test]
fn each_ceiling_refuses_on_its_own() {
    for at in 0..4 {
        let mut within = ceilings(&["read", "write"]);
        within.target_service = Some(list(&["read", "write"]));
        match at {
            0 => within.resource_server = list(&["read"]),
            1 => within.assignment = list(&["read"]),
            2 => within.grant = list(&["read"]),
            _ => within.target_service = Some(list(&["read"])),
        }
        assert_eq!(explicit(&["read", "write"], &within), None, "ceiling {at}");
        assert_eq!(
            explicit(&["read"], &within),
            Some(strings(&["read"])),
            "ceiling {at}"
        );
    }
}

#[test]
fn a_target_service_with_no_scopes_refuses_everything() {
    let mut within = ceilings(&["read"]);
    within.target_service = Some(Vec::new());
    assert_eq!(explicit(&["read"], &within), None);
}

/// The bytes of RFC 6749 section 3.3, each of the 256 tried as a token.
#[test]
fn a_token_byte_is_visible_ascii_but_quote_and_backslash() {
    for byte in 0..=u8::MAX {
        let token = || vec![ScopeToken::new(vec![byte])];
        let within = ScopeCeilings {
            resource_server: token(),
            assignment: token(),
            grant: token(),
            target_service: None,
        };
        let answer = resolve_scopes(&ScopeRequest::Explicit(token()), None, &within);
        let valid = byte.is_ascii_graphic() && byte != b'"' && byte != b'\\';
        assert_eq!(answer.is_ok(), valid, "byte {byte:#04x}");
    }
    assert_eq!(explicit(&[""], &ceilings(&[""])), None);
    assert_eq!(explicit(&["a b"], &ceilings(&["a b"])), None);
}

/// The kinds are pairwise different types, so one identity cannot be passed
/// for another: an alias given another's kind would make two of these equal.
#[test]
fn each_identity_is_its_own_type() {
    let kinds = [
        TypeId::of::<AdminId>(),
        TypeId::of::<BindingId>(),
        TypeId::of::<ClaimName>(),
        TypeId::of::<ClaimValue>(),
        TypeId::of::<Digest>(),
        TypeId::of::<GrantId>(),
        TypeId::of::<GrantName>(),
        TypeId::of::<OperationId>(),
        TypeId::of::<PrincipalId>(),
        TypeId::of::<ResourceServerId>(),
        TypeId::of::<ScopeToken>(),
        TypeId::of::<TenantId>(),
        TypeId::of::<Audience>(),
        TypeId::of::<DimensionName>(),
        TypeId::of::<DimensionValue>(),
        TypeId::of::<Issuer>(),
        TypeId::of::<Jti>(),
        TypeId::of::<PolicyRevisionId>(),
        TypeId::of::<AssignmentId>(),
        TypeId::of::<KeyVersionId>(),
        TypeId::of::<SourceId>(),
    ];
    for (at, kind) in kinds.iter().enumerate() {
        assert!(
            !kinds[..at].contains(kind),
            "kind {at} repeats one before it"
        );
    }
}

fn claim(name: &[u8], value: &[u8]) -> Claim {
    Claim {
        name: ClaimName::new(name.to_vec()),
        value: ClaimValue::new(value.to_vec()),
    }
}

fn claims(pairs: &[(&str, &str)]) -> Vec<Claim> {
    pairs
        .iter()
        .map(|(name, value)| claim(name.as_bytes(), value.as_bytes()))
        .collect()
}

fn binding(id: &str, policy: &[(&str, &str)]) -> Binding {
    Binding {
        id: BindingId::new(id.as_bytes().to_vec()),
        policy: claims(policy),
        revision: Revision(1),
    }
}

fn allowlist(ids: &[&str]) -> Vec<BindingId> {
    ids.iter()
        .map(|id| BindingId::new(id.as_bytes().to_vec()))
        .collect()
}

/// The selected row's ID, `Some(None)` when none matches, and `None` for
/// malformed input.
fn select(allowed: &[&str], rows: &[Binding], evidence: &[Claim]) -> Option<Option<Vec<u8>>> {
    select_binding(&allowlist(allowed), rows, evidence)
        .ok()
        .map(|selected| selected.map(|row| row.id.bytes.clone()))
}

#[test]
fn the_selected_binding_is_the_row_itself() {
    let evidence = claims(&[("sub", "job")]);
    let rows = [
        binding("b", &[("sub", "job")]),
        binding("a", &[("sub", "job")]),
    ];
    let selected = select_binding(&allowlist(&["a", "b"]), &rows, &evidence);
    let row = selected.ok().flatten().expect("a row matches");
    assert!(std::ptr::eq(row, &rows[1]));
}

#[test]
fn the_matching_row_with_the_lowest_id_is_selected_in_any_order() {
    let evidence = claims(&[("sub", "job"), ("ref", "main")]);
    let ids = ["b", "a", "ab"];
    let mut rows: Vec<Binding> = ids
        .iter()
        .map(|id| binding(id, &[("sub", "job")]))
        .collect();
    for _ in 0..rows.len() {
        rows.rotate_left(1);
        assert_eq!(select(&ids, &rows, &evidence), Some(Some(b"a".to_vec())));
        rows.reverse();
        assert_eq!(select(&ids, &rows, &evidence), Some(Some(b"a".to_vec())));
        rows.reverse();
    }
}

#[test]
fn a_row_matches_only_when_every_predicate_is_met_exactly() {
    let evidence = claims(&[("sub", "job"), ("ref", "main")]);
    for (policy, met) in [
        (&[("sub", "job")][..], true),
        (&[("sub", "job"), ("ref", "main")], true),
        (&[], false),
        (&[("sub", "Job")], false),
        (&[("sub", "job ")], false),
        (&[("Sub", "job")], false),
        (&[("sub", "job"), ("ref", "dev")], false),
        (&[("sub", "job"), ("environment", "prod")], false),
        (&[("sub", "main")], false),
    ] {
        let rows = [binding("a", policy)];
        let expected = met.then(|| b"a".to_vec());
        assert_eq!(
            select(&["a"], &rows, &evidence),
            Some(expected),
            "{policy:?}"
        );
    }
}

#[test]
fn no_rows_select_nothing() {
    assert_eq!(select(&["a"], &[], &claims(&[("sub", "job")])), Some(None));
    assert_eq!(select(&[], &[], &[]), Some(None));
}

#[test]
fn malformed_input_is_refused_even_when_a_row_would_match() {
    let evidence = claims(&[("sub", "job")]);
    let good = || binding("a", &[("sub", "job")]);
    let repeated_name = binding("b", &[("sub", "job"), ("sub", "job")]);
    assert_eq!(select(&["a", "a"], &[good()], &evidence), None);
    assert_eq!(select(&["a"], &[good(), good()], &evidence), None);
    assert_eq!(select(&["b"], &[good()], &evidence), None);
    assert_eq!(
        select(&["a", "b"], &[good(), repeated_name], &evidence),
        None
    );
    let twice = claims(&[("sub", "job"), ("sub", "other")]);
    assert_eq!(select(&["a"], &[good()], &twice), None);
}

const PROFILES: [(Profile, &str); 3] = [
    (Profile::GithubProduction, "github_production"),
    (Profile::KubernetesProduction, "kubernetes_production"),
    (Profile::GenericProduction, "generic_production"),
];

/// The claim names the database check of `profile` requires, in the order of
/// its `?&` array in migration `0008`, which is the declared order.
fn database_claims(migration: &str, profile: &str) -> Vec<Vec<u8>> {
    let start = migration
        .find(&format!("profile <> '{profile}'"))
        .expect("the profile has a check");
    let check = &migration[start..];
    let keys = match check.find("?& ARRAY[") {
        Some(at) if !check[..at].contains("claim_match_policy ? '") => {
            let array = &check[at + "?& ARRAY[".len()..];
            &array[..array.find(']').expect("the array closes")]
        }
        _ => {
            let at = check.find("claim_match_policy ? '").expect("a single key");
            let key = &check[at + "claim_match_policy ? ".len()..];
            &key[..key[1..].find('\'').expect("the key closes") + 2]
        }
    };
    keys.split('\'')
        .skip(1)
        .step_by(2)
        .map(|key| key.as_bytes().to_vec())
        .collect()
}

#[test]
fn the_required_claims_are_those_migration_0008_checks() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../service/migrations/0008_binding_required_predicates.sql"
    );
    let migration = std::fs::read_to_string(path).expect("migration 0008 is readable");
    for (profile, name) in PROFILES {
        let required: Vec<Vec<u8>> = required_claims(&profile)
            .into_iter()
            .map(<[u8]>::to_vec)
            .collect();
        assert_eq!(required, database_claims(&migration, name), "{name}");
    }
}

/// The claim and problem reported, or `None` when the policy passes.
fn unmet(profile: &Profile, policy: &[Claim]) -> Option<(&'static [u8], bool)> {
    match check_required(profile, policy) {
        Ok(()) => None,
        Err(PolicyError::Unmet { claim, problem }) => {
            Some((claim, matches!(problem, Problem::Empty)))
        }
        Err(PolicyError::Malformed) => panic!("the policy is well formed"),
    }
}

#[test]
fn each_required_claim_missing_or_empty_is_reported() {
    for (profile, name) in PROFILES {
        let required = required_claims(&profile);
        let complete: Vec<Claim> = required.iter().map(|name| claim(name, b" ")).collect();
        assert_eq!(unmet(&profile, &complete), None, "{name}");
        for (at, unmet_claim) in required.iter().enumerate() {
            let mut missing = claims(&[("actor", "x")]);
            let mut empty = Vec::new();
            for (index, other) in complete.iter().enumerate() {
                let value = if index < at { "x" } else { "" };
                empty.push(claim(&other.name.bytes, value.as_bytes()));
                if index != at {
                    missing.push(claim(&other.name.bytes, &other.value.bytes));
                }
            }
            assert_eq!(
                unmet(&profile, &missing),
                Some((*unmet_claim, false)),
                "{name}"
            );
            assert_eq!(
                unmet(&profile, &empty),
                Some((*unmet_claim, true)),
                "{name}"
            );
        }
    }
}

/// The order is written out here, not read from `required_claims`: the
/// specification and the code could reorder their lists together.
#[test]
fn the_first_unmet_claim_follows_the_declared_order_not_the_policy_order() {
    let mut policy = claims(&[
        ("repository_owner_id", "1"),
        ("repository_id", "2"),
        ("event_name", ""),
        ("ref", "refs/heads/main"),
        ("environment", "prod"),
    ]);
    let expected = Some((&b"event_name"[..], true));
    assert_eq!(unmet(&Profile::GithubProduction, &policy), expected);
    policy.reverse();
    assert_eq!(unmet(&Profile::GithubProduction, &policy), expected);
}

#[test]
fn a_policy_naming_a_claim_twice_is_malformed() {
    let policy = claims(&[("sub", "a"), ("sub", "a")]);
    assert!(matches!(
        check_required(&Profile::GenericProduction, &policy),
        Err(PolicyError::Malformed)
    ));
}
