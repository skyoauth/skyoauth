//! Binding matching for the workload exchange (ADR-015 item 4 steps 3 and
//! 4; design section 5.7; T12.3; groundwork for T12.7 and T21.4;
//! conformance A25 and A50): the matching half of step 3, and step 4.
//! `select_grant` (in `persistence::registry`) loads a grant's eligible
//! bindings; [`match_binding`] picks the one that the verified evidence
//! matches.
//!
//! This module is pure: it reads nothing and writes nothing.
//!
//! # Matching
//!
//! A binding matches when every predicate of its `claim_match_policy` is a
//! claim of the evidence with exactly the same string: predicates are
//! ANDed, a configured claim absent from the evidence is a non-match, and
//! strings compare byte for byte, with no regex, wildcard, case folding,
//! trimming or Unicode normalization (ADR-016 item 1; design section 5.3).
//! Claims of the evidence that no predicate names are ignored. A binding
//! with an empty policy matches nothing (inferred: the schema forbids an
//! empty policy since `0004`, and matching fails closed if one is loaded).
//!
//! Among the matching eligible bindings, the one with the byte-wise lowest
//! ID is selected, for provenance (step 4; inferred: "stable ID ordering"
//! taken as ascending byte order, the order the registry lists IDs in).
//! [`match_binding`] picks that minimum itself, so for bindings with
//! unique IDs it does not rely on the order of its input; the eligible
//! bindings of a `Selection` have unique IDs (one grant, and its list
//! has one row per binding: `PRIMARY KEY (grant_id, binding_id)`). Only
//! that binding is returned: the predicates or permissions of
//! the others are never unioned with it, and when none matches there is no
//! fallback to any other binding. The returned binding carries its ID and
//! revision, which the caller records as the selected binding of the
//! decision.
//!
//! # GitHub sources
//!
//! On a GitHub source a binding matches only evidence that carries a
//! nonempty `job_workflow_ref`, and, when that differs from the evidence's
//! `workflow_ref` (a reusable workflow's job, or no `workflow_ref`), only if
//! the binding pins `job_workflow_ref` (docs/proposals/m2-decision-record.md,
//! "Bindings"; #588). The rule applies to each binding before the least ID
//! is chosen, so a binding it refuses is never selected. A source is a
//! GitHub source by its exact issuer alone ([`is_github_issuer`], the same
//! classification as the verified core's `binding::is_github_issuer`, which
//! `tests/core_differential.rs` compares it with): GitHub's issuer on
//! github.com with or without a path, a GHE.com issuer, or one ending in
//! `/_services/token`.
//! [`match_binding`] takes only [`EligibleBindings`], which carry that
//! classification of their source, so no list of bindings is matched without
//! naming the source's issuer.

use std::{
    collections::BTreeMap,
    fmt,
    ops::{Deref, DerefMut},
};

/// A binding eligible for a selected grant: listed by it, of its tenant
/// and actor, on the selected source and enabled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EligibleBinding {
    pub id: String,
    /// ANDed exact-string predicates, claim name to value.
    pub claim_match_policy: BTreeMap<String, String>,
    /// The binding's revision, for the decision's provenance.
    pub revision: i64,
}

impl EligibleBinding {
    /// Whether `evidence` has every predicate of the policy with exactly
    /// its value. An empty policy matches nothing (inferred).
    pub fn matches(&self, evidence: &Evidence) -> bool {
        !self.claim_match_policy.is_empty()
            && self
                .claim_match_policy
                .iter()
                .all(|(claim, value)| evidence.get(claim) == Some(value.as_str()))
    }
}

/// The claims of a proof verified at the selected source, claim name to
/// string value (inferred: the verifier, T11.x, does not exist yet, so this
/// is the smallest shape matching needs). Its `Debug` text lists the claim
/// names, never their values.
///
/// A map keeps one value per claim name, so the verifier (T11.x) must
/// reject a proof with a duplicate claim name before it builds `Evidence`;
/// that is the verifier task's responsibility, not this type's.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Evidence {
    claims: BTreeMap<String, String>,
}

impl Evidence {
    /// Evidence of exactly `claims`.
    pub fn new(claims: BTreeMap<String, String>) -> Self {
        Self { claims }
    }

    /// The value of `claim`, if the evidence has it.
    pub fn get(&self, claim: &str) -> Option<&str> {
        self.claims.get(claim).map(String::as_str)
    }
}

impl<K: Into<String>, V: Into<String>> FromIterator<(K, V)> for Evidence {
    fn from_iter<I: IntoIterator<Item = (K, V)>>(iter: I) -> Self {
        Self::new(
            iter.into_iter()
                .map(|(claim, value)| (claim.into(), value.into()))
                .collect(),
        )
    }
}

impl fmt::Debug for Evidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Evidence")
            .field("claims", &self.claims.keys().collect::<Vec<_>>())
            .finish()
    }
}

/// The eligible bindings of a selected grant, with whether its source is a
/// GitHub source (see the module docs). They read as a slice of bindings,
/// and compare equal to a list of the same bindings in the same order.
#[derive(Clone, PartialEq, Eq)]
pub struct EligibleBindings {
    bindings: Vec<EligibleBinding>,
    github_source: bool,
}

impl EligibleBindings {
    /// `bindings`, eligible on a source whose exact issuer is
    /// `exact_issuer`.
    pub fn on_source(exact_issuer: &str, bindings: Vec<EligibleBinding>) -> Self {
        Self {
            bindings,
            github_source: is_github_issuer(exact_issuer),
        }
    }

    /// The bindings, in their order.
    pub fn as_slice(&self) -> &[EligibleBinding] {
        &self.bindings
    }

    /// Whether the source is a GitHub source, whose bindings match only
    /// under the GitHub rule.
    pub fn on_github_source(&self) -> bool {
        self.github_source
    }
}

impl Deref for EligibleBindings {
    type Target = [EligibleBinding];

    fn deref(&self) -> &[EligibleBinding] {
        &self.bindings
    }
}

impl DerefMut for EligibleBindings {
    fn deref_mut(&mut self) -> &mut [EligibleBinding] {
        &mut self.bindings
    }
}

impl<'a> IntoIterator for &'a EligibleBindings {
    type Item = &'a EligibleBinding;
    type IntoIter = std::slice::Iter<'a, EligibleBinding>;

    fn into_iter(self) -> Self::IntoIter {
        self.bindings.iter()
    }
}

impl fmt::Debug for EligibleBindings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EligibleBindings")
            .field("github_source", &self.github_source)
            .field("bindings", &self.bindings)
            .finish()
    }
}

impl PartialEq<[EligibleBinding]> for EligibleBindings {
    fn eq(&self, other: &[EligibleBinding]) -> bool {
        self.bindings == other
    }
}

impl PartialEq<&[EligibleBinding]> for EligibleBindings {
    fn eq(&self, other: &&[EligibleBinding]) -> bool {
        self.bindings == *other
    }
}

impl PartialEq<Vec<EligibleBinding>> for EligibleBindings {
    fn eq(&self, other: &Vec<EligibleBinding>) -> bool {
        self.bindings == *other
    }
}

impl<const N: usize> PartialEq<[EligibleBinding; N]> for EligibleBindings {
    fn eq(&self, other: &[EligibleBinding; N]) -> bool {
        self.bindings == other
    }
}

/// Whether a source with exact issuer `exact_issuer` is a GitHub source
/// (docs/proposals/m2-decision-record.md, "Bindings"): exactly
/// `https://token.actions.githubusercontent.com`, or it followed by a path
/// (an enterprise slug); `https://token.actions.<subdomain>.ghe.com`, with
/// or without a path, the subdomain one or more bytes none of them `/`; or
/// ending in `/_services/token`. Bytes compare exactly: no case folding.
pub fn is_github_issuer(exact_issuer: &str) -> bool {
    const GITHUB: &str = "https://token.actions.githubusercontent.com";
    if exact_issuer
        .strip_prefix(GITHUB)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    {
        return true;
    }
    let ghe = exact_issuer
        .strip_prefix("https://token.actions.")
        .and_then(|rest| rest.split('/').next())
        .and_then(|host| host.strip_suffix(".ghe.com"))
        .is_some_and(|subdomain| !subdomain.is_empty());
    ghe || exact_issuer.ends_with("/_services/token")
}

/// The GitHub rule for `binding` (see the module docs): the evidence
/// carries a nonempty `job_workflow_ref`, equal to its `workflow_ref` or
/// pinned by the binding. A pinned value must still be the evidence's for
/// the binding to match.
fn meets_github_rule(binding: &EligibleBinding, evidence: &Evidence) -> bool {
    match evidence.get("job_workflow_ref") {
        Some(job_workflow_ref) if !job_workflow_ref.is_empty() => {
            evidence.get("workflow_ref") == Some(job_workflow_ref)
                || binding.claim_match_policy.contains_key("job_workflow_ref")
        }
        _ => false,
    }
}

/// The eligible binding that `evidence` matches, the one with the
/// byte-wise lowest ID when several do, or `None` when none does (see the
/// module docs). On a GitHub source a binding matches only under the GitHub
/// rule. For unique IDs it does not rely on the order of `eligible`; the
/// eligible bindings of a `Selection` have unique IDs.
pub fn match_binding<'a>(
    eligible: &'a EligibleBindings,
    evidence: &Evidence,
) -> Option<&'a EligibleBinding> {
    eligible
        .iter()
        .filter(|binding| binding.matches(evidence))
        .filter(|binding| !eligible.github_source || meets_github_rule(binding, evidence))
        .min_by(|a, b| a.id.as_bytes().cmp(b.id.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evidence_debug_lists_claim_names_only() {
        let evidence: Evidence = [("sub", "repo:acme/secret-name")].into_iter().collect();
        assert_eq!(format!("{evidence:?}"), r#"Evidence { claims: ["sub"] }"#);
    }

    const WORKFLOW_REF: &str = "o/r/.github/workflows/w.yml@refs/heads/main";
    const REUSABLE: &str = "o/shared/.github/workflows/s.yml@v1";

    fn binding(id: &str, policy: &[(&str, &str)]) -> EligibleBinding {
        EligibleBinding {
            id: id.into(),
            claim_match_policy: policy
                .iter()
                .map(|(claim, value)| (claim.to_string(), value.to_string()))
                .collect(),
            revision: 1,
        }
    }

    fn evidence(job_workflow_ref: Option<&str>, workflow_ref: Option<&str>) -> Evidence {
        let mut claims = BTreeMap::from([("repository".to_owned(), "o/r".to_owned())]);
        if let Some(value) = job_workflow_ref {
            claims.insert("job_workflow_ref".into(), value.into());
        }
        if let Some(value) = workflow_ref {
            claims.insert("workflow_ref".into(), value.into());
        }
        Evidence::new(claims)
    }

    #[test]
    fn a_github_source_needs_an_ordinary_jobs_job_workflow_ref_or_a_pin() {
        let plain = binding("bnd_b", &[("repository", "o/r")]);
        let pinned = binding(
            "bnd_c",
            &[("job_workflow_ref", REUSABLE), ("repository", "o/r")],
        );
        let eligible = EligibleBindings::on_source(
            "https://token.actions.githubusercontent.com",
            vec![plain.clone(), pinned.clone()],
        );
        assert!(eligible.on_github_source());
        let id = |evidence: &Evidence| match_binding(&eligible, evidence).map(|b| b.id.as_str());
        assert_eq!(
            id(&evidence(Some(WORKFLOW_REF), Some(WORKFLOW_REF))),
            Some("bnd_b")
        );
        assert_eq!(
            id(&evidence(Some(REUSABLE), Some(WORKFLOW_REF))),
            Some("bnd_c")
        );
        assert_eq!(id(&evidence(Some(REUSABLE), None)), Some("bnd_c"));
        for refused in [
            evidence(None, Some(WORKFLOW_REF)),
            evidence(Some(""), Some("")),
            evidence(Some(WORKFLOW_REF), None),
            evidence(
                Some("o/r/.github/workflows/other.yml@v2"),
                Some(WORKFLOW_REF),
            ),
        ] {
            assert_eq!(id(&refused), None, "{refused:?}");
        }
        // The same binding on another source matches without the rule.
        let other = EligibleBindings::on_source("https://issuer.example", vec![plain]);
        assert!(!other.on_github_source());
        let without = evidence(None, None);
        assert!(match_binding(&other, &without).is_some());
        assert_eq!(match_binding(&eligible, &without), None);
    }

    #[test]
    fn github_sources_are_classified_by_exact_issuer() {
        for issuer in [
            "https://token.actions.githubusercontent.com",
            "https://token.actions.githubusercontent.com/enterprise",
            "https://token.actions.octo.ghe.com",
            "https://ghes.example/_services/token",
        ] {
            assert!(
                EligibleBindings::on_source(issuer, Vec::new()).on_github_source(),
                "{issuer}"
            );
        }
        for issuer in [
            "https://token.actions.githubusercontent.com.example",
            "https://issuer.example",
            "",
        ] {
            assert!(
                !EligibleBindings::on_source(issuer, Vec::new()).on_github_source(),
                "{issuer}"
            );
        }
    }

    #[test]
    fn eligible_bindings_compare_and_read_as_their_list() {
        let list = vec![binding("bnd_a", &[("sub", "s")])];
        let eligible = EligibleBindings::on_source("https://issuer.example", list.clone());
        assert_eq!(eligible, list);
        assert_eq!(eligible, [list[0].clone()]);
        assert_eq!(eligible, list.as_slice());
        assert_eq!(eligible.as_slice(), list.as_slice());
        assert_eq!((&eligible).into_iter().count(), 1);
    }
}
