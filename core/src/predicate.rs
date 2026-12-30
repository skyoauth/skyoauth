//! The required predicates of each binding profile template (T12.2,
//! conformance A37; ADR-016 items 2 to 4; design section 5.3), the sets
//! migration `0008` checks in the database.
//!
//! A required predicate is met when the policy names its claim with a
//! nonempty value; whitespace is not empty. The first one unmet, in the
//! declared order, is reported. Predicates outside the set are not checked.

use vstd::prelude::*;

use crate::binding::Claim;
// Specification items, which only the verifier sees.
#[cfg(verus_keep_ghost)]
use crate::binding::names;
use crate::bytes::equal;

verus! {

/// A binding profile template.
pub enum Profile {
    GithubProduction,
    KubernetesProduction,
    GenericProduction,
}

/// What is wrong with a required predicate.
pub enum Problem {
    Missing,
    Empty,
}

/// Why a policy does not meet its profile.
pub enum PolicyError {
    /// The policy names a claim twice.
    Malformed,
    /// The first unmet required claim.
    Unmet { claim: &'static [u8], problem: Problem },
}

/// The claims `profile` requires, in the order they are checked.
pub open spec fn required(profile: Profile) -> Seq<Seq<u8>> {
    match profile {
        Profile::GithubProduction => seq![
            b"repository_owner_id"@,
            b"repository_id"@,
            b"event_name"@,
            b"ref"@,
            b"environment"@,
            b"workflow_ref"@,
        ],
        Profile::KubernetesProduction => seq![
            b"kubernetes.io/serviceaccount/namespace"@,
            b"kubernetes.io/serviceaccount/service-account.name"@,
            b"kubernetes.io/serviceaccount/service-account.uid"@,
        ],
        Profile::GenericProduction => seq![b"sub"@],
    }
}

/// Whether `policy` names `claim` with a nonempty value.
pub open spec fn met(policy: Seq<Claim>, claim: Seq<u8>) -> bool {
    exists|j: int|
        0 <= j < policy.len() && (#[trigger] policy[j]).name.bytes@ == claim
            && policy[j].value.bytes@.len() > 0
}

/// Whether `policy` names `claim`.
pub open spec fn named(policy: Seq<Claim>, claim: Seq<u8>) -> bool {
    exists|j: int| 0 <= j < policy.len() && (#[trigger] policy[j]).name.bytes@ == claim
}

/// Succeeds exactly when every required claim is met, and otherwise reports
/// the first unmet one and whether it is missing or empty.
pub fn check_required(profile: &Profile, policy: &[Claim]) -> (checked: Result<(), PolicyError>)
    ensures
        match checked {
            Ok(()) => {
                &&& names(policy@).no_duplicates()
                &&& forall|i: int|
                    0 <= i < required(*profile).len() ==> met(
                        policy@,
                        #[trigger] required(*profile)[i],
                    )
            },
            Err(PolicyError::Malformed) => !names(policy@).no_duplicates(),
            Err(PolicyError::Unmet { claim, problem }) => {
                &&& names(policy@).no_duplicates()
                &&& exists|first: int|
                    {
                        &&& 0 <= first < required(*profile).len()
                        &&& #[trigger] required(*profile)[first] == claim@
                        &&& !met(policy@, claim@)
                        &&& forall|i: int|
                            0 <= i < first ==> met(policy@, #[trigger] required(*profile)[i])
                    }
                &&& match problem {
                    Problem::Missing => !named(policy@, claim@),
                    Problem::Empty => named(policy@, claim@),
                }
            },
        },
{
    if !crate::binding::distinct_names(policy) {
        return Err(PolicyError::Malformed);
    }
    let claims = required_claims(profile);
    let mut at: usize = 0;
    while at < claims.len()
        invariant
            at <= claims@.len(),
            names(policy@).no_duplicates(),
            claims@.len() == required(*profile).len(),
            forall|i: int| 0 <= i < claims@.len() ==> (#[trigger] claims@[i])@ == required(
                *profile,
            )[i],
            forall|i: int| 0 <= i < at ==> met(policy@, #[trigger] required(*profile)[i]),
        decreases claims@.len() - at,
    {
        let claim: &'static [u8] = claims.as_slice()[at];
        assert(claim@ == required(*profile)[at as int]);
        match find(policy, claim) {
            Some(found) => {
                if policy[found].value.bytes.is_empty() {
                    proof {
                        assert(names(policy@)[found as int] == claim@);
                        assert forall|j: int|
                            0 <= j < policy@.len() && (#[trigger] policy@[j]).name.bytes@
                                == claim@ implies policy@[j].value.bytes@.len() == 0 by {
                            assert(names(policy@)[j] == claim@);
                        }
                    }
                    return Err(PolicyError::Unmet { claim, problem: Problem::Empty });
                }
            },
            None => {
                return Err(PolicyError::Unmet { claim, problem: Problem::Missing });
            },
        }
        at += 1;
    }
    Ok(())
}

/// The claims `profile` requires, as the specification `required` lists them.
pub fn required_claims(profile: &Profile) -> (claims: Vec<&'static [u8]>)
    ensures
        claims@.len() == required(*profile).len(),
        forall|i: int| 0 <= i < claims@.len() ==> (#[trigger] claims@[i])@ == required(*profile)[i],
{
    let mut claims: Vec<&'static [u8]> = Vec::new();
    match profile {
        Profile::GithubProduction => {
            claims.push(b"repository_owner_id");
            claims.push(b"repository_id");
            claims.push(b"event_name");
            claims.push(b"ref");
            claims.push(b"environment");
            claims.push(b"workflow_ref");
        },
        Profile::KubernetesProduction => {
            claims.push(b"kubernetes.io/serviceaccount/namespace");
            claims.push(b"kubernetes.io/serviceaccount/service-account.name");
            claims.push(b"kubernetes.io/serviceaccount/service-account.uid");
        },
        Profile::GenericProduction => {
            claims.push(b"sub");
        },
    }
    claims
}

/// The index of the predicate naming `claim`.
pub(crate) fn find(policy: &[Claim], claim: &[u8]) -> (found: Option<usize>)
    ensures
        match found {
            Some(at) => at < policy@.len() && policy@[at as int].name.bytes@ == claim@,
            None => !named(policy@, claim@),
        },
{
    let mut at: usize = 0;
    while at < policy.len()
        invariant
            at <= policy@.len(),
            forall|j: int| 0 <= j < at ==> (#[trigger] policy@[j]).name.bytes@ != claim@,
        decreases policy@.len() - at,
    {
        if equal(policy[at].name.bytes.as_slice(), claim) {
            return Some(at);
        }
        at += 1;
    }
    None
}

} // verus!
