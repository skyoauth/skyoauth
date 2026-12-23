//! Binding selection (T12.3, conformance A25 and A50; ADR-015 item 4 steps
//! 3 and 4): which of a grant's eligible bindings the verified evidence
//! matches.
//!
//! The caller's SQL supplies the eligible rows (tenant, actor, source and
//! status filters) and their completeness; this module checks them against
//! the grant's `allowed_binding_ids`. It refuses a repeated ID in either
//! list, a row outside the allowlist, and a repeated claim name in the
//! evidence or in a row's policy. A row matches when its policy is nonempty
//! and every claim it names is in the evidence with exactly its value. The
//! matching row with the byte-wise lowest ID is selected, whatever the order
//! of the rows, and permissions are never combined.

use vstd::prelude::*;

use crate::bytes::{Order, compare, equal};
// Specification items, which only the verifier sees.
#[cfg(verus_keep_ghost)]
use crate::bytes::{lex_lt, lex_lt_transitive};
#[cfg(verus_keep_ghost)]
use crate::opaque::views;
use crate::opaque::{BindingId, ClaimName, ClaimValue, Revision, all_distinct, contains};

verus! {

/// A claim name and its value: a predicate of a policy, or a claim of the
/// evidence.
pub struct Claim {
    pub name: ClaimName,
    pub value: ClaimValue,
}

/// An eligible binding row.
pub struct Binding {
    pub id: BindingId,
    /// The `claim_match_policy`: ANDed exact predicates.
    pub policy: Vec<Claim>,
    pub revision: Revision,
}

/// The input is not one the decision is defined on.
pub struct MalformedInput;

/// The claim names of a list.
pub open spec fn names(claims: Seq<Claim>) -> Seq<Seq<u8>> {
    claims.map_values(|claim: Claim| claim.name.bytes@)
}

/// The IDs of the rows.
pub open spec fn ids(rows: Seq<Binding>) -> Seq<Seq<u8>> {
    rows.map_values(|row: Binding| row.id.bytes@)
}

/// The inputs the decision is defined on.
pub open spec fn well_formed(
    allowed: Seq<BindingId>,
    rows: Seq<Binding>,
    evidence: Seq<Claim>,
) -> bool {
    &&& views(allowed).no_duplicates()
    &&& ids(rows).no_duplicates()
    &&& forall|i: int|
        0 <= i < rows.len() ==> views(allowed).contains(#[trigger] rows[i].id.bytes@)
    &&& names(evidence).no_duplicates()
    &&& forall|i: int| 0 <= i < rows.len() ==> names(#[trigger] rows[i].policy@).no_duplicates()
}

/// Whether the evidence has `claim` with exactly its value.
pub open spec fn has_claim(evidence: Seq<Claim>, claim: Claim) -> bool {
    exists|j: int|
        0 <= j < evidence.len() && (#[trigger] evidence[j]).name.bytes@ == claim.name.bytes@
            && evidence[j].value.bytes@ == claim.value.bytes@
}

/// Whether the row matches: a nonempty policy, each predicate met.
pub open spec fn matches(row: Binding, evidence: Seq<Claim>) -> bool {
    &&& row.policy@.len() > 0
    &&& forall|i: int|
        0 <= i < row.policy@.len() ==> has_claim(evidence, #[trigger] row.policy@[i])
}

/// The selected binding, borrowed from `rows`: the matching row with the
/// least ID, or none exactly when no row matches. IDs are unique in a
/// well-formed input, so the value names one row.
pub fn select_binding<'a>(
    allowed: &[BindingId],
    rows: &'a [Binding],
    evidence: &[Claim],
) -> (selected: Result<Option<&'a Binding>, MalformedInput>)
    ensures
        match selected {
            Err(_) => !well_formed(allowed@, rows@, evidence@),
            Ok(None) => {
                &&& well_formed(allowed@, rows@, evidence@)
                &&& forall|i: int|
                    0 <= i < rows@.len() ==> !matches(#[trigger] rows@[i], evidence@)
            },
            Ok(Some(row)) => {
                &&& well_formed(allowed@, rows@, evidence@)
                &&& exists|chosen: int|
                    {
                        &&& 0 <= chosen < rows@.len()
                        &&& *row == #[trigger] rows@[chosen]
                        &&& matches(rows@[chosen], evidence@)
                        &&& forall|i: int|
                            0 <= i < rows@.len() && i != chosen && matches(
                                #[trigger] rows@[i],
                                evidence@,
                            ) ==> lex_lt(rows@[chosen].id.bytes@, rows@[i].id.bytes@)
                    }
            },
        },
{
    if !check_input(allowed, rows, evidence) {
        return Err(MalformedInput);
    }
    let mut selected: Option<usize> = None;
    let mut at: usize = 0;
    while at < rows.len()
        invariant
            at <= rows@.len(),
            well_formed(allowed@, rows@, evidence@),
            match selected {
                None => forall|i: int| 0 <= i < at ==> !matches(#[trigger] rows@[i], evidence@),
                Some(chosen) => {
                    &&& chosen < at
                    &&& matches(rows@[chosen as int], evidence@)
                    &&& forall|i: int|
                        0 <= i < at && i != chosen && matches(#[trigger] rows@[i], evidence@)
                            ==> lex_lt(rows@[chosen as int].id.bytes@, rows@[i].id.bytes@)
                },
            },
        decreases rows@.len() - at,
    {
        if check_match(&rows[at], evidence) {
            match selected {
                None => {
                    selected = Some(at);
                },
                Some(chosen) => {
                    proof {
                        assert(ids(rows@)[chosen as int] == rows@[chosen as int].id.bytes@);
                        assert(ids(rows@)[at as int] == rows@[at as int].id.bytes@);
                    }
                    match compare(rows[at].id.bytes.as_slice(), rows[chosen].id.bytes.as_slice()) {
                        Order::Less => {
                            proof {
                                assert forall|i: int|
                                    0 <= i < at && matches(
                                        #[trigger] rows@[i],
                                        evidence@,
                                    ) implies lex_lt(
                                        rows@[at as int].id.bytes@,
                                        rows@[i].id.bytes@,
                                    ) by {
                                    if i != chosen {
                                        lex_lt_transitive(
                                            rows@[at as int].id.bytes@,
                                            rows@[chosen as int].id.bytes@,
                                            rows@[i].id.bytes@,
                                        );
                                    }
                                }
                            }
                            selected = Some(at);
                        },
                        Order::Equal => {
                            assert(false);
                        },
                        Order::Greater => {},
                    }
                },
            }
        }
        at += 1;
    }
    match selected {
        Some(chosen) => Ok(Some(&rows[chosen])),
        None => Ok(None),
    }
}

fn check_input(allowed: &[BindingId], rows: &[Binding], evidence: &[Claim]) -> (valid: bool)
    ensures
        valid == well_formed(allowed@, rows@, evidence@),
{
    if !all_distinct(allowed) || !distinct_names(evidence) {
        return false;
    }
    let mut seen: Vec<BindingId> = Vec::new();
    let mut at: usize = 0;
    while at < rows.len()
        invariant
            at <= rows@.len(),
            views(allowed@).no_duplicates(),
            names(evidence@).no_duplicates(),
            views(seen@) == ids(rows@).take(at as int),
            views(seen@).no_duplicates(),
            forall|i: int|
                0 <= i < at ==> views(allowed@).contains(#[trigger] rows@[i].id.bytes@),
            forall|i: int| 0 <= i < at ==> names(#[trigger] rows@[i].policy@).no_duplicates(),
        decreases rows@.len() - at,
    {
        let id = rows[at].id.bytes.as_slice();
        assert(ids(rows@)[at as int] == id@);
        if contains(seen.as_slice(), id) {
            proof {
                let k = choose|k: int| 0 <= k < at && views(seen@)[k] == id@;
                assert(ids(rows@)[k] == id@);
            }
            return false;
        }
        if !contains(allowed, id) || !distinct_names(rows[at].policy.as_slice()) {
            return false;
        }
        let ghost before = views(seen@);
        seen.push(BindingId::new(vstd::slice::slice_to_vec(id)));
        proof {
            assert(views(seen@) =~= before.push(id@));
            assert(views(seen@) =~= ids(rows@).take(at + 1));
        }
        at += 1;
    }
    assert(ids(rows@).take(rows@.len() as int) =~= ids(rows@));
    true
}

pub(crate) fn distinct_names(claims: &[Claim]) -> (distinct: bool)
    ensures
        distinct == names(claims@).no_duplicates(),
{
    let mut at: usize = 0;
    while at < claims.len()
        invariant
            at <= claims@.len(),
            forall|i: int, j: int|
                0 <= i < j < claims@.len() && i < at ==> #[trigger] names(claims@)[i]
                    != #[trigger] names(claims@)[j],
        decreases claims@.len() - at,
    {
        let mut other: usize = at + 1;
        while other < claims.len()
            invariant
                at < claims@.len(),
                at < other <= claims@.len(),
                forall|j: int|
                    at < j < other ==> names(claims@)[at as int] != #[trigger] names(claims@)[j],
            decreases claims@.len() - other,
        {
            if equal(claims[at].name.bytes.as_slice(), claims[other].name.bytes.as_slice()) {
                assert(names(claims@)[at as int] == names(claims@)[other as int]);
                return false;
            }
            other += 1;
        }
        at += 1;
    }
    true
}

fn check_claim(evidence: &[Claim], claim: &Claim) -> (found: bool)
    ensures
        found == has_claim(evidence@, *claim),
{
    let mut at: usize = 0;
    while at < evidence.len()
        invariant
            at <= evidence@.len(),
            forall|j: int|
                0 <= j < at ==> !((#[trigger] evidence@[j]).name.bytes@ == claim.name.bytes@
                    && evidence@[j].value.bytes@ == claim.value.bytes@),
        decreases evidence@.len() - at,
    {
        if equal(evidence[at].name.bytes.as_slice(), claim.name.bytes.as_slice()) && equal(
            evidence[at].value.bytes.as_slice(),
            claim.value.bytes.as_slice(),
        ) {
            return true;
        }
        at += 1;
    }
    false
}

fn check_match(row: &Binding, evidence: &[Claim]) -> (matched: bool)
    ensures
        matched == matches(*row, evidence@),
{
    if row.policy.is_empty() {
        return false;
    }
    let mut at: usize = 0;
    while at < row.policy.len()
        invariant
            at <= row.policy@.len(),
            forall|i: int| 0 <= i < at ==> has_claim(evidence@, #[trigger] row.policy@[i]),
        decreases row.policy@.len() - at,
    {
        if !check_claim(evidence, &row.policy.as_slice()[at]) {
            assert(!has_claim(evidence@, row.policy@[at as int]));
            return false;
        }
        at += 1;
    }
    true
}

} // verus!
