//! Scope resolution for the workload exchange (T12.8, conformance A26;
//! IR-062, IR-063, IR-066; ADR-015 items 7 and 9): which scopes a credential
//! carries, from the request's `scope` and the grant's `default_scopes`,
//! within every applicable ceiling.
//!
//! An omitted scope takes exactly the grant's explicit defaults, and an
//! explicit one exactly the requested list: there is no fallback to a
//! ceiling, and nothing is trimmed. Repeated tokens are removed (OQ-IR-11,
//! decided): the answer is sorted byte-wise without them. Every failure is
//! the one [`InvalidScope`], which says nothing about which rule failed.

use vstd::prelude::*;

use crate::bytes::{Order, compare};
// Specification items, which only the verifier sees.
#[cfg(verus_keep_ghost)]
use crate::bytes::{lex_lt, lex_lt_transitive, strictly_sorted};
#[cfg(verus_keep_ghost)]
use crate::opaque::views;
use crate::opaque::{ScopeToken, contains};

verus! {

/// The request's `scope`, split into tokens.
pub enum ScopeRequest {
    /// No `scope` parameter.
    Omitted,
    /// The tokens of the `scope` parameter, in request order, repeats
    /// included.
    Explicit(Vec<ScopeToken>),
}

/// The ceilings every scope must lie in (IR-062).
pub struct ScopeCeilings {
    /// The requested audience's resource server scopes.
    pub resource_server: Vec<ScopeToken>,
    /// The tenant's assignment for it.
    pub assignment: Vec<ScopeToken>,
    /// The grant's scopes.
    pub grant: Vec<ScopeToken>,
    /// The target service's scopes: `Some` for a delegation or
    /// impersonation grant, `None` for a direct one.
    pub target_service: Option<Vec<ScopeToken>>,
}

/// No scopes resolve.
pub struct InvalidScope;

/// An RFC 6749 section 3.3 `scope-token` byte: `%x21 / %x23-5B / %x5D-7E`.
pub open spec fn token_byte(byte: u8) -> bool {
    byte == 0x21 || (0x23 <= byte <= 0x5B) || (0x5D <= byte <= 0x7E)
}

/// A scope token: one or more token bytes.
pub open spec fn is_token(token: Seq<u8>) -> bool {
    token.len() > 0 && forall|i: int| 0 <= i < token.len() ==> token_byte(#[trigger] token[i])
}

/// Whether every ceiling holds `token`.
pub open spec fn within(ceilings: ScopeCeilings, token: Seq<u8>) -> bool {
    &&& views(ceilings.resource_server@).contains(token)
    &&& views(ceilings.assignment@).contains(token)
    &&& views(ceilings.grant@).contains(token)
    &&& match ceilings.target_service {
        Some(service) => views(service@).contains(token),
        None => true,
    }
}

/// The list the request chooses: the explicit one, else the grant's
/// defaults, else none.
pub open spec fn chosen(request: ScopeRequest, defaults: Option<Seq<ScopeToken>>) -> Option<
    Seq<Seq<u8>>,
> {
    match request {
        ScopeRequest::Explicit(requested) => Some(views(requested@)),
        ScopeRequest::Omitted => match defaults {
            Some(defaults) => Some(views(defaults)),
            None => None,
        },
    }
}

/// Whether a chosen list resolves: it is nonempty, and each of its scopes is
/// a token within every ceiling.
pub open spec fn acceptable(list: Seq<Seq<u8>>, ceilings: ScopeCeilings) -> bool {
    &&& list.len() > 0
    &&& forall|i: int|
        0 <= i < list.len() ==> is_token(#[trigger] list[i]) && within(ceilings, list[i])
}

/// The scopes a credential carries for `request`: succeeds exactly when the
/// chosen list is acceptable, with its scopes sorted byte-wise, each once.
pub fn resolve_scopes(
    request: &ScopeRequest,
    grant_default_scopes: Option<&Vec<ScopeToken>>,
    ceilings: &ScopeCeilings,
) -> (resolved: Result<Vec<ScopeToken>, InvalidScope>)
    ensures
        ({
            let list = chosen(
                *request,
                match grant_default_scopes {
                    Some(defaults) => Some(defaults@),
                    None => None,
                },
            );
            match resolved {
                Ok(scopes) => {
                    &&& list is Some
                    &&& acceptable(list->0, *ceilings)
                    &&& strictly_sorted(views(scopes@))
                    &&& forall|token: Seq<u8>|
                        views(scopes@).contains(token) <==> list->0.contains(token)
                },
                Err(_) => !(list is Some && acceptable(list->0, *ceilings)),
            }
        }),
{
    let list: &Vec<ScopeToken> = match request {
        ScopeRequest::Explicit(requested) => requested,
        ScopeRequest::Omitted => match grant_default_scopes {
            Some(defaults) => defaults,
            None => return Err(InvalidScope),
        },
    };
    if list.is_empty() {
        return Err(InvalidScope);
    }
    let ghost all = views(list@);
    let mut scopes: Vec<ScopeToken> = Vec::new();
    let mut at: usize = 0;
    while at < list.len()
        invariant
            at <= list@.len(),
            all == views(list@),
            chosen(
                *request,
                match grant_default_scopes {
                    Some(defaults) => Some(defaults@),
                    None => None,
                },
            ) == Some(all),
            forall|i: int| 0 <= i < at ==> is_token(#[trigger] all[i]) && within(*ceilings, all[i]),
            strictly_sorted(views(scopes@)),
            forall|token: Seq<u8>|
                views(scopes@).contains(token) <==> all.take(at as int).contains(token),
        decreases list@.len() - at,
    {
        let token = list.as_slice()[at].bytes.as_slice();
        assert(token@ == all[at as int]);
        if !(check_token(token) && check_ceilings(ceilings, token)) {
            assert(!(is_token(all[at as int]) && within(*ceilings, all[at as int])));
            return Err(InvalidScope);
        }
        scopes = insert_unique(scopes, token);
        proof {
            let taken = all.take(at as int);
            assert(all.take(at + 1) =~= taken.push(all[at as int]));
            assert forall|other: Seq<u8>| #[trigger]
                all.take(at + 1).contains(other) <==> (taken.contains(other) || other
                    == all[at as int]) by {
                vstd::seq_lib::lemma_seq_contains_after_push(taken, all[at as int], other);
            }
        }
        at += 1;
    }
    assert(all.take(all.len() as int) =~= all);
    Ok(scopes)
}

// The verifier has no specification of `RangeInclusive::contains`.
#[allow(clippy::manual_range_contains)]
fn check_token(token: &[u8]) -> (valid: bool)
    ensures
        valid == is_token(token@),
{
    if token.is_empty() {
        return false;
    }
    let mut at: usize = 0;
    while at < token.len()
        invariant
            at <= token@.len(),
            forall|i: int| 0 <= i < at ==> token_byte(#[trigger] token@[i]),
        decreases token@.len() - at,
    {
        let byte = token[at];
        if !(byte == 0x21 || (0x23 <= byte && byte <= 0x5B) || (0x5D <= byte && byte <= 0x7E)) {
            assert(!token_byte(token@[at as int]));
            return false;
        }
        at += 1;
    }
    true
}

/// Whether `token` is a scope token, for the crate's other decisions.
pub(crate) fn is_scope_token(token: &[u8]) -> (valid: bool)
    ensures
        valid == is_token(token@),
{
    check_token(token)
}

fn check_ceilings(ceilings: &ScopeCeilings, token: &[u8]) -> (inside: bool)
    ensures
        inside == within(*ceilings, token@),
{
    contains(ceilings.resource_server.as_slice(), token) && contains(
        ceilings.assignment.as_slice(),
        token,
    ) && contains(ceilings.grant.as_slice(), token) && match &ceilings.target_service {
        Some(service) => contains(service.as_slice(), token),
        None => true,
    }
}

/// `list` with `token` in its place, unless it is there already.
pub(crate) fn insert_unique(list: Vec<ScopeToken>, token: &[u8]) -> (out: Vec<ScopeToken>)
    requires
        strictly_sorted(views(list@)),
    ensures
        strictly_sorted(views(out@)),
        forall|other: Seq<u8>|
            views(out@).contains(other) <==> (views(list@).contains(other) || other == token@),
{
    if contains(list.as_slice(), token) {
        return list;
    }
    // The strings after the token are set aside, last first, and put back
    // behind it. `Vec::insert` has a precondition, which
    // `-V check-api-safety` refuses.
    let ghost old_views = views(list@);
    let mut head = list;
    let mut tail: Vec<ScopeToken> = Vec::new();
    while !head.is_empty()
        invariant
            head@.len() + tail@.len() == old_views.len(),
            strictly_sorted(old_views),
            !old_views.contains(token@),
            forall|i: int| 0 <= i < head@.len() ==> (#[trigger] head@[i]).bytes@ == old_views[i],
            forall|j: int|
                0 <= j < tail@.len() ==> (#[trigger] tail@[j]).bytes@ == old_views[old_views.len()
                    - 1 - j],
            forall|i: int|
                head@.len() <= i < old_views.len() ==> lex_lt(token@, #[trigger] old_views[i]),
        ensures
            head@.len() + tail@.len() == old_views.len(),
            forall|i: int| 0 <= i < head@.len() ==> (#[trigger] head@[i]).bytes@ == old_views[i],
            forall|j: int|
                0 <= j < tail@.len() ==> (#[trigger] tail@[j]).bytes@ == old_views[old_views.len()
                    - 1 - j],
            forall|i: int|
                head@.len() <= i < old_views.len() ==> lex_lt(token@, #[trigger] old_views[i]),
            forall|i: int| 0 <= i < head@.len() ==> lex_lt(#[trigger] old_views[i], token@),
        decreases head@.len(),
    {
        let last = head.len() - 1;
        assert(head@[last as int].bytes@ == old_views[last as int]);
        match compare(head.as_slice()[last].bytes.as_slice(), token) {
            Order::Greater => {
                if let Some(item) = head.pop() {
                    tail.push(item);
                }
            },
            Order::Less => {
                proof {
                    assert forall|i: int| 0 <= i < head@.len() implies lex_lt(
                        #[trigger] old_views[i],
                        token@,
                    ) by {
                        if i < last {
                            assert(lex_lt(old_views[i], old_views[last as int]));
                            lex_lt_transitive(old_views[i], old_views[last as int], token@);
                        }
                    }
                }
                break;
            },
            Order::Equal => {
                assert(old_views[last as int] == token@);
                assert(false);
            },
        }
    }
    let ghost at = head@.len() as int;
    let ghost target = old_views.insert(at, token@);
    head.push(ScopeToken::new(vstd::slice::slice_to_vec(token)));
    while !tail.is_empty()
        invariant
            head@.len() + tail@.len() == target.len(),
            forall|i: int| 0 <= i < head@.len() ==> (#[trigger] head@[i]).bytes@ == target[i],
            forall|j: int|
                0 <= j < tail@.len() ==> (#[trigger] tail@[j]).bytes@ == target[target.len() - 1
                    - j],
        decreases tail@.len(),
    {
        if let Some(item) = tail.pop() {
            head.push(item);
        }
    }
    proof {
        let new_views = views(head@);
        assert(new_views =~= target);
        assert forall|i: int, j: int| 0 <= i < j < new_views.len() implies lex_lt(
            #[trigger] new_views[i],
            #[trigger] new_views[j],
        ) by {
            if i == at {
                assert(new_views[j] == old_views[j - 1]);
            } else if j == at {
                assert(new_views[i] == old_views[i]);
            } else {
                let oi = if i < at { i } else { i - 1 };
                let oj = if j < at { j } else { j - 1 };
                assert(new_views[i] == old_views[oi]);
                assert(new_views[j] == old_views[oj]);
            }
        }
        assert forall|other: Seq<u8>| #[trigger] new_views.contains(other) <==> (
        old_views.contains(other) || other == token@) by {
            assert(new_views[at as int] == token@);
            if new_views.contains(other) {
                let k = choose|k: int| 0 <= k < new_views.len() && new_views[k] == other;
                if k < at {
                    assert(old_views[k] == other);
                } else if k > at {
                    assert(old_views[k - 1] == other);
                }
            }
            if old_views.contains(other) {
                let k = choose|k: int| 0 <= k < old_views.len() && old_views[k] == other;
                if k < at {
                    assert(new_views[k] == other);
                } else {
                    assert(new_views[k + 1] == other);
                }
            }
        }
    }
    head
}

} // verus!
