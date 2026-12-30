//! The last guard before a signature (M2 WP4, V4; T20.2; token-profiles
//! TP-001, TP-012, TP-031, TP-032, TP-034, TP-042 to TP-046):
//! [`check_signable`] turns an [`IssuancePermit`] into a [`Signable`], the
//! one thing the signer takes. It holds whatever is wrong upstream of it:
//! a `Signable` exists only for claims that pass every rule here.
//!
//! The rules, in the order of the refusals ([`Unsignable`]):
//!
//! 1. `typ` is `skyoauth-access+jwt` and `alg` the configured signing
//!    algorithm.
//! 2. `iss` is the configured issuer.
//! 3. `aud` is one registered audience.
//! 4. A direct token's `sub` is the permit's workload, and it has no `act`.
//!    A delegated token's `sub` is the permit's service, and its `act` holds
//!    the issuer and the workload.
//! 5. `sub`, `act.sub`, `jti`, the tenant, the grant and the policy revision
//!    are nonempty.
//! 6. The constraints are a version 1 allowlist: each dimension has a name
//!    of its own, 1 to 255 bytes (identity-registry IR-141) and neither
//!    `version` nor `authorization`, and a nonempty set of nonempty values.
//! 7. `iat <= nbf < exp`, and the token lives at most 300 seconds.
//! 8. The scopes are scope tokens, at least one, sorted byte-wise without
//!    repeats.
//!
//! The claims are exactly [`WifClaims`]' members: the signer adds the three
//! constants `skyoauth_profile` `wif`, `skyoauth_profile_version` 1 and
//! `skyoauth_constraints.authorization` `allowlist`, and there is no refresh
//! credential.
//!
//! What this check leaves to the signer and its configuration (M2 WP5):
//!
//! - the signer signs with the checked `alg` of the claims;
//! - it refuses a member that is not UTF-8 and never replaces bytes;
//! - [`SigningRules`]' audiences come from the configuration, never from
//!   what a permit holds;
//! - an empty configured issuer or audience is refused.
//!
//! Nothing outside the crate can make a permit or change what one holds:
//!
//! ```compile_fail,E0451
//! use skyoauth_core::opaque::PrincipalId;
//! use skyoauth_core::issuance::{IssuancePermit, WifClaims};
//! fn forge(claims: WifClaims, workload: PrincipalId) -> IssuancePermit {
//!     IssuancePermit { claims, workload, service: None }
//! }
//! ```
//!
//! nor a `Signable`:
//!
//! ```compile_fail,E0451
//! use skyoauth_core::issuance::{Signable, WifClaims};
//! fn forge(claims: WifClaims) -> Signable {
//!     Signable { claims }
//! }
//! ```

use vstd::prelude::*;

use crate::bytes::{Order, compare, equal};
// Specification items, which only the verifier sees.
#[cfg(verus_keep_ghost)]
use crate::bytes::{lex_lt, lex_lt_transitive, strictly_sorted};
#[cfg(verus_keep_ghost)]
use crate::opaque::views;
use crate::opaque::{
    Audience, DimensionName, DimensionValue, GrantId, Issuer, Jti, PolicyRevisionId, PrincipalId,
    ScopeToken, Seconds, TenantId, all_distinct, contains,
};
use crate::scope::is_scope_token;

verus! {

/// How the workload exchanges: as itself, or for a service.
pub enum ExchangeMode {
    Direct,
    Delegation,
}

/// The algorithms an access token may be signed with (U2). There is no
/// other value.
pub enum SigningAlgorithm {
    Es256,
    Es384,
}

/// The `act` claim.
pub struct Actor {
    pub iss: Issuer,
    pub sub: PrincipalId,
}

/// One dimension of an allowlist and its values.
pub struct Dimension {
    pub name: DimensionName,
    pub values: Vec<DimensionValue>,
}

/// The `skyoauth_constraints` claim of the `allowlist` mode.
pub struct Allowlist {
    pub version: i64,
    pub dimensions: Vec<Dimension>,
}

/// The claims of a `wif` access token and its protected `typ` and `alg`.
pub struct WifClaims {
    pub typ: Vec<u8>,
    pub alg: Vec<u8>,
    pub iss: Issuer,
    pub sub: PrincipalId,
    pub aud: Audience,
    pub act: Option<Actor>,
    pub iat: Seconds,
    pub nbf: Seconds,
    pub exp: Seconds,
    pub jti: Jti,
    pub scope: Vec<ScopeToken>,
    pub tenant: TenantId,
    pub grant: GrantId,
    pub mode: ExchangeMode,
    pub policy_revision: PolicyRevisionId,
    pub constraints: Allowlist,
}

/// What the deployment signs: its issuer, the registered audiences and the
/// configured algorithm.
pub struct SigningRules {
    pub issuer: Issuer,
    pub audiences: Vec<Audience>,
    pub algorithm: SigningAlgorithm,
}

/// Claims an exchange permits to be issued, with the principals the
/// decision was made for. No function outside the crate makes one.
pub struct IssuancePermit {
    pub(crate) claims: WifClaims,
    /// The workload that exchanged.
    pub(crate) workload: PrincipalId,
    /// The service it exchanged for, in a delegation.
    pub(crate) service: Option<PrincipalId>,
}

/// Claims that passed every rule of [`check_signable`].
pub struct Signable {
    claims: WifClaims,
}

/// The first rule a permit's claims break.
pub enum Unsignable {
    Header,
    Issuer,
    Audience,
    Principals,
    Identifier,
    Constraints,
    Lifetime,
    Scope,
}

impl IssuancePermit {
    pub closed spec fn spec_claims(self) -> WifClaims {
        self.claims
    }

    pub closed spec fn spec_workload(self) -> PrincipalId {
        self.workload
    }

    pub closed spec fn spec_service(self) -> Option<PrincipalId> {
        self.service
    }

    /// The permitted claims, to read.
    pub fn claims(&self) -> (claims: &WifClaims)
        ensures
            *claims == self.spec_claims(),
    {
        &self.claims
    }

    /// A permit of `claims`, for the crate's finalizers.
    pub(crate) fn new(claims: WifClaims, workload: PrincipalId, service: Option<PrincipalId>) -> (permit:
        Self)
        ensures
            permit.spec_claims() == claims,
            permit.spec_workload() == workload,
            permit.spec_service() == service,
    {
        IssuancePermit { claims, workload, service }
    }
}

impl Signable {
    pub closed spec fn spec_claims(self) -> WifClaims {
        self.claims
    }

    /// The claims to sign, to read.
    pub fn claims(&self) -> (claims: &WifClaims)
        ensures
            *claims == self.spec_claims(),
    {
        &self.claims
    }
}

/// The `alg` value of `algorithm`.
pub open spec fn algorithm_name(algorithm: SigningAlgorithm) -> Seq<u8> {
    match algorithm {
        SigningAlgorithm::Es256 => b"ES256"@,
        SigningAlgorithm::Es384 => b"ES384"@,
    }
}

/// Rule 1.
pub open spec fn header_holds(claims: WifClaims, rules: SigningRules) -> bool {
    &&& claims.typ@ == b"skyoauth-access+jwt"@
    &&& claims.alg@ == algorithm_name(rules.algorithm)
}

/// Rule 4.
pub open spec fn principals_hold(
    claims: WifClaims,
    workload: PrincipalId,
    service: Option<PrincipalId>,
) -> bool {
    match claims.mode {
        ExchangeMode::Direct => {
            &&& claims.act is None
            &&& service is None
            &&& claims.sub.bytes@ == workload.bytes@
        },
        ExchangeMode::Delegation => {
            &&& claims.act is Some
            &&& service is Some
            &&& claims.sub.bytes@ == service->0.bytes@
            &&& claims.act->0.iss.bytes@ == claims.iss.bytes@
            &&& claims.act->0.sub.bytes@ == workload.bytes@
        },
    }
}

/// Rule 5.
pub open spec fn identified(claims: WifClaims) -> bool {
    &&& claims.sub.bytes@.len() > 0
    &&& claims.act is Some ==> claims.act->0.sub.bytes@.len() > 0
    &&& claims.jti.bytes@.len() > 0
    &&& claims.tenant.bytes@.len() > 0
    &&& claims.grant.bytes@.len() > 0
    &&& claims.policy_revision.bytes@.len() > 0
}

/// A dimension with a name of its own and a nonempty set of nonempty
/// values.
pub open spec fn dimension_holds(dimension: Dimension) -> bool {
    &&& 0 < dimension.name.bytes@.len() <= 255
    &&& dimension.name.bytes@ != b"version"@
    &&& dimension.name.bytes@ != b"authorization"@
    &&& dimension.values@.len() > 0
    &&& forall|i: int|
        0 <= i < dimension.values@.len() ==> (#[trigger] dimension.values@[i]).bytes@.len() > 0
    &&& views(dimension.values@).no_duplicates()
}

/// The dimension names of a list.
pub open spec fn dimension_names(dimensions: Seq<Dimension>) -> Seq<Seq<u8>> {
    dimensions.map_values(|dimension: Dimension| dimension.name.bytes@)
}

/// Dimensions that each hold, with names of their own.
pub open spec fn dimensions_hold(dimensions: Seq<Dimension>) -> bool {
    &&& forall|i: int| 0 <= i < dimensions.len() ==> dimension_holds(#[trigger] dimensions[i])
    &&& dimension_names(dimensions).no_duplicates()
}

/// Rule 6.
pub open spec fn constraints_hold(constraints: Allowlist) -> bool {
    &&& constraints.version == 1
    &&& dimensions_hold(constraints.dimensions@)
}

/// Rule 7.
pub open spec fn lifetime_holds(claims: WifClaims) -> bool {
    &&& claims.iat.0 <= claims.nbf.0 < claims.exp.0
    &&& claims.exp.0 - claims.iat.0 <= 300
}

/// Rule 8.
pub open spec fn scopes_hold(scope: Seq<ScopeToken>) -> bool {
    &&& scope.len() > 0
    &&& strictly_sorted(views(scope))
    &&& forall|i: int|
        0 <= i < scope.len() ==> crate::scope::is_token((#[trigger] scope[i]).bytes@)
}

/// The first rule broken, if any.
pub open spec fn broken(
    claims: WifClaims,
    workload: PrincipalId,
    service: Option<PrincipalId>,
    rules: SigningRules,
) -> Option<Unsignable> {
    if !header_holds(claims, rules) {
        Some(Unsignable::Header)
    } else if claims.iss.bytes@ != rules.issuer.bytes@ {
        Some(Unsignable::Issuer)
    } else if !views(rules.audiences@).contains(claims.aud.bytes@) {
        Some(Unsignable::Audience)
    } else if !principals_hold(claims, workload, service) {
        Some(Unsignable::Principals)
    } else if !identified(claims) {
        Some(Unsignable::Identifier)
    } else if !constraints_hold(claims.constraints) {
        Some(Unsignable::Constraints)
    } else if !lifetime_holds(claims) {
        Some(Unsignable::Lifetime)
    } else if !scopes_hold(claims.scope@) {
        Some(Unsignable::Scope)
    } else {
        None
    }
}

/// The permit's claims, unchanged, if they break no rule; else the first one
/// they break.
pub fn check_signable(permit: IssuancePermit, rules: &SigningRules) -> (checked: Result<
    Signable,
    Unsignable,
>)
    ensures
        match checked {
            Ok(signable) => {
                &&& broken(
                    permit.spec_claims(),
                    permit.spec_workload(),
                    permit.spec_service(),
                    *rules,
                ) is None
                &&& signable.spec_claims() == permit.spec_claims()
            },
            Err(refusal) => broken(
                permit.spec_claims(),
                permit.spec_workload(),
                permit.spec_service(),
                *rules,
            ) == Some(refusal),
        },
{
    let claims = permit.claims;
    let workload = permit.workload;
    let service = permit.service;
    if !check_header(&claims, &rules.algorithm) {
        return Err(Unsignable::Header);
    }
    if !equal(claims.iss.bytes.as_slice(), rules.issuer.bytes.as_slice()) {
        return Err(Unsignable::Issuer);
    }
    if !contains(rules.audiences.as_slice(), claims.aud.bytes.as_slice()) {
        return Err(Unsignable::Audience);
    }
    if !check_principals(&claims, &workload, &service) {
        return Err(Unsignable::Principals);
    }
    if !check_identified(&claims) {
        return Err(Unsignable::Identifier);
    }
    if !check_constraints(&claims.constraints) {
        return Err(Unsignable::Constraints);
    }
    if !check_lifetime(&claims) {
        return Err(Unsignable::Lifetime);
    }
    if !check_scopes(claims.scope.as_slice()) {
        return Err(Unsignable::Scope);
    }
    Ok(Signable { claims })
}

fn check_header(claims: &WifClaims, algorithm: &SigningAlgorithm) -> (holds: bool)
    ensures
        holds == (claims.typ@ == b"skyoauth-access+jwt"@ && claims.alg@ == algorithm_name(
            *algorithm,
        )),
{
    let name: &[u8] = match algorithm {
        SigningAlgorithm::Es256 => b"ES256",
        SigningAlgorithm::Es384 => b"ES384",
    };
    equal(claims.typ.as_slice(), b"skyoauth-access+jwt") && equal(claims.alg.as_slice(), name)
}

fn check_principals(
    claims: &WifClaims,
    workload: &PrincipalId,
    service: &Option<PrincipalId>,
) -> (holds: bool)
    ensures
        holds == principals_hold(*claims, *workload, *service),
{
    match &claims.mode {
        ExchangeMode::Direct => claims.act.is_none() && service.is_none() && equal(
            claims.sub.bytes.as_slice(),
            workload.bytes.as_slice(),
        ),
        ExchangeMode::Delegation => match (&claims.act, service) {
            (Some(act), Some(service)) => equal(
                claims.sub.bytes.as_slice(),
                service.bytes.as_slice(),
            ) && equal(act.iss.bytes.as_slice(), claims.iss.bytes.as_slice()) && equal(
                act.sub.bytes.as_slice(),
                workload.bytes.as_slice(),
            ),
            _ => false,
        },
    }
}

fn check_identified(claims: &WifClaims) -> (holds: bool)
    ensures
        holds == identified(*claims),
{
    let actor = match &claims.act {
        Some(act) => !act.sub.bytes.is_empty(),
        None => true,
    };
    actor && !claims.sub.bytes.is_empty() && !claims.jti.bytes.is_empty()
        && !claims.tenant.bytes.is_empty() && !claims.grant.bytes.is_empty()
        && !claims.policy_revision.bytes.is_empty()
}

fn check_dimension(dimension: &Dimension) -> (holds: bool)
    ensures
        holds == dimension_holds(*dimension),
{
    let name = dimension.name.bytes.as_slice();
    if name.is_empty() || name.len() > 255 || equal(name, b"version") || equal(
        name,
        b"authorization",
    ) || dimension.values.is_empty() {
        return false;
    }
    let mut at: usize = 0;
    while at < dimension.values.len()
        invariant
            at <= dimension.values@.len(),
            forall|i: int|
                0 <= i < at ==> (#[trigger] dimension.values@[i]).bytes@.len() > 0,
        decreases dimension.values@.len() - at,
    {
        if dimension.values.as_slice()[at].bytes.is_empty() {
            return false;
        }
        at += 1;
    }
    all_distinct(dimension.values.as_slice())
}

fn check_constraints(constraints: &Allowlist) -> (holds: bool)
    ensures
        holds == constraints_hold(*constraints),
{
    constraints.version == 1 && check_dimensions(constraints.dimensions.as_slice())
}

/// Whether `dimensions` hold, for the crate's other decisions.
pub(crate) fn check_dimensions(dimensions: &[Dimension]) -> (holds: bool)
    ensures
        holds == dimensions_hold(dimensions@),
{
    let ghost names = dimension_names(dimensions@);
    let mut at: usize = 0;
    while at < dimensions.len()
        invariant
            at <= dimensions@.len(),
            names == dimension_names(dimensions@),
            forall|i: int| 0 <= i < at ==> dimension_holds(#[trigger] dimensions@[i]),
            forall|i: int, j: int|
                0 <= i < j < dimensions@.len() && i < at ==> #[trigger] names[i]
                    != #[trigger] names[j],
        decreases dimensions@.len() - at,
    {
        if !check_dimension(&dimensions[at]) {
            return false;
        }
        let mut other: usize = at + 1;
        while other < dimensions.len()
            invariant
                at < dimensions@.len(),
                at < other <= dimensions@.len(),
                names == dimension_names(dimensions@),
                forall|j: int| at < j < other ==> names[at as int] != #[trigger] names[j],
            decreases dimensions@.len() - other,
        {
            if equal(
                dimensions[at].name.bytes.as_slice(),
                dimensions[other].name.bytes.as_slice(),
            ) {
                assert(names[at as int] == names[other as int]);
                return false;
            }
            other += 1;
        }
        at += 1;
    }
    true
}

fn check_lifetime(claims: &WifClaims) -> (holds: bool)
    ensures
        holds == lifetime_holds(*claims),
{
    if !(claims.iat.0 <= claims.nbf.0 && claims.nbf.0 < claims.exp.0) {
        return false;
    }
    match claims.exp.0.checked_sub(claims.iat.0) {
        Some(lifetime) => lifetime <= 300,
        None => false,
    }
}

fn check_scopes(scope: &[ScopeToken]) -> (holds: bool)
    ensures
        holds == scopes_hold(scope@),
{
    if scope.is_empty() {
        return false;
    }
    let ghost all = views(scope@);
    let mut at: usize = 0;
    while at < scope.len()
        invariant
            at <= scope@.len(),
            all == views(scope@),
            forall|i: int|
                0 <= i < at ==> crate::scope::is_token((#[trigger] scope@[i]).bytes@),
            strictly_sorted(all.take(at as int)),
        decreases scope@.len() - at,
    {
        if !is_scope_token(scope[at].bytes.as_slice()) {
            return false;
        }
        if at > 0 {
            let order = compare(scope[at - 1].bytes.as_slice(), scope[at].bytes.as_slice());
            assert(all[at - 1] == scope@[at - 1].bytes@);
            assert(all[at as int] == scope@[at as int].bytes@);
            match order {
                Order::Less => {},
                Order::Equal => {
                    proof {
                        crate::bytes::lex_lt_irreflexive(all[at as int]);
                    }
                    assert(!lex_lt(all[at - 1], all[at as int]));
                    return false;
                },
                Order::Greater => {
                    proof {
                        crate::bytes::lex_lt_irreflexive(all[at as int]);
                        if lex_lt(all[at - 1], all[at as int]) {
                            lex_lt_transitive(all[at as int], all[at - 1], all[at as int]);
                        }
                    }
                    assert(!lex_lt(all[at - 1], all[at as int]));
                    return false;
                },
            }
        }
        proof {
            let taken = all.take(at + 1);
            assert forall|i: int, j: int| 0 <= i < j < taken.len() implies lex_lt(
                #[trigger] taken[i],
                #[trigger] taken[j],
            ) by {
                if j < at {
                    assert(all.take(at as int)[i] == taken[i]);
                    assert(all.take(at as int)[j] == taken[j]);
                } else if i < at - 1 {
                    assert(all.take(at as int)[i] == taken[i]);
                    assert(all.take(at as int)[at - 1] == all[at - 1]);
                    lex_lt_transitive(taken[i], all[at - 1], taken[j]);
                }
            }
        }
        at += 1;
    }
    assert(all.take(all.len() as int) =~= all);
    true
}

} // verus!
