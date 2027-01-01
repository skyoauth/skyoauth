//! The workload exchange's decision (M2 WP4, V2; ADR-015 items 4 and 6;
//! ADR-016 items 3 to 8 and 11; T12.6, T12.7, T20.2, T21.4, T21.5):
//! [`decide_exchange`] takes the request, the evidence verified at the
//! selected source, the authority as read and the time, and either refuses
//! with the first rule broken or proposes the token: a [`Candidate`] for a
//! `reusable` source, or a [`Pending`] consumption for a `single_use` one.
//!
//! The rules, in the order of the refusals ([`Refusal`]; each
//! [`GrantRefusal`] is one `invalid_grant` on the wire):
//!
//! 1. `Malformed`: the time is before the epoch, the output `jti` is
//!    empty, or the skew is outside 0 to 120 seconds (lifetimes, "Skew").
//! 2. `Source`: the source is the request's and enabled.
//! 3. `Grant`: the grant is the request's, enabled, with the request's mode
//!    (an impersonation grant never issues), activation state
//!    `not_required`, a maximum TTL of 1 to 300 seconds, and a target
//!    service exactly for delegation (IR-045).
//! 4. `Tenant`: the grant is of the source's tenant, which is enabled. That
//!    tenant is the decision's; the request names none (IR-033).
//! 5. `Expired`: a grant `valid_until` is in a later second than the time.
//! 6. `Actor`: the grant's actor is an enabled workload of the tenant.
//! 7. `Service`: for delegation, the grant's target service identity and
//!    its principal are enabled and of the tenant, the principal a service.
//! 8. `Proof`: the evidence was verified at the source, with the source
//!    row's tenant, at the revision read, and is the source kind's: a token
//!    for `oidc_discovery`, a token with its key version for
//!    `uploaded_jwks`, a TokenReview result for `kubernetes_token_review`.
//!    A token's `exp` is in a later second than the time; a TokenReview
//!    result is at most 10 seconds old and not later than the time. Rules
//!    2 to 9 come before the paths part, so evidence of another tenant
//!    refuses on the reusable and the single-use path alike.
//! 9. `Replay`: a `single_use` source is an `oidc_discovery` or
//!    `uploaded_jwks` source with the `on_demand_jwt` profile, and the
//!    evidence a token with a nonempty `jti` (ADR-016 items 6 and 8).
//! 10. `Malformed`: the grant's allowed bindings repeat an ID, the binding
//!     rows repeat one or hold one the grant does not allow, or the
//!     evidence or a row's policy names a claim twice.
//! 11. `Binding`: a binding row is usable when it is of the grant's tenant
//!     and actor, on the source, enabled, of a template that fits the source
//!     (on a GitHub source only `github_production`, on a source of
//!     Kubernetes service accounts only `kubernetes_production`; ADR-016
//!     item 4), matches the evidence and, on a GitHub source
//!     (`binding::github_issuer`), meets the GitHub rule
//!     (`binding::github_rule`); none is.
//!     The selected binding is the usable one with the byte-wise least ID.
//! 12. `Target`: the audience is an enabled resource server's that allows
//!     `wif`, in the grant's set and, for delegation, in the service's, with
//!     an enabled assignment to the tenant that allows `wif` (IR-083,
//!     IR-110).
//! 13. `Scope`: the scopes resolve as `scope::resolve_scopes` resolves them
//!     (OQ-IR-11: repeats are removed) within the resource server's, the
//!     assignment's, the grant's and, for delegation, the service's scopes.
//! 14. `Constraints`: the grant's dimensions and, for delegation, the
//!     service's hold as an allowlist's do; the server has a version 1
//!     schema and the assignment admits version 1; each issued dimension is
//!     in the schema, each required one is issued, and no intersection is
//!     empty (IR-120 to IR-123, IR-140, IR-141).
//!
//! What is issued: the tenant (the source's and the evidence's), the grant
//! and its mode; `sub` the actor
//! (direct) or the target service (delegation), whose `act.sub` is the
//! actor; the audience; `iat` and `nbf` the time's second; `exp` the least
//! of `iat` plus 300, `iat` plus the grant's maximum TTL and the second of
//! its `valid_until`; `jti` the output `jti`; the resolved scopes; and the
//! constraints: each of the grant's dimensions, narrowed for delegation to
//! the values every service dimension of its name holds, then each service
//! dimension the grant does not name; they are proved to meet the signing
//! core's constraint rule (version 1, names and values nonempty and
//! distinct). With them come the dependencies to
//! snapshot, each with its revision, and the facts of the proof: a token's
//! `exp` and, for an uploaded key, its keyset and version as verified, or a
//! TokenReview result's time.
//!
//! What the decision leaves to its callers:
//!
//! - the request's shape, and its precedence over everything here;
//! - verifying the proof (signature, issuer, audience and time) and that
//!   the evidence's claims are its verified claims, and its tenant the one
//!   the verifier read with the source;
//! - that the authority was read completely, by one tenant: the rows the
//!   request and the grant name, the grant with all its allowed binding IDs,
//!   and every row of those bindings at the selected source;
//! - which `GrantRefusal` the response names: none;
//! - consuming a single-use proof (V1) and the finalize transaction, whose
//!   decision is V3's ([`crate::finish`]).
//!
//! Nothing outside the crate can make a candidate:
//!
//! ```compile_fail,E0451
//! use skyoauth_core::exchange::{Candidate, Dependencies, ProofFacts, Proposed};
//! fn forge(proposed: Proposed, dependencies: Dependencies, facts: ProofFacts) -> Candidate {
//!     Candidate { proposed, dependencies, facts }
//! }
//! ```
//!
//! nor a pending consumption:
//!
//! ```compile_fail,E0451
//! use skyoauth_core::exchange::{Candidate, Pending};
//! use skyoauth_core::opaque::Jti;
//! fn forge(candidate: Candidate, jti: Jti) -> Pending {
//!     Pending { candidate, jti, skew: 60 }
//! }
//! ```

use vstd::prelude::*;

use crate::approval::{ActivationState, GrantMode, ObjectKey, Status};
use crate::binding::{
    Binding, Claim, check_github_rule, check_match, distinct_names, is_github_issuer,
};
use crate::bytes::{Order, compare, equal};
use crate::issuance::{Allowlist, Dimension, ExchangeMode, check_dimensions};
use crate::opaque::{
    AssignmentId, AssignmentKind, Audience, BindingId, BindingKind, DimensionName, DimensionValue,
    Fingerprint, GrantId, GrantKind, Issuer, Jti, KeyVersionId, KeysetId, Microseconds, Opaque,
    PrincipalId, PrincipalKind, ResourceServerId, ResourceServerKind, Revision, ScopeToken,
    Seconds, SourceId, SourceKind, TenantId, TenantKind, all_distinct, contains, copy, copy_all,
};
use crate::scope::{ScopeRequest, insert_unique, is_scope_token};

// Specification items, which only the verifier sees.
#[cfg(verus_keep_ghost)]
use crate::binding::names;
#[cfg(verus_keep_ghost)]
use crate::bytes::{lex_lt, lex_lt_transitive, strictly_sorted};
#[cfg(verus_keep_ghost)]
use crate::opaque::views;

verus! {

/// `trust_source.kind`.
pub enum SourceType {
    OidcDiscovery,
    UploadedJwks,
    KubernetesTokenReview,
}

/// `trust_source.assertion_profile`.
pub enum AssertionProfile {
    OnDemandJwt,
    ReusableJwt,
    ProjectedServiceAccount,
}

/// `trust_source.replay_mode`.
pub enum ReplayMode {
    Reusable,
    SingleUse,
}

/// `principal.kind`.
pub enum PrincipalType {
    Human,
    Workload,
    Service,
}

/// The token request, as parsed.
pub struct ExchangeRequest {
    /// The profile: direct, or delegation.
    pub mode: ExchangeMode,
    pub source: SourceId,
    pub grant: GrantId,
    pub audience: Audience,
    pub scope: ScopeRequest,
}

/// The uploaded keyset version whose key verified a token, as the verifier
/// read it with its keyset (WP8 obligation of the M2 decision record).
pub struct KeyVersion {
    pub keyset: KeysetId,
    pub keyset_revision: Revision,
    pub id: KeyVersionId,
    pub revision: Revision,
    pub fingerprint: Fingerprint,
    /// The version's validity window, `[effective_at, expires_at)`.
    pub effective_at: Microseconds,
    pub expires_at: Option<Microseconds>,
}

/// A token the source's verifier accepted.
pub struct VerifiedToken {
    pub exp: Seconds,
    pub jti: Option<Jti>,
    /// The keyset version whose key verified it, for an `uploaded_jwks`
    /// source.
    pub key_version: Option<KeyVersion>,
}

/// A TokenReview result.
pub struct ReviewResult {
    pub reviewed_at: Microseconds,
}

/// How the evidence was verified.
pub enum Proof {
    Token(VerifiedToken),
    Review(ReviewResult),
}

/// The evidence verified at a source.
pub struct VerifiedEvidence {
    pub source: SourceId,
    /// The source's tenant, as the verifier read it with the source.
    pub tenant: TenantId,
    /// The source's revision it was verified under.
    pub source_revision: Revision,
    pub claims: Vec<Claim>,
    pub proof: Proof,
}

/// What replay enforcement takes. V1 (WP8) adds the digest key versions,
/// the digests and the drains.
pub struct ReplayFacts {
    /// The clock skew, in seconds.
    pub skew: i64,
}

pub struct TenantRow {
    pub id: TenantId,
    pub status: Status,
    pub revision: Revision,
}

pub struct SourceRow {
    pub id: SourceId,
    pub tenant: TenantId,
    pub kind: SourceType,
    pub exact_issuer: Issuer,
    pub assertion_profile: AssertionProfile,
    pub replay_mode: ReplayMode,
    pub status: Status,
    pub revision: Revision,
}

pub struct PrincipalRow {
    pub id: PrincipalId,
    pub tenant: TenantId,
    pub kind: PrincipalType,
    pub status: Status,
    pub revision: Revision,
}

pub struct GrantRow {
    pub id: GrantId,
    pub tenant: TenantId,
    pub actor: PrincipalId,
    pub target_service: Option<PrincipalId>,
    pub mode: GrantMode,
    pub scopes: Vec<ScopeToken>,
    pub default_scopes: Option<Vec<ScopeToken>>,
    /// `resource_constraints`, as dimensions.
    pub resource_constraints: Vec<Dimension>,
    /// Seconds.
    pub max_ttl: i64,
    pub valid_until: Option<Microseconds>,
    pub status: Status,
    pub activation_state: ActivationState,
    pub allowed_binding_ids: Vec<BindingId>,
    pub resource_server_ids: Vec<ResourceServerId>,
    pub revision: Revision,
}

/// A service identity; its ID is its principal's.
pub struct ServiceRow {
    pub id: PrincipalId,
    pub tenant: TenantId,
    pub max_scopes: Vec<ScopeToken>,
    /// `max_resource_constraints`, as dimensions.
    pub max_resource_constraints: Vec<Dimension>,
    pub resource_server_ids: Vec<ResourceServerId>,
    pub status: Status,
    pub revision: Revision,
}

/// `principal_binding.profile`, the binding's template.
pub enum BindingProfile {
    GithubProduction,
    KubernetesProduction,
    GenericProduction,
}

/// A row of the grant's allowed bindings.
pub struct BindingRow {
    pub binding: Binding,
    pub profile: BindingProfile,
    pub tenant: TenantId,
    pub source: SourceId,
    pub workload: PrincipalId,
    pub status: Status,
}

/// A dimension of a constraint schema.
pub struct SchemaDimension {
    pub name: DimensionName,
    pub required: bool,
}

pub struct ResourceServerRow {
    pub id: ResourceServerId,
    pub audience: Audience,
    /// Whether `allowed_profiles` holds `wif`.
    pub allows_wif: bool,
    pub scopes: Vec<ScopeToken>,
    /// The dimensions of its version 1 schema; `None` without one.
    pub schema: Option<Vec<SchemaDimension>>,
    pub status: Status,
    pub revision: Revision,
}

pub struct AssignmentRow {
    pub id: AssignmentId,
    pub resource_server: ResourceServerId,
    pub tenant: TenantId,
    /// Whether `allowed_profiles` holds `wif`.
    pub allows_wif: bool,
    pub allowed_scopes: Vec<ScopeToken>,
    /// Whether `constraint_versions` holds 1.
    pub admits_version_1: bool,
    pub status: Status,
    pub revision: Revision,
}

/// An uploaded trust keyset.
pub struct KeysetRow {
    pub id: KeysetId,
    pub tenant: TenantId,
    pub status: Status,
    pub revision: Revision,
}

/// A version of an uploaded trust keyset.
pub struct KeyVersionRow {
    pub id: KeyVersionId,
    pub tenant: TenantId,
    /// Its keyset.
    pub keyset: KeysetId,
    pub fingerprint: Fingerprint,
    pub effective_at: Microseconds,
    pub expires_at: Option<Microseconds>,
    pub status: Status,
    pub revision: Revision,
}

/// The rows the decision reads, as read; an absent one is `None`.
pub struct Authority {
    /// The tenant of the source.
    pub tenant: Option<TenantRow>,
    /// The request's source.
    pub source: Option<SourceRow>,
    /// The request's grant.
    pub grant: Option<GrantRow>,
    /// The grant's actor.
    pub actor: Option<PrincipalRow>,
    /// The grant's target service identity.
    pub service: Option<ServiceRow>,
    /// Its principal.
    pub service_principal: Option<PrincipalRow>,
    /// Every row of the grant's allowed bindings, in any order: the finalize
    /// read's rows, not the eligible set that grant selection loads without
    /// their profiles.
    pub bindings: Vec<BindingRow>,
    /// The resource server of the request's audience.
    pub resource_server: Option<ResourceServerRow>,
    /// Its assignment to the tenant.
    pub assignment: Option<AssignmentRow>,
    /// The keyset of an `uploaded_jwks` token's key version; only the
    /// finalizers read it.
    pub keyset: Option<KeysetRow>,
    /// That key version; only the finalizers read it.
    pub key_version: Option<KeyVersionRow>,
}

/// Why the source, grant, binding or proof refuses: one `invalid_grant`.
pub enum GrantRefusal {
    Source,
    Grant,
    Tenant,
    Expired,
    Actor,
    Service,
    Proof,
    Replay,
    Binding,
}

/// The first rule broken.
pub enum Refusal {
    /// `invalid_grant`.
    Grant(GrantRefusal),
    /// `invalid_target`.
    Target,
    /// `invalid_scope`.
    Scope,
    /// The constraints cannot be issued for the audience.
    Constraints,
    /// Input the decision is not defined on.
    Malformed,
}

/// The claims a token would carry, but `iss`, `typ`, `alg` and the policy
/// revision, with the principals they were decided for.
pub struct Proposed {
    pub tenant: TenantId,
    pub grant: GrantId,
    pub mode: ExchangeMode,
    /// The actor: `sub` of a direct token, `act.sub` of a delegated one.
    pub workload: PrincipalId,
    /// The target service, for delegation.
    pub service: Option<PrincipalId>,
    pub sub: PrincipalId,
    pub aud: Audience,
    pub iat: Seconds,
    pub nbf: Seconds,
    pub exp: Seconds,
    pub jti: Jti,
    pub scope: Vec<ScopeToken>,
    pub constraints: Allowlist,
}

/// The decision's dependencies, each with its revision as read.
pub struct Dependencies {
    pub tenant: ObjectKey<TenantKind>,
    pub source: ObjectKey<SourceKind>,
    pub grant: ObjectKey<GrantKind>,
    pub actor: ObjectKey<PrincipalKind>,
    pub binding: ObjectKey<BindingKind>,
    /// The service identity, for delegation.
    pub service: Option<ObjectKey<PrincipalKind>>,
    /// Its principal, for delegation.
    pub service_principal: Option<ObjectKey<PrincipalKind>>,
    pub resource_server: ObjectKey<ResourceServerKind>,
    pub assignment: ObjectKey<AssignmentKind>,
}

/// What the proof was, for the recheck at the finalize.
pub struct ProofFacts {
    /// A token's `exp`.
    pub exp: Option<Seconds>,
    /// A TokenReview result's time.
    pub reviewed_at: Option<Microseconds>,
    /// An `uploaded_jwks` token's key version.
    pub key_version: Option<KeyVersion>,
}

/// An exchange the decision permits. No function outside the crate makes
/// one.
pub struct Candidate {
    pub(crate) proposed: Proposed,
    pub(crate) dependencies: Dependencies,
    pub(crate) facts: ProofFacts,
}

/// A permitted exchange whose single-use proof must be consumed first. No
/// function outside the crate makes one.
pub struct Pending {
    pub(crate) candidate: Candidate,
    /// The proof's verified `jti`.
    pub(crate) jti: Jti,
    /// The clock skew, in seconds.
    pub(crate) skew: i64,
}

/// The decision.
pub enum Decision {
    Refused(Refusal),
    Reusable(Candidate),
    NeedsConsumption(Pending),
}

impl Candidate {
    pub closed spec fn spec_proposed(self) -> Proposed {
        self.proposed
    }

    pub closed spec fn spec_dependencies(self) -> Dependencies {
        self.dependencies
    }

    pub closed spec fn spec_facts(self) -> ProofFacts {
        self.facts
    }

    /// The claims, to read.
    pub fn proposed(&self) -> (proposed: &Proposed)
        ensures
            *proposed == self.spec_proposed(),
    {
        &self.proposed
    }

    /// The dependencies, to read.
    pub fn dependencies(&self) -> (dependencies: &Dependencies)
        ensures
            *dependencies == self.spec_dependencies(),
    {
        &self.dependencies
    }

    /// The proof's facts, to read.
    pub fn facts(&self) -> (facts: &ProofFacts)
        ensures
            *facts == self.spec_facts(),
    {
        &self.facts
    }

    /// The claims, for the crate's finalizers, which consume the candidate.
    pub(crate) fn into_proposed(self) -> (proposed: Proposed)
        ensures
            proposed == self.spec_proposed(),
    {
        self.proposed
    }
}

impl Pending {
    pub closed spec fn spec_candidate(self) -> Candidate {
        self.candidate
    }

    pub closed spec fn spec_jti(self) -> Jti {
        self.jti
    }

    pub closed spec fn spec_skew(self) -> i64 {
        self.skew
    }

    /// The candidate, to read.
    pub fn candidate(&self) -> (candidate: &Candidate)
        ensures
            *candidate == self.spec_candidate(),
    {
        &self.candidate
    }

    /// The proof's verified `jti`, to read.
    pub fn jti(&self) -> (jti: &Jti)
        ensures
            *jti == self.spec_jti(),
    {
        &self.jti
    }

    /// The clock skew, in seconds.
    pub fn skew(&self) -> (skew: i64)
        ensures
            skew == self.spec_skew(),
    {
        self.skew
    }
}

// ---------------------------------------------------------------------
// The rules.
// ---------------------------------------------------------------------

/// The second of a time.
pub open spec fn second(time: Microseconds) -> int {
    time.0 / 1_000_000
}

/// Rule 1.
pub open spec fn defined(now: Microseconds, output_jti: Jti, replay: ReplayFacts) -> bool {
    &&& now.0 >= 0
    &&& output_jti.bytes@.len() > 0
    &&& 0 <= replay.skew <= 120
}

/// Rule 2.
pub open spec fn source_holds(request: ExchangeRequest, source: Option<SourceRow>) -> bool {
    &&& source is Some
    &&& source->0.id.bytes@ == request.source.bytes@
    &&& source->0.status is Enabled
}

/// Rule 3.
pub open spec fn grant_holds(request: ExchangeRequest, grant: Option<GrantRow>) -> bool {
    &&& grant is Some
    &&& grant->0.id.bytes@ == request.grant.bytes@
    &&& grant->0.status is Enabled
    &&& grant->0.activation_state is NotRequired
    &&& 1 <= grant->0.max_ttl <= 300
    &&& match request.mode {
        ExchangeMode::Direct => grant->0.mode is Direct && grant->0.target_service is None,
        ExchangeMode::Delegation => grant->0.mode is Delegation && grant->0.target_service is Some,
    }
}

/// Rule 4.
pub open spec fn tenant_holds(
    source: SourceRow,
    grant: GrantRow,
    tenant: Option<TenantRow>,
) -> bool {
    &&& grant.tenant.bytes@ == source.tenant.bytes@
    &&& tenant is Some
    &&& tenant->0.id.bytes@ == source.tenant.bytes@
    &&& tenant->0.status is Enabled
}

/// Rule 5.
pub open spec fn grant_unexpired(grant: GrantRow, now: Microseconds) -> bool {
    match grant.valid_until {
        Some(until) => until.0 >= 0 && second(until) > second(now),
        None => true,
    }
}

/// Rule 6.
pub open spec fn actor_holds(grant: GrantRow, actor: Option<PrincipalRow>) -> bool {
    &&& actor is Some
    &&& actor->0.id.bytes@ == grant.actor.bytes@
    &&& actor->0.tenant.bytes@ == grant.tenant.bytes@
    &&& actor->0.kind is Workload
    &&& actor->0.status is Enabled
}

/// Rule 7.
pub open spec fn service_holds(
    grant: GrantRow,
    service: Option<ServiceRow>,
    principal: Option<PrincipalRow>,
) -> bool {
    match grant.target_service {
        None => true,
        Some(target) => {
            &&& service is Some
            &&& service->0.id.bytes@ == target.bytes@
            &&& service->0.tenant.bytes@ == grant.tenant.bytes@
            &&& service->0.status is Enabled
            &&& principal is Some
            &&& principal->0.id.bytes@ == target.bytes@
            &&& principal->0.tenant.bytes@ == grant.tenant.bytes@
            &&& principal->0.kind is Service
            &&& principal->0.status is Enabled
        },
    }
}

/// Rule 8.
pub open spec fn proof_holds(
    source: SourceRow,
    evidence: VerifiedEvidence,
    now: Microseconds,
) -> bool {
    &&& evidence.source.bytes@ == source.id.bytes@
    &&& evidence.tenant.bytes@ == source.tenant.bytes@
    &&& evidence.source_revision == source.revision
    &&& match evidence.proof {
        Proof::Token(token) => {
            &&& match source.kind {
                SourceType::OidcDiscovery => token.key_version is None,
                SourceType::UploadedJwks => token.key_version is Some,
                SourceType::KubernetesTokenReview => false,
            }
            &&& second(now) < token.exp.0
        },
        Proof::Review(review) => {
            &&& source.kind is KubernetesTokenReview
            &&& review.reviewed_at.0 <= now.0
            &&& now.0 - review.reviewed_at.0 <= 10_000_000
        },
    }
}

/// Whether a `single_use` source may consume this evidence.
pub open spec fn single_use_eligible(source: SourceRow, evidence: VerifiedEvidence) -> bool {
    &&& (source.kind is OidcDiscovery || source.kind is UploadedJwks)
    &&& source.assertion_profile is OnDemandJwt
    &&& match evidence.proof {
        Proof::Token(token) => token.jti is Some && token.jti->0.bytes@.len() > 0,
        Proof::Review(_) => false,
    }
}

/// Rule 9.
pub open spec fn replay_holds(source: SourceRow, evidence: VerifiedEvidence) -> bool {
    match source.replay_mode {
        ReplayMode::Reusable => true,
        ReplayMode::SingleUse => single_use_eligible(source, evidence),
    }
}

/// Rules 2 to 9: the first broken.
pub open spec fn grant_refusal(
    request: ExchangeRequest,
    evidence: VerifiedEvidence,
    authority: Authority,
    now: Microseconds,
) -> Option<GrantRefusal> {
    if !source_holds(request, authority.source) {
        Some(GrantRefusal::Source)
    } else if !grant_holds(request, authority.grant) {
        Some(GrantRefusal::Grant)
    } else if !tenant_holds(authority.source->0, authority.grant->0, authority.tenant) {
        Some(GrantRefusal::Tenant)
    } else if !grant_unexpired(authority.grant->0, now) {
        Some(GrantRefusal::Expired)
    } else if !actor_holds(authority.grant->0, authority.actor) {
        Some(GrantRefusal::Actor)
    } else if !service_holds(authority.grant->0, authority.service, authority.service_principal) {
        Some(GrantRefusal::Service)
    } else if !proof_holds(authority.source->0, evidence, now) {
        Some(GrantRefusal::Proof)
    } else if !replay_holds(authority.source->0, evidence) {
        Some(GrantRefusal::Replay)
    } else {
        None
    }
}

/// The bindings of the rows.
pub open spec fn bindings_of(rows: Seq<BindingRow>) -> Seq<Binding> {
    rows.map_values(|row: BindingRow| row.binding)
}

/// Rule 10.
pub open spec fn rows_hold(grant: GrantRow, rows: Seq<BindingRow>, evidence: Seq<Claim>) -> bool {
    crate::binding::well_formed(grant.allowed_binding_ids@, bindings_of(rows), evidence)
}

/// Whether a binding of this template fits the source (ADR-016 item 4): on a
/// GitHub source only `github_production`, and on a source of Kubernetes
/// service accounts only `kubernetes_production`.
pub open spec fn template_fits(profile: BindingProfile, source: SourceRow) -> bool {
    &&& (crate::binding::github_issuer(source.exact_issuer.bytes@)
        ==> profile is GithubProduction)
    &&& ((source.kind is KubernetesTokenReview
        || source.assertion_profile is ProjectedServiceAccount)
        ==> profile is KubernetesProduction)
}

/// A row of the grant's tenant and actor, on the source, enabled and of a
/// template that fits it.
pub open spec fn eligible(row: BindingRow, grant: GrantRow, source: SourceRow) -> bool {
    &&& template_fits(row.profile, source)
    &&& row.tenant.bytes@ == grant.tenant.bytes@
    &&& row.source.bytes@ == source.id.bytes@
    &&& row.workload.bytes@ == grant.actor.bytes@
    &&& row.status is Enabled
}

/// Rule 11: whether the row may be selected.
pub open spec fn usable(
    row: BindingRow,
    grant: GrantRow,
    source: SourceRow,
    evidence: Seq<Claim>,
) -> bool {
    &&& eligible(row, grant, source)
    &&& crate::binding::matches(row.binding, evidence)
    &&& (crate::binding::github_issuer(source.exact_issuer.bytes@) ==> crate::binding::github_rule(
        row.binding.policy@,
        evidence,
    ))
}

/// Rule 11.
pub open spec fn some_usable(
    rows: Seq<BindingRow>,
    grant: GrantRow,
    source: SourceRow,
    evidence: Seq<Claim>,
) -> bool {
    exists|i: int| 0 <= i < rows.len() && usable(#[trigger] rows[i], grant, source, evidence)
}

/// Whether row `chosen` is the usable one with the least ID.
pub open spec fn selected(
    rows: Seq<BindingRow>,
    chosen: int,
    grant: GrantRow,
    source: SourceRow,
    evidence: Seq<Claim>,
) -> bool {
    &&& 0 <= chosen < rows.len()
    &&& usable(rows[chosen], grant, source, evidence)
    &&& forall|i: int|
        0 <= i < rows.len() && i != chosen && usable(#[trigger] rows[i], grant, source, evidence)
            ==> lex_lt(rows[chosen].binding.id.bytes@, rows[i].binding.id.bytes@)
}

/// Rule 12.
pub open spec fn target_holds(
    request: ExchangeRequest,
    grant: GrantRow,
    service: Option<ServiceRow>,
    server: Option<ResourceServerRow>,
    assignment: Option<AssignmentRow>,
) -> bool {
    &&& server is Some
    &&& server->0.audience.bytes@ == request.audience.bytes@
    &&& server->0.status is Enabled
    &&& server->0.allows_wif
    &&& views(grant.resource_server_ids@).contains(server->0.id.bytes@)
    &&& (grant.target_service is Some ==> views(service->0.resource_server_ids@).contains(
        server->0.id.bytes@,
    ))
    &&& assignment is Some
    &&& assignment->0.resource_server.bytes@ == server->0.id.bytes@
    &&& assignment->0.tenant.bytes@ == grant.tenant.bytes@
    &&& assignment->0.status is Enabled
    &&& assignment->0.allows_wif
}

/// The scope ceilings of the decision.
pub open spec fn ceilings(
    grant: GrantRow,
    service: Option<ServiceRow>,
    server: ResourceServerRow,
    assignment: AssignmentRow,
) -> crate::scope::ScopeCeilings {
    crate::scope::ScopeCeilings {
        resource_server: server.scopes,
        assignment: assignment.allowed_scopes,
        grant: grant.scopes,
        target_service: match grant.target_service {
            Some(_) => Some(service->0.max_scopes),
            None => None,
        },
    }
}

/// The list of scopes the request chooses.
pub open spec fn chosen_scopes(request: ExchangeRequest, grant: GrantRow) -> Option<Seq<Seq<u8>>> {
    crate::scope::chosen(
        request.scope,
        match grant.default_scopes {
            Some(defaults) => Some(defaults@),
            None => None,
        },
    )
}

/// Rule 13.
pub open spec fn scope_holds(
    request: ExchangeRequest,
    grant: GrantRow,
    service: Option<ServiceRow>,
    server: ResourceServerRow,
    assignment: AssignmentRow,
) -> bool {
    &&& chosen_scopes(request, grant) is Some
    &&& crate::scope::acceptable(
        chosen_scopes(request, grant)->0,
        ceilings(grant, service, server, assignment),
    )
}

/// The service's dimensions, for delegation; none for a direct grant.
pub open spec fn ceiling_dimensions(
    grant: GrantRow,
    service: Option<ServiceRow>,
) -> Seq<Dimension> {
    match grant.target_service {
        Some(_) => service->0.max_resource_constraints@,
        None => Seq::empty(),
    }
}

/// Whether `value` is in the narrowing of `dimension`: one of its values
/// that every ceiling dimension of its name also holds.
pub open spec fn narrowed(dimension: Dimension, ceiling: Seq<Dimension>, value: Seq<u8>) -> bool {
    &&& views(dimension.values@).contains(value)
    &&& forall|j: int|
        0 <= j < ceiling.len() && (#[trigger] ceiling[j]).name.bytes@ == dimension.name.bytes@
            ==> views(ceiling[j].values@).contains(value)
}

/// Whether the narrowing of `dimension` within `ceiling` holds a value.
pub open spec fn narrowable(dimension: Dimension, ceiling: Seq<Dimension>) -> bool {
    exists|value: Seq<u8>| #[trigger] narrowed(dimension, ceiling, value)
}

/// The names of a schema.
pub open spec fn schema_names(schema: Seq<SchemaDimension>) -> Seq<Seq<u8>> {
    schema.map_values(|dimension: SchemaDimension| dimension.name.bytes@)
}

/// Rule 14, over the grant's dimensions and the ceiling's.
pub open spec fn dimensions_fit(
    dimensions: Seq<Dimension>,
    ceiling: Seq<Dimension>,
    schema: Seq<SchemaDimension>,
) -> bool {
    &&& crate::issuance::dimensions_hold(dimensions)
    &&& crate::issuance::dimensions_hold(ceiling)
    &&& forall|i: int| 0 <= i < dimensions.len() ==> narrowable(#[trigger] dimensions[i], ceiling)
    &&& forall|i: int|
        0 <= i < dimensions.len() ==> schema_names(schema).contains(
            (#[trigger] dimensions[i]).name.bytes@,
        )
    &&& forall|j: int|
        0 <= j < ceiling.len() ==> schema_names(schema).contains(
            (#[trigger] ceiling[j]).name.bytes@,
        )
    &&& forall|k: int|
        0 <= k < schema.len() && (#[trigger] schema[k]).required ==> (
        crate::issuance::dimension_names(dimensions).contains(schema[k].name.bytes@)
            || crate::issuance::dimension_names(ceiling).contains(schema[k].name.bytes@))
}

/// Rule 14.
pub open spec fn constraints_fit(
    grant: GrantRow,
    service: Option<ServiceRow>,
    server: ResourceServerRow,
    assignment: AssignmentRow,
) -> bool {
    &&& server.schema is Some
    &&& assignment.admits_version_1
    &&& dimensions_fit(
        grant.resource_constraints@,
        ceiling_dimensions(grant, service),
        server.schema->0@,
    )
}

/// The first rule broken, if any.
pub open spec fn refusal(
    request: ExchangeRequest,
    evidence: VerifiedEvidence,
    authority: Authority,
    now: Microseconds,
    output_jti: Jti,
    replay: ReplayFacts,
) -> Option<Refusal> {
    let source = authority.source->0;
    let grant = authority.grant->0;
    let server = authority.resource_server->0;
    let assignment = authority.assignment->0;
    if !defined(now, output_jti, replay) {
        Some(Refusal::Malformed)
    } else if grant_refusal(request, evidence, authority, now) is Some {
        Some(Refusal::Grant(grant_refusal(request, evidence, authority, now)->0))
    } else if !rows_hold(grant, authority.bindings@, evidence.claims@) {
        Some(Refusal::Malformed)
    } else if !some_usable(authority.bindings@, grant, source, evidence.claims@) {
        Some(Refusal::Grant(GrantRefusal::Binding))
    } else if !target_holds(
        request,
        grant,
        authority.service,
        authority.resource_server,
        authority.assignment,
    ) {
        Some(Refusal::Target)
    } else if !scope_holds(request, grant, authority.service, server, assignment) {
        Some(Refusal::Scope)
    } else if !constraints_fit(grant, authority.service, server, assignment) {
        Some(Refusal::Constraints)
    } else {
        None
    }
}

// ---------------------------------------------------------------------
// What is issued.
// ---------------------------------------------------------------------

/// The issued `exp`.
pub open spec fn expiry(grant: GrantRow, now: Microseconds) -> int {
    let by_ttl = if grant.max_ttl < 300 {
        second(now) + grant.max_ttl
    } else {
        second(now) + 300
    };
    match grant.valid_until {
        Some(until) => if second(until) < by_ttl {
            second(until)
        } else {
            by_ttl
        },
        None => by_ttl,
    }
}

/// Whether `issued` are the constraint dimensions of the grant's
/// `dimensions` within `ceiling`: each of them narrowed, in its place, then
/// each ceiling dimension they do not name.
pub open spec fn issued(
    issued: Seq<Dimension>,
    dimensions: Seq<Dimension>,
    ceiling: Seq<Dimension>,
) -> bool {
    let named = crate::issuance::dimension_names(dimensions);
    &&& dimensions.len() <= issued.len()
    &&& forall|i: int|
        0 <= i < dimensions.len() ==> narrowing(#[trigger] issued[i], dimensions[i], ceiling)
    &&& forall|k: int|
        dimensions.len() <= k < issued.len() ==> from_ceiling(#[trigger] issued[k], ceiling, named)
    &&& forall|j: int|
        0 <= j < ceiling.len() && !named.contains((#[trigger] ceiling[j]).name.bytes@)
            ==> issued_from(issued, dimensions.len() as int, ceiling[j])
}

/// Whether `issued` is the narrowing of `dimension` within `ceiling`.
pub open spec fn narrowing(
    issued: Dimension,
    dimension: Dimension,
    ceiling: Seq<Dimension>,
) -> bool {
    &&& issued.name.bytes@ == dimension.name.bytes@
    &&& forall|value: Seq<u8>|
        #[trigger] views(issued.values@).contains(value) <==> narrowed(dimension, ceiling, value)
}

/// Whether `copied` has the name and values of `dimension`.
pub open spec fn same_dimension(copied: Dimension, dimension: Dimension) -> bool {
    &&& copied.name.bytes@ == dimension.name.bytes@
    &&& views(copied.values@) == views(dimension.values@)
}

/// Whether `issued` is a ceiling dimension no name of `named` names.
pub open spec fn from_ceiling(
    issued: Dimension,
    ceiling: Seq<Dimension>,
    named: Seq<Seq<u8>>,
) -> bool {
    exists|j: int|
        0 <= j < ceiling.len() && !named.contains(ceiling[j].name.bytes@) && same_dimension(
            issued,
            #[trigger] ceiling[j],
        )
}

/// Whether `issued` has `dimension` at or after `start`.
pub open spec fn issued_from(issued: Seq<Dimension>, start: int, dimension: Dimension) -> bool {
    exists|k: int| start <= k < issued.len() && same_dimension(#[trigger] issued[k], dimension)
}

/// Whether `key` is `id` at `revision`.
pub open spec fn keyed<Kind>(key: ObjectKey<Kind>, id: Seq<u8>, revision: Revision) -> bool {
    key.id.bytes@ == id && key.revision == revision
}

/// Whether `copied` holds what `version` does.
pub open spec fn same_key_version(copied: KeyVersion, version: KeyVersion) -> bool {
    &&& copied.keyset.bytes@ == version.keyset.bytes@
    &&& copied.keyset_revision == version.keyset_revision
    &&& copied.id.bytes@ == version.id.bytes@
    &&& copied.revision == version.revision
    &&& copied.fingerprint.bytes@ == version.fingerprint.bytes@
    &&& copied.effective_at == version.effective_at
    &&& copied.expires_at == version.expires_at
}

/// Whether `facts` are those of `shown`.
pub open spec fn facts_of(facts: ProofFacts, shown: Proof) -> bool {
    match shown {
        Proof::Token(token) => {
            &&& facts.exp == Some(token.exp)
            &&& facts.reviewed_at is None
            &&& match token.key_version {
                Some(version) => facts.key_version is Some && same_key_version(
                    facts.key_version->0,
                    version,
                ),
                None => facts.key_version is None,
            }
        },
        Proof::Review(review) => {
            &&& facts.exp is None
            &&& facts.reviewed_at == Some(review.reviewed_at)
            &&& facts.key_version is None
        },
    }
}

/// Whether `candidate` is what the decision issues.
pub open spec fn candidate_holds(
    candidate: Candidate,
    request: ExchangeRequest,
    evidence: VerifiedEvidence,
    authority: Authority,
    now: Microseconds,
    output_jti: Jti,
) -> bool {
    let proposed = candidate.spec_proposed();
    let dependencies = candidate.spec_dependencies();
    let facts = candidate.spec_facts();
    let source = authority.source->0;
    let grant = authority.grant->0;
    let tenant = authority.tenant->0;
    let actor = authority.actor->0;
    let server = authority.resource_server->0;
    let assignment = authority.assignment->0;
    let rows = authority.bindings@;
    &&& proposed.tenant.bytes@ == source.tenant.bytes@
    &&& proposed.tenant.bytes@ == evidence.tenant.bytes@
    &&& proposed.grant.bytes@ == grant.id.bytes@
    &&& proposed.mode == request.mode
    &&& proposed.workload.bytes@ == grant.actor.bytes@
    &&& match grant.target_service {
        None => {
            &&& proposed.service is None
            &&& proposed.sub.bytes@ == grant.actor.bytes@
            &&& dependencies.service is None
            &&& dependencies.service_principal is None
        },
        Some(target) => {
            &&& proposed.service is Some
            &&& proposed.service->0.bytes@ == target.bytes@
            &&& proposed.sub.bytes@ == target.bytes@
            &&& dependencies.service is Some
            &&& keyed(dependencies.service->0, target.bytes@, authority.service->0.revision)
            &&& dependencies.service_principal is Some
            &&& keyed(
                dependencies.service_principal->0,
                target.bytes@,
                authority.service_principal->0.revision,
            )
        },
    }
    &&& proposed.aud.bytes@ == request.audience.bytes@
    &&& proposed.iat.0 == second(now)
    &&& proposed.nbf.0 == second(now)
    &&& proposed.exp.0 == expiry(grant, now)
    &&& proposed.jti.bytes@ == output_jti.bytes@
    &&& strictly_sorted(views(proposed.scope@))
    &&& forall|token: Seq<u8>|
        views(proposed.scope@).contains(token) <==> chosen_scopes(request, grant)->0.contains(token)
    &&& crate::issuance::constraints_hold(proposed.constraints)
    &&& issued(
        proposed.constraints.dimensions@,
        grant.resource_constraints@,
        ceiling_dimensions(grant, authority.service),
    )
    &&& keyed(dependencies.tenant, tenant.id.bytes@, tenant.revision)
    &&& keyed(dependencies.source, source.id.bytes@, source.revision)
    &&& keyed(dependencies.grant, grant.id.bytes@, grant.revision)
    &&& keyed(dependencies.actor, actor.id.bytes@, actor.revision)
    &&& exists|chosen: int|
        selected(rows, chosen, grant, source, evidence.claims@) && keyed(
            dependencies.binding,
            (#[trigger] rows[chosen]).binding.id.bytes@,
            rows[chosen].binding.revision,
        )
    &&& keyed(dependencies.resource_server, server.id.bytes@, server.revision)
    &&& keyed(dependencies.assignment, assignment.id.bytes@, assignment.revision)
    &&& facts_of(facts, evidence.proof)
}

/// The decision's specification: the first rule broken, or, when none is,
/// the candidate, reusable exactly for a `reusable` source.
pub open spec fn decided(
    decision: Decision,
    request: ExchangeRequest,
    evidence: VerifiedEvidence,
    authority: Authority,
    now: Microseconds,
    output_jti: Jti,
    replay: ReplayFacts,
) -> bool {
    match decision {
        Decision::Refused(refused) => refusal(request, evidence, authority, now, output_jti, replay)
            == Some(refused),
        Decision::Reusable(candidate) => {
            &&& refusal(request, evidence, authority, now, output_jti, replay) is None
            &&& authority.source->0.replay_mode is Reusable
            &&& candidate_holds(candidate, request, evidence, authority, now, output_jti)
        },
        Decision::NeedsConsumption(pending) => {
            &&& refusal(request, evidence, authority, now, output_jti, replay) is None
            &&& authority.source->0.replay_mode is SingleUse
            &&& candidate_holds(
                pending.spec_candidate(),
                request,
                evidence,
                authority,
                now,
                output_jti,
            )
            &&& match evidence.proof {
                Proof::Token(token) => token.jti is Some && pending.spec_jti().bytes@
                    == token.jti->0.bytes@,
                Proof::Review(_) => false,
            }
            &&& pending.spec_skew() == replay.skew
        },
    }
}

// ---------------------------------------------------------------------
// The decision.
// ---------------------------------------------------------------------

/// Decides an exchange: the first rule broken, or the candidate (see the
/// module docs).
pub fn decide_exchange(
    request: &ExchangeRequest,
    evidence: &VerifiedEvidence,
    authority: &Authority,
    now: Microseconds,
    output_jti: Jti,
    replay: &ReplayFacts,
) -> (decision: Decision)
    ensures
        decided(decision, *request, *evidence, *authority, now, output_jti, *replay),
{
    if !(now.0 >= 0 && !output_jti.bytes.is_empty() && 0 <= replay.skew && replay.skew <= 120) {
        return Decision::Refused(Refusal::Malformed);
    }
    if let Some(refused) = check_grant(request, evidence, authority, &now) {
        return Decision::Refused(Refusal::Grant(refused));
    }
    let source = match &authority.source {
        Some(source) => source,
        None => return Decision::Refused(Refusal::Malformed),
    };
    let grant = match &authority.grant {
        Some(grant) => grant,
        None => return Decision::Refused(Refusal::Malformed),
    };
    let chosen = match select_row(
        grant,
        source,
        authority.bindings.as_slice(),
        evidence.claims.as_slice(),
    ) {
        Err(()) => return Decision::Refused(Refusal::Malformed),
        Ok(None) => return Decision::Refused(Refusal::Grant(GrantRefusal::Binding)),
        Ok(Some(chosen)) => chosen,
    };
    if !check_target(
        request,
        grant,
        &authority.service,
        &authority.resource_server,
        &authority.assignment,
    ) {
        return Decision::Refused(Refusal::Target);
    }
    let server = match &authority.resource_server {
        Some(server) => server,
        None => return Decision::Refused(Refusal::Malformed),
    };
    let assignment = match &authority.assignment {
        Some(assignment) => assignment,
        None => return Decision::Refused(Refusal::Malformed),
    };
    let scope = match scopes(request, grant, &authority.service, server, assignment) {
        Some(scope) => scope,
        None => return Decision::Refused(Refusal::Scope),
    };
    let dimensions = match constraints(grant, &authority.service, server, assignment) {
        Some(dimensions) => dimensions,
        None => return Decision::Refused(Refusal::Constraints),
    };
    let tenant = match &authority.tenant {
        Some(tenant) => tenant,
        None => return Decision::Refused(Refusal::Malformed),
    };
    let actor = match &authority.actor {
        Some(actor) => actor,
        None => return Decision::Refused(Refusal::Malformed),
    };
    let (service, service_key, service_principal_key) = match &grant.target_service {
        None => (None, None, None),
        Some(target) => match (&authority.service, &authority.service_principal) {
            (Some(service), Some(principal)) => (
                Some(copy(target)),
                Some(key(&service.id, &service.revision)),
                Some(key(&principal.id, &principal.revision)),
            ),
            _ => return Decision::Refused(Refusal::Malformed),
        },
    };
    let sub = match &grant.target_service {
        None => copy(&grant.actor),
        Some(target) => copy(target),
    };
    let mode = if matches!(request.mode, ExchangeMode::Direct) {
        ExchangeMode::Direct
    } else {
        ExchangeMode::Delegation
    };
    let row = &authority.bindings.as_slice()[chosen];
    let iat = now.0 / 1_000_000;
    let proposed = Proposed {
        tenant: copy(&source.tenant),
        grant: copy(&grant.id),
        mode,
        workload: copy(&grant.actor),
        service,
        sub,
        aud: copy(&request.audience),
        iat: Seconds(iat),
        nbf: Seconds(iat),
        exp: Seconds(expires(grant, &now)),
        jti: output_jti,
        scope,
        constraints: Allowlist { version: 1, dimensions },
    };
    let dependencies = Dependencies {
        tenant: key(&tenant.id, &tenant.revision),
        source: key(&source.id, &source.revision),
        grant: key(&grant.id, &grant.revision),
        actor: key(&actor.id, &actor.revision),
        binding: key(&row.binding.id, &row.binding.revision),
        service: service_key,
        service_principal: service_principal_key,
        resource_server: key(&server.id, &server.revision),
        assignment: key(&assignment.id, &assignment.revision),
    };
    let candidate = Candidate { proposed, dependencies, facts: proof_facts(&evidence.proof) };
    assert(selected(authority.bindings@, chosen as int, *grant, *source, evidence.claims@));
    assert(keyed(
        candidate.dependencies.binding,
        authority.bindings@[chosen as int].binding.id.bytes@,
        authority.bindings@[chosen as int].binding.revision,
    ));
    match source.replay_mode {
        ReplayMode::Reusable => Decision::Reusable(candidate),
        ReplayMode::SingleUse => match &evidence.proof {
            Proof::Token(token) => match &token.jti {
                Some(jti) => Decision::NeedsConsumption(
                    Pending { candidate, jti: copy(jti), skew: replay.skew },
                ),
                None => Decision::Refused(Refusal::Malformed),
            },
            Proof::Review(_) => Decision::Refused(Refusal::Malformed),
        },
    }
}

/// The key of `id` at `revision`.
fn key<Kind>(id: &Opaque<Kind>, revision: &Revision) -> (key: ObjectKey<Kind>)
    ensures
        keyed(key, id.bytes@, *revision),
{
    ObjectKey { id: copy(id), revision: Revision(revision.0) }
}

/// The issued `exp`.
fn expires(grant: &GrantRow, now: &Microseconds) -> (exp: i64)
    requires
        now.0 >= 0,
        1 <= grant.max_ttl <= 300,
        grant.valid_until is Some ==> (grant.valid_until->0).0 >= 0,
    ensures
        exp == expiry(*grant, *now),
{
    let iat = now.0 / 1_000_000;
    let by_ttl = if grant.max_ttl < 300 {
        iat + grant.max_ttl
    } else {
        iat + 300
    };
    match &grant.valid_until {
        Some(until) => {
            let last = until.0 / 1_000_000;
            if last < by_ttl {
                last
            } else {
                by_ttl
            }
        },
        None => by_ttl,
    }
}

/// A copy of `version`.
// The verifier has no specification of `Option::map` with a closure.
#[allow(clippy::manual_map)]
fn copy_key_version(version: &KeyVersion) -> (copied: KeyVersion)
    ensures
        same_key_version(copied, *version),
{
    KeyVersion {
        keyset: copy(&version.keyset),
        keyset_revision: Revision(version.keyset_revision.0),
        id: copy(&version.id),
        revision: Revision(version.revision.0),
        fingerprint: copy(&version.fingerprint),
        effective_at: Microseconds(version.effective_at.0),
        expires_at: match &version.expires_at {
            Some(end) => Some(Microseconds(end.0)),
            None => None,
        },
    }
}

/// The facts of the proof.
// The verifier has no specification of `Option::map` with a closure.
#[allow(clippy::manual_map)]
fn proof_facts(shown: &Proof) -> (facts: ProofFacts)
    ensures
        facts_of(facts, *shown),
{
    match shown {
        Proof::Token(token) => ProofFacts {
            exp: Some(Seconds(token.exp.0)),
            reviewed_at: None,
            key_version: match &token.key_version {
                Some(version) => Some(copy_key_version(version)),
                None => None,
            },
        },
        Proof::Review(review) => ProofFacts {
            exp: None,
            reviewed_at: Some(Microseconds(review.reviewed_at.0)),
            key_version: None,
        },
    }
}

pub(crate) fn enabled(status: &Status) -> (holds: bool)
    ensures
        holds == (*status is Enabled),
{
    match status {
        Status::Enabled => true,
        Status::Disabled => false,
    }
}

/// Rules 2 to 9.
fn check_grant(
    request: &ExchangeRequest,
    evidence: &VerifiedEvidence,
    authority: &Authority,
    now: &Microseconds,
) -> (refused: Option<GrantRefusal>)
    requires
        now.0 >= 0,
    ensures
        refused == grant_refusal(*request, *evidence, *authority, *now),
{
    let source = match &authority.source {
        Some(source) => source,
        None => return Some(GrantRefusal::Source),
    };
    if !(equal(source.id.bytes.as_slice(), request.source.bytes.as_slice()) && enabled(
        &source.status,
    )) {
        return Some(GrantRefusal::Source);
    }
    let grant = match &authority.grant {
        Some(grant) => grant,
        None => return Some(GrantRefusal::Grant),
    };
    if !check_grant_row(request, grant) {
        return Some(GrantRefusal::Grant);
    }
    if !check_tenant(source, grant, &authority.tenant) {
        return Some(GrantRefusal::Tenant);
    }
    if !check_unexpired(grant, now) {
        return Some(GrantRefusal::Expired);
    }
    if !check_actor(grant, &authority.actor) {
        return Some(GrantRefusal::Actor);
    }
    if !check_service(grant, &authority.service, &authority.service_principal) {
        return Some(GrantRefusal::Service);
    }
    if !check_proof(source, evidence, now) {
        return Some(GrantRefusal::Proof);
    }
    let replay_holds = match source.replay_mode {
        ReplayMode::Reusable => true,
        ReplayMode::SingleUse => (matches!(source.kind, SourceType::OidcDiscovery) || matches!(
            source.kind,
            SourceType::UploadedJwks,
        )) && matches!(source.assertion_profile, AssertionProfile::OnDemandJwt)
            && match &evidence.proof {
            Proof::Token(token) => match &token.jti {
                Some(jti) => !jti.bytes.is_empty(),
                None => false,
            },
            Proof::Review(_) => false,
        },
    };
    if !replay_holds {
        return Some(GrantRefusal::Replay);
    }
    None
}

/// Rule 4.
pub(crate) fn check_tenant(source: &SourceRow, grant: &GrantRow, tenant: &Option<TenantRow>) -> (holds:
    bool)
    ensures
        holds == tenant_holds(*source, *grant, *tenant),
{
    equal(grant.tenant.bytes.as_slice(), source.tenant.bytes.as_slice()) && match tenant {
        Some(tenant) => equal(tenant.id.bytes.as_slice(), source.tenant.bytes.as_slice())
            && enabled(&tenant.status),
        None => false,
    }
}

/// Rule 5.
pub(crate) fn check_unexpired(grant: &GrantRow, now: &Microseconds) -> (holds: bool)
    requires
        now.0 >= 0,
    ensures
        holds == grant_unexpired(*grant, *now),
{
    match &grant.valid_until {
        Some(until) => until.0 >= 0 && until.0 / 1_000_000 > now.0 / 1_000_000,
        None => true,
    }
}

/// Rule 6.
pub(crate) fn check_actor(grant: &GrantRow, actor: &Option<PrincipalRow>) -> (holds: bool)
    ensures
        holds == actor_holds(*grant, *actor),
{
    match actor {
        Some(actor) => equal(actor.id.bytes.as_slice(), grant.actor.bytes.as_slice()) && equal(
            actor.tenant.bytes.as_slice(),
            grant.tenant.bytes.as_slice(),
        ) && matches!(actor.kind, PrincipalType::Workload) && enabled(&actor.status),
        None => false,
    }
}

/// Rule 3.
pub(crate) fn check_grant_row(request: &ExchangeRequest, grant: &GrantRow) -> (holds: bool)
    ensures
        holds == grant_holds(*request, Some(*grant)),
{
    let mode = match request.mode {
        ExchangeMode::Direct => matches!(grant.mode, GrantMode::Direct)
            && grant.target_service.is_none(),
        ExchangeMode::Delegation => matches!(grant.mode, GrantMode::Delegation)
            && grant.target_service.is_some(),
    };
    equal(grant.id.bytes.as_slice(), request.grant.bytes.as_slice()) && enabled(&grant.status)
        && matches!(grant.activation_state, ActivationState::NotRequired) && 1 <= grant.max_ttl
        && grant.max_ttl <= 300 && mode
}

/// Rule 7.
pub(crate) fn check_service(
    grant: &GrantRow,
    service: &Option<ServiceRow>,
    principal: &Option<PrincipalRow>,
) -> (holds: bool)
    ensures
        holds == service_holds(*grant, *service, *principal),
{
    match &grant.target_service {
        None => true,
        Some(target) => match (service, principal) {
            (Some(service), Some(principal)) => equal(
                service.id.bytes.as_slice(),
                target.bytes.as_slice(),
            ) && equal(service.tenant.bytes.as_slice(), grant.tenant.bytes.as_slice())
                && enabled(&service.status) && equal(
                principal.id.bytes.as_slice(),
                target.bytes.as_slice(),
            ) && equal(principal.tenant.bytes.as_slice(), grant.tenant.bytes.as_slice())
                && matches!(principal.kind, PrincipalType::Service) && enabled(&principal.status),
            _ => false,
        },
    }
}

/// Rule 8.
fn check_proof(source: &SourceRow, evidence: &VerifiedEvidence, now: &Microseconds) -> (holds: bool)
    requires
        now.0 >= 0,
    ensures
        holds == proof_holds(*source, *evidence, *now),
{
    if !(equal(evidence.source.bytes.as_slice(), source.id.bytes.as_slice()) && equal(
        evidence.tenant.bytes.as_slice(),
        source.tenant.bytes.as_slice(),
    ) && evidence.source_revision.0 == source.revision.0) {
        return false;
    }
    match &evidence.proof {
        Proof::Token(token) => {
            let kind = match source.kind {
                SourceType::OidcDiscovery => token.key_version.is_none(),
                SourceType::UploadedJwks => token.key_version.is_some(),
                SourceType::KubernetesTokenReview => false,
            };
            kind && now.0 / 1_000_000 < token.exp.0
        },
        Proof::Review(review) => matches!(source.kind, SourceType::KubernetesTokenReview)
            && review.reviewed_at.0 <= now.0 && match now.0.checked_sub(review.reviewed_at.0) {
            Some(age) => age <= 10_000_000,
            None => false,
        },
    }
}

/// Rule 10 and rule 11: `Err` when the rows do not hold, else the selected
/// row's index, if any.
fn select_row(
    grant: &GrantRow,
    source: &SourceRow,
    rows: &[BindingRow],
    evidence: &[Claim],
) -> (selection: Result<Option<usize>, ()>)
    ensures
        match selection {
            Err(()) => !rows_hold(*grant, rows@, evidence@),
            Ok(None) => rows_hold(*grant, rows@, evidence@) && !some_usable(
                rows@,
                *grant,
                *source,
                evidence@,
            ),
            Ok(Some(chosen)) => rows_hold(*grant, rows@, evidence@) && selected(
                rows@,
                chosen as int,
                *grant,
                *source,
                evidence@,
            ),
        },
{
    if !check_rows(grant.allowed_binding_ids.as_slice(), rows, evidence) {
        return Err(());
    }
    let github = is_github_issuer(source.exact_issuer.bytes.as_slice());
    let mut chosen: Option<usize> = None;
    let mut at: usize = 0;
    while at < rows.len()
        invariant
            at <= rows@.len(),
            rows_hold(*grant, rows@, evidence@),
            github == crate::binding::github_issuer(source.exact_issuer.bytes@),
            match chosen {
                None => forall|i: int|
                    0 <= i < at ==> !usable(#[trigger] rows@[i], *grant, *source, evidence@),
                Some(chosen) => {
                    &&& chosen < at
                    &&& usable(rows@[chosen as int], *grant, *source, evidence@)
                    &&& forall|i: int|
                        0 <= i < at && i != chosen && usable(
                            #[trigger] rows@[i],
                            *grant,
                            *source,
                            evidence@,
                        ) ==> lex_lt(
                            rows@[chosen as int].binding.id.bytes@,
                            rows@[i].binding.id.bytes@,
                        )
                },
            },
        decreases rows@.len() - at,
    {
        let row = &rows[at];
        if check_usable(grant, source, github, row, evidence) {
            match chosen {
                None => {
                    chosen = Some(at);
                },
                Some(before) => {
                    proof {
                        let ids = crate::binding::ids(bindings_of(rows@));
                        assert(ids[before as int] == rows@[before as int].binding.id.bytes@);
                        assert(ids[at as int] == rows@[at as int].binding.id.bytes@);
                    }
                    match compare(
                        row.binding.id.bytes.as_slice(),
                        rows[before].binding.id.bytes.as_slice(),
                    ) {
                        Order::Less => {
                            proof {
                                assert forall|i: int|
                                    0 <= i < at && usable(
                                        #[trigger] rows@[i],
                                        *grant,
                                        *source,
                                        evidence@,
                                    ) implies lex_lt(
                                    rows@[at as int].binding.id.bytes@,
                                    rows@[i].binding.id.bytes@,
                                ) by {
                                    if i != before {
                                        lex_lt_transitive(
                                            rows@[at as int].binding.id.bytes@,
                                            rows@[before as int].binding.id.bytes@,
                                            rows@[i].binding.id.bytes@,
                                        );
                                    }
                                }
                            }
                            chosen = Some(at);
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
    match chosen {
        Some(chosen) => Ok(Some(chosen)),
        None => Ok(None),
    }
}

/// Whether a binding of this template fits the source.
fn check_fits(profile: &BindingProfile, source: &SourceRow) -> (holds: bool)
    ensures
        holds == template_fits(*profile, *source),
{
    let github = is_github_issuer(source.exact_issuer.bytes.as_slice());
    let accounts = matches!(source.kind, SourceType::KubernetesTokenReview) || matches!(
        source.assertion_profile,
        AssertionProfile::ProjectedServiceAccount
    );
    (!github || matches!(profile, BindingProfile::GithubProduction)) && (!accounts || matches!(
        profile,
        BindingProfile::KubernetesProduction
    ))
}

/// Whether the row is of the grant's tenant and actor, on the source,
/// enabled and of a template that fits it.
pub(crate) fn check_eligible(row: &BindingRow, grant: &GrantRow, source: &SourceRow) -> (holds:
    bool)
    ensures
        holds == eligible(*row, *grant, *source),
{
    check_fits(&row.profile, source) && equal(
        row.tenant.bytes.as_slice(),
        grant.tenant.bytes.as_slice(),
    ) && equal(
        row.source.bytes.as_slice(),
        source.id.bytes.as_slice(),
    ) && equal(row.workload.bytes.as_slice(), grant.actor.bytes.as_slice()) && enabled(
        &row.status,
    )
}

/// Rule 11, for one row.
fn check_usable(
    grant: &GrantRow,
    source: &SourceRow,
    github: bool,
    row: &BindingRow,
    evidence: &[Claim],
) -> (holds: bool)
    requires
        github == crate::binding::github_issuer(source.exact_issuer.bytes@),
    ensures
        holds == usable(*row, *grant, *source, evidence@),
{
    check_eligible(row, grant, source) && check_match(&row.binding, evidence) && (!github
        || check_github_rule(
        row.binding.policy.as_slice(),
        evidence,
    ))
}

/// Rule 10.
fn check_rows(allowed: &[BindingId], rows: &[BindingRow], evidence: &[Claim]) -> (holds: bool)
    ensures
        holds == crate::binding::well_formed(allowed@, bindings_of(rows@), evidence@),
{
    let ghost bindings = bindings_of(rows@);
    let ghost ids = crate::binding::ids(bindings);
    if !all_distinct(allowed) || !distinct_names(evidence) {
        return false;
    }
    let mut at: usize = 0;
    while at < rows.len()
        invariant
            at <= rows@.len(),
            bindings == bindings_of(rows@),
            ids == crate::binding::ids(bindings),
            views(allowed@).no_duplicates(),
            names(evidence@).no_duplicates(),
            forall|i: int, j: int|
                0 <= i < j < rows@.len() && i < at ==> #[trigger] ids[i] != #[trigger] ids[j],
            forall|i: int|
                0 <= i < at ==> views(allowed@).contains(#[trigger] bindings[i].id.bytes@),
            forall|i: int| 0 <= i < at ==> names(#[trigger] bindings[i].policy@).no_duplicates(),
        decreases rows@.len() - at,
    {
        let binding = &rows[at].binding;
        assert(bindings[at as int] == *binding);
        if !contains(allowed, binding.id.bytes.as_slice()) || !distinct_names(
            binding.policy.as_slice(),
        ) {
            return false;
        }
        let mut other: usize = at + 1;
        while other < rows.len()
            invariant
                at < rows@.len(),
                at < other <= rows@.len(),
                bindings == bindings_of(rows@),
                ids == crate::binding::ids(bindings),
                binding.id.bytes@ == ids[at as int],
                forall|j: int| at < j < other ==> ids[at as int] != #[trigger] ids[j],
            decreases rows@.len() - other,
        {
            assert(ids[other as int] == rows@[other as int].binding.id.bytes@);
            if equal(binding.id.bytes.as_slice(), rows[other].binding.id.bytes.as_slice()) {
                return false;
            }
            other += 1;
        }
        at += 1;
    }
    true
}

/// Rule 12.
pub(crate) fn check_target(
    request: &ExchangeRequest,
    grant: &GrantRow,
    service: &Option<ServiceRow>,
    server: &Option<ResourceServerRow>,
    assignment: &Option<AssignmentRow>,
) -> (holds: bool)
    requires
        grant.target_service is Some ==> service is Some,
    ensures
        holds == target_holds(*request, *grant, *service, *server, *assignment),
{
    let (server, assignment) = match (server, assignment) {
        (Some(server), Some(assignment)) => (server, assignment),
        _ => return false,
    };
    let id = server.id.bytes.as_slice();
    let in_service = match (&grant.target_service, service) {
        (Some(_), Some(service)) => contains(service.resource_server_ids.as_slice(), id),
        _ => true,
    };
    equal(server.audience.bytes.as_slice(), request.audience.bytes.as_slice()) && enabled(
        &server.status,
    ) && server.allows_wif && contains(grant.resource_server_ids.as_slice(), id) && in_service
        && equal(assignment.resource_server.bytes.as_slice(), id) && equal(
        assignment.tenant.bytes.as_slice(),
        grant.tenant.bytes.as_slice(),
    ) && enabled(&assignment.status) && assignment.allows_wif
}

/// Rule 13: the resolved scopes, sorted byte-wise, each once. This is
/// `resolve_scopes`'s algorithm: the set its postcondition states cannot be
/// used by a caller, as that quantifier's only trigger holds a `match`.
fn scopes(
    request: &ExchangeRequest,
    grant: &GrantRow,
    service: &Option<ServiceRow>,
    server: &ResourceServerRow,
    assignment: &AssignmentRow,
) -> (resolved: Option<Vec<ScopeToken>>)
    requires
        grant.target_service is Some ==> service is Some,
    ensures
        match resolved {
            Some(scope) => {
                &&& scope_holds(*request, *grant, *service, *server, *assignment)
                &&& strictly_sorted(views(scope@))
                &&& forall|token: Seq<u8>|
                    views(scope@).contains(token) <==> chosen_scopes(*request, *grant)->0.contains(
                        token,
                    )
            },
            None => !scope_holds(*request, *grant, *service, *server, *assignment),
        },
{
    let ghost within = ceilings(*grant, *service, *server, *assignment);
    let list: &Vec<ScopeToken> = match (&request.scope, &grant.default_scopes) {
        (ScopeRequest::Explicit(requested), _) => requested,
        (ScopeRequest::Omitted, Some(defaults)) => defaults,
        (ScopeRequest::Omitted, None) => return None,
    };
    let ghost all = views(list@);
    assert(chosen_scopes(*request, *grant) == Some(all));
    if list.is_empty() {
        return None;
    }
    let mut scope: Vec<ScopeToken> = Vec::new();
    let mut at: usize = 0;
    while at < list.len()
        invariant
            at <= list@.len(),
            all == views(list@),
            within == ceilings(*grant, *service, *server, *assignment),
            grant.target_service is Some ==> service is Some,
            chosen_scopes(*request, *grant) == Some(all),
            forall|i: int|
                0 <= i < at ==> crate::scope::is_token(#[trigger] all[i]) && crate::scope::within(
                    within,
                    all[i],
                ),
            strictly_sorted(views(scope@)),
            forall|token: Seq<u8>|
                #[trigger] views(scope@).contains(token) <==> all.take(at as int).contains(token),
        decreases list@.len() - at,
    {
        let token = list.as_slice()[at].bytes.as_slice();
        assert(token@ == all[at as int]);
        if !(is_scope_token(token) && in_ceilings(grant, service, server, assignment, token)) {
            return None;
        }
        scope = insert_unique(scope, token);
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
    Some(scope)
}

/// Whether every scope ceiling holds `token`.
fn in_ceilings(
    grant: &GrantRow,
    service: &Option<ServiceRow>,
    server: &ResourceServerRow,
    assignment: &AssignmentRow,
    token: &[u8],
) -> (inside: bool)
    requires
        grant.target_service is Some ==> service is Some,
    ensures
        inside == crate::scope::within(ceilings(*grant, *service, *server, *assignment), token@),
{
    contains(server.scopes.as_slice(), token) && contains(
        assignment.allowed_scopes.as_slice(),
        token,
    ) && contains(grant.scopes.as_slice(), token) && match (&grant.target_service, service) {
        (Some(_), Some(service)) => contains(service.max_scopes.as_slice(), token),
        _ => true,
    }
}

/// Rule 14: the issued dimensions.
fn constraints(
    grant: &GrantRow,
    service: &Option<ServiceRow>,
    server: &ResourceServerRow,
    assignment: &AssignmentRow,
) -> (issued_dimensions: Option<Vec<Dimension>>)
    requires
        grant.target_service is Some ==> service is Some,
    ensures
        match issued_dimensions {
            Some(dimensions) => {
                &&& constraints_fit(*grant, *service, *server, *assignment)
                &&& issued(
                    dimensions@,
                    grant.resource_constraints@,
                    ceiling_dimensions(*grant, *service),
                )
                &&& crate::issuance::dimensions_hold(dimensions@)
            },
            None => !constraints_fit(*grant, *service, *server, *assignment),
        },
{
    let no_ceiling: Vec<Dimension> = Vec::new();
    let ceiling: &[Dimension] = match (&grant.target_service, service) {
        (Some(_), Some(service)) => service.max_resource_constraints.as_slice(),
        _ => no_ceiling.as_slice(),
    };
    assert(ceiling@ == ceiling_dimensions(*grant, *service));
    let schema = match (&server.schema, assignment.admits_version_1) {
        (Some(schema), true) => schema.as_slice(),
        _ => return None,
    };
    let dimensions = grant.resource_constraints.as_slice();
    if !check_dimensions(dimensions) || !check_dimensions(ceiling) {
        return None;
    }
    if !all_in_schema(dimensions, schema) || !all_in_schema(ceiling, schema) {
        return None;
    }
    if !required_present(schema, dimensions, ceiling) {
        return None;
    }
    narrow_all(dimensions, ceiling)
}

/// Whether the schema names every dimension's name.
fn all_in_schema(dimensions: &[Dimension], schema: &[SchemaDimension]) -> (holds: bool)
    ensures
        holds == forall|i: int|
            0 <= i < dimensions@.len() ==> schema_names(schema@).contains(
                (#[trigger] dimensions@[i]).name.bytes@,
            ),
{
    let mut at: usize = 0;
    while at < dimensions.len()
        invariant
            at <= dimensions@.len(),
            forall|i: int|
                0 <= i < at ==> schema_names(schema@).contains(
                    (#[trigger] dimensions@[i]).name.bytes@,
                ),
        decreases dimensions@.len() - at,
    {
        if !in_schema(schema, dimensions[at].name.bytes.as_slice()) {
            return false;
        }
        at += 1;
    }
    true
}

/// Whether the schema names `name`.
fn in_schema(schema: &[SchemaDimension], name: &[u8]) -> (found: bool)
    ensures
        found == schema_names(schema@).contains(name@),
{
    let mut at: usize = 0;
    while at < schema.len()
        invariant
            at <= schema@.len(),
            forall|i: int| 0 <= i < at ==> #[trigger] schema_names(schema@)[i] != name@,
        decreases schema@.len() - at,
    {
        if equal(schema[at].name.bytes.as_slice(), name) {
            assert(schema_names(schema@)[at as int] == name@);
            return true;
        }
        at += 1;
    }
    false
}

/// Whether some dimension is named `name`.
fn names_dimension(dimensions: &[Dimension], name: &[u8]) -> (found: bool)
    ensures
        found == crate::issuance::dimension_names(dimensions@).contains(name@),
{
    let mut at: usize = 0;
    while at < dimensions.len()
        invariant
            at <= dimensions@.len(),
            forall|i: int|
                0 <= i < at ==> #[trigger] crate::issuance::dimension_names(dimensions@)[i]
                    != name@,
        decreases dimensions@.len() - at,
    {
        if equal(dimensions[at].name.bytes.as_slice(), name) {
            assert(crate::issuance::dimension_names(dimensions@)[at as int] == name@);
            return true;
        }
        at += 1;
    }
    false
}

/// Whether each required schema dimension is named by `dimensions` or
/// `ceiling`.
fn required_present(
    schema: &[SchemaDimension],
    dimensions: &[Dimension],
    ceiling: &[Dimension],
) -> (holds: bool)
    ensures
        holds == forall|k: int|
            0 <= k < schema@.len() && (#[trigger] schema@[k]).required ==> (
            crate::issuance::dimension_names(dimensions@).contains(schema@[k].name.bytes@)
                || crate::issuance::dimension_names(ceiling@).contains(schema@[k].name.bytes@)),
{
    let mut at: usize = 0;
    while at < schema.len()
        invariant
            at <= schema@.len(),
            forall|k: int|
                0 <= k < at && (#[trigger] schema@[k]).required ==> (
                crate::issuance::dimension_names(dimensions@).contains(schema@[k].name.bytes@)
                    || crate::issuance::dimension_names(ceiling@).contains(
                    schema@[k].name.bytes@,
                )),
        decreases schema@.len() - at,
    {
        let name = schema[at].name.bytes.as_slice();
        if schema[at].required && !names_dimension(dimensions, name) && !names_dimension(
            ceiling,
            name,
        ) {
            return false;
        }
        at += 1;
    }
    true
}

/// Whether every ceiling dimension named `name` holds `value`.
fn in_every_ceiling(ceiling: &[Dimension], name: &[u8], value: &[u8]) -> (holds: bool)
    ensures
        holds == forall|j: int|
            0 <= j < ceiling@.len() && (#[trigger] ceiling@[j]).name.bytes@ == name@
                ==> views(ceiling@[j].values@).contains(value@),
{
    let mut at: usize = 0;
    while at < ceiling.len()
        invariant
            at <= ceiling@.len(),
            forall|j: int|
                0 <= j < at && (#[trigger] ceiling@[j]).name.bytes@ == name@ ==> views(
                    ceiling@[j].values@,
                ).contains(value@),
        decreases ceiling@.len() - at,
    {
        if equal(ceiling[at].name.bytes.as_slice(), name) && !contains(
            ceiling[at].values.as_slice(),
            value,
        ) {
            return false;
        }
        at += 1;
    }
    true
}

/// The narrowing of `dimension` within `ceiling`, in its order.
fn narrow(dimension: &Dimension, ceiling: &[Dimension]) -> (narrowed_dimension: Dimension)
    requires
        crate::issuance::dimension_holds(*dimension),
    ensures
        narrowed_dimension.name.bytes@ == dimension.name.bytes@,
        forall|value: Seq<u8>|
            views(narrowed_dimension.values@).contains(value) <==> narrowed(
                *dimension,
                ceiling@,
                value,
            ),
        forall|i: int|
            0 <= i < narrowed_dimension.values@.len()
                ==> (#[trigger] narrowed_dimension.values@[i]).bytes@.len() > 0,
        views(narrowed_dimension.values@).no_duplicates(),
{
    let values = dimension.values.as_slice();
    let name = dimension.name.bytes.as_slice();
    let ghost all = views(values@);
    let mut kept: Vec<DimensionValue> = Vec::new();
    let mut at: usize = 0;
    while at < values.len()
        invariant
            at <= values@.len(),
            all == views(values@),
            values@ == dimension.values@,
            name@ == dimension.name.bytes@,
            crate::issuance::dimension_holds(*dimension),
            forall|value: Seq<u8>|
                views(kept@).contains(value) <==> (all.take(at as int).contains(value)
                    && narrowed(*dimension, ceiling@, value)),
            forall|i: int| 0 <= i < kept@.len() ==> (#[trigger] kept@[i]).bytes@.len() > 0,
            views(kept@).no_duplicates(),
        decreases values@.len() - at,
    {
        let value = values[at].bytes.as_slice();
        assert(value@ == all[at as int]);
        let ghost before = views(kept@);
        let ghost before_kept = kept@;
        let keep = in_every_ceiling(ceiling, name, value);
        if keep {
            kept.push(copy(&values[at]));
        }
        proof {
            let taken = all.take(at as int);
            assert(all.take(at + 1) =~= taken.push(all[at as int]));
            assert(all.contains(all[at as int]));
            if keep {
                assert(views(kept@) =~= before.push(value@));
                assert(!before.contains(value@)) by {
                    if before.contains(value@) {
                        assert(taken.contains(value@));
                        let k = choose|k: int|
                            0 <= k < taken.len() && #[trigger] taken[k] == value@;
                        assert(all[k] == all[at as int]);
                    }
                }
                let pushed = before.push(value@);
                assert forall|i: int, j: int|
                    0 <= i < pushed.len() && 0 <= j < pushed.len() && i != j
                        implies #[trigger] pushed[i] != #[trigger] pushed[j] by {
                    if i < before.len() {
                        assert(pushed[i] == before[i]);
                        assert(before.contains(before[i]));
                    }
                    if j < before.len() {
                        assert(pushed[j] == before[j]);
                        assert(before.contains(before[j]));
                    }
                }
                assert(pushed.no_duplicates());
                assert forall|i: int| 0 <= i < kept@.len() implies (
                #[trigger] kept@[i]).bytes@.len() > 0 by {
                    if i < before_kept.len() {
                        assert(kept@[i] == before_kept[i]);
                    } else {
                        assert(dimension.values@[at as int].bytes@.len() > 0);
                    }
                }
            } else {
                assert(views(kept@) =~= before);
            }
            assert forall|other: Seq<u8>| #[trigger]
                views(kept@).contains(other) <==> (all.take(at + 1).contains(other) && narrowed(
                    *dimension,
                    ceiling@,
                    other,
                )) by {
                vstd::seq_lib::lemma_seq_contains_after_push(taken, all[at as int], other);
                if keep {
                    vstd::seq_lib::lemma_seq_contains_after_push(before, value@, other);
                }
            }
        }
        at += 1;
    }
    assert(all.take(all.len() as int) =~= all);
    Dimension { name: copy(&dimension.name), values: kept }
}

/// A copy of `dimension`.
fn copy_dimension(dimension: &Dimension) -> (copied: Dimension)
    ensures
        copied.name.bytes@ == dimension.name.bytes@,
        views(copied.values@) == views(dimension.values@),
{
    Dimension { name: copy(&dimension.name), values: copy_all(dimension.values.as_slice()) }
}

/// The issued dimensions, or `None` when a narrowing is empty.
fn narrow_all(dimensions: &[Dimension], ceiling: &[Dimension]) -> (out: Option<Vec<Dimension>>)
    requires
        crate::issuance::dimensions_hold(dimensions@),
        crate::issuance::dimensions_hold(ceiling@),
    ensures
        match out {
            Some(issued_dimensions) => {
                &&& forall|i: int|
                    0 <= i < dimensions@.len() ==> narrowable(#[trigger] dimensions@[i], ceiling@)
                &&& issued(issued_dimensions@, dimensions@, ceiling@)
                &&& crate::issuance::dimensions_hold(issued_dimensions@)
            },
            None => !forall|i: int|
                0 <= i < dimensions@.len() ==> narrowable(#[trigger] dimensions@[i], ceiling@),
        },
{
    let ghost named = crate::issuance::dimension_names(dimensions@);
    let ghost ceiling_names = crate::issuance::dimension_names(ceiling@);
    let mut out: Vec<Dimension> = Vec::new();
    let mut at: usize = 0;
    while at < dimensions.len()
        invariant
            at <= dimensions@.len(),
            out@.len() == at,
            named == crate::issuance::dimension_names(dimensions@),
            crate::issuance::dimensions_hold(dimensions@),
            forall|i: int| 0 <= i < at ==> narrowable(#[trigger] dimensions@[i], ceiling@),
            forall|i: int|
                0 <= i < at ==> narrowing(#[trigger] out@[i], dimensions@[i], ceiling@),
            forall|i: int|
                0 <= i < out@.len() ==> crate::issuance::dimension_holds(#[trigger] out@[i]),
            forall|i: int, j: int|
                0 <= i < j < out@.len() ==> (#[trigger] out@[i]).name.bytes@ != (
                #[trigger] out@[j]).name.bytes@,
        decreases dimensions@.len() - at,
    {
        let dimension = narrow(&dimensions[at], ceiling);
        if dimension.values.is_empty() {
            proof {
                assert forall|value: Seq<u8>|
                    !narrowed(dimensions@[at as int], ceiling@, value) by {
                    if narrowed(dimensions@[at as int], ceiling@, value) {
                        assert(views(dimension.values@).contains(value));
                    }
                }
                assert(!narrowable(dimensions@[at as int], ceiling@));
            }
            return None;
        }
        proof {
            let witness = views(dimension.values@)[0];
            assert(views(dimension.values@).contains(witness));
            assert(narrowed(dimensions@[at as int], ceiling@, witness));
        }
        assert(crate::issuance::dimension_holds(dimension)) by {
            assert(crate::issuance::dimension_holds(dimensions@[at as int]));
        }
        let ghost before = out@;
        out.push(dimension);
        proof {
            assert forall|i: int| 0 <= i < at implies (#[trigger] out@[i]) == before[i] by {}
            assert(narrowing(out@[at as int], dimensions@[at as int], ceiling@));
            assert forall|i: int, j: int|
                0 <= i < j < out@.len() implies (#[trigger] out@[i]).name.bytes@ != (
                #[trigger] out@[j]).name.bytes@ by {
                assert(named[i] == dimensions@[i].name.bytes@);
                assert(named[j] == dimensions@[j].name.bytes@);
            }
        }
        at += 1;
    }
    let mut from: usize = 0;
    while from < ceiling.len()
        invariant
            from <= ceiling@.len(),
            dimensions@.len() <= out@.len(),
            named == crate::issuance::dimension_names(dimensions@),
            forall|i: int|
                0 <= i < dimensions@.len() ==> narrowable(#[trigger] dimensions@[i], ceiling@),
            forall|i: int|
                0 <= i < dimensions@.len() ==> narrowing(
                    #[trigger] out@[i],
                    dimensions@[i],
                    ceiling@,
                ),
            forall|k: int|
                dimensions@.len() <= k < out@.len() ==> from_ceiling(
                    #[trigger] out@[k],
                    ceiling@,
                    named,
                ),
            forall|j: int|
                0 <= j < from && !named.contains((#[trigger] ceiling@[j]).name.bytes@)
                    ==> issued_from(out@, dimensions@.len() as int, ceiling@[j]),
            ceiling_names == crate::issuance::dimension_names(ceiling@),
            crate::issuance::dimensions_hold(ceiling@),
            forall|i: int|
                0 <= i < out@.len() ==> crate::issuance::dimension_holds(#[trigger] out@[i]),
            forall|i: int, j: int|
                0 <= i < j < out@.len() ==> (#[trigger] out@[i]).name.bytes@ != (
                #[trigger] out@[j]).name.bytes@,
            forall|k: int, j: int|
                dimensions@.len() <= k < out@.len() && from <= j < ceiling@.len() ==> (
                #[trigger] out@[k]).name.bytes@ != (#[trigger] ceiling@[j]).name.bytes@,
        decreases ceiling@.len() - from,
    {
        let dimension = &ceiling[from];
        if !names_dimension(dimensions, dimension.name.bytes.as_slice()) {
            let copied = copy_dimension(dimension);
            proof {
                let source = ceiling@[from as int];
                assert(crate::issuance::dimension_holds(source));
                assert(copied.values@.len() == views(copied.values@).len());
                assert forall|i: int| 0 <= i < copied.values@.len() implies (
                #[trigger] copied.values@[i]).bytes@.len() > 0 by {
                    assert(views(copied.values@)[i] == copied.values@[i].bytes@);
                    assert(views(source.values@)[i] == source.values@[i].bytes@);
                }
                assert(crate::issuance::dimension_holds(copied));
            }
            let ghost before = out@;
            out.push(copied);
            proof {
                let last = before.len() as int;
                assert(out@[last] == copied);
                assert(ceiling@[from as int] == *dimension);
                assert(same_dimension(out@[last], ceiling@[from as int]));
                assert forall|k: int| 0 <= k < last implies (#[trigger] out@[k]) == before[k] by {}
                assert forall|i: int, j: int|
                    0 <= i < j < out@.len() implies (#[trigger] out@[i]).name.bytes@ != (
                    #[trigger] out@[j]).name.bytes@ by {
                    if j == last {
                        if i < dimensions@.len() {
                            assert(narrowing(out@[i], dimensions@[i], ceiling@));
                            assert(named[i] == dimensions@[i].name.bytes@);
                            assert(named.contains(named[i]));
                        } else {
                            assert(before[i] == out@[i]);
                            assert(ceiling@[from as int].name.bytes@ == out@[j].name.bytes@);
                        }
                    } else {
                        assert(before[i] == out@[i]);
                        assert(before[j] == out@[j]);
                    }
                }
                assert forall|k: int, j: int|
                    dimensions@.len() <= k < out@.len() && from + 1 <= j < ceiling@.len()
                        implies (#[trigger] out@[k]).name.bytes@ != (
                    #[trigger] ceiling@[j]).name.bytes@ by {
                    if k == last {
                        assert(ceiling_names[from as int] == ceiling@[from as int].name.bytes@);
                        assert(ceiling_names[j] == ceiling@[j].name.bytes@);
                    } else {
                        assert(before[k] == out@[k]);
                    }
                }
                assert forall|k: int|
                    dimensions@.len() <= k < out@.len() implies from_ceiling(
                        #[trigger] out@[k],
                        ceiling@,
                        named,
                    ) by {
                    if k == last {
                        assert(from_ceiling(out@[k], ceiling@, named));
                    } else {
                        assert(out@[k] == before[k]);
                    }
                }
                assert forall|j: int|
                    0 <= j <= from && !named.contains((#[trigger] ceiling@[j]).name.bytes@)
                        implies issued_from(out@, dimensions@.len() as int, ceiling@[j]) by {
                    if j == from {
                        assert(same_dimension(out@[last], ceiling@[j]));
                    } else {
                        assert(issued_from(before, dimensions@.len() as int, ceiling@[j]));
                        let k = choose|k: int|
                            dimensions@.len() <= k < before.len() && same_dimension(
                                #[trigger] before[k],
                                ceiling@[j],
                            );
                        assert(out@[k] == before[k]);
                    }
                }
            }
        }
        from += 1;
    }
    proof {
        let names = crate::issuance::dimension_names(out@);
        assert forall|i: int, j: int|
            0 <= i < names.len() && 0 <= j < names.len() && i != j implies #[trigger] names[i]
            != #[trigger] names[j] by {
            assert(names[i] == out@[i].name.bytes@);
            assert(names[j] == out@[j].name.bytes@);
            if i > j {
                assert(out@[j].name.bytes@ != out@[i].name.bytes@);
            }
        }
    }
    Some(out)
}

} // verus!
