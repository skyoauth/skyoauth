//! The finalizer of a reusable exchange (M2 WP8, V3; A21, T12.6, T20.2,
//! T21.4, T24.2, TP-035, TP-043): [`finish_reusable`] takes the candidate of
//! a `reusable` decision ([`crate::exchange::decide_exchange`]), the
//! authority read again in the finalize transaction, the policy snapshot
//! written or resolved there, the time sampled after every wait, and the
//! issuer and signing algorithm, and either refuses with the first rule
//! broken or makes the [`IssuancePermit`] that
//! [`crate::issuance::check_signable`] takes.
//!
//! The rules, in the order of the refusals ([`FinishRefusal`]):
//!
//! 1. `Malformed`: the time is before the epoch, or in a second before the
//!    proposed token's `iat`.
//! 2. `Moved`: each dependency of the candidate is present at its ID and
//!    revision: the tenant, the source, the grant, the actor, the selected
//!    binding (some row has its ID, and every row of its ID its revision),
//!    for delegation the service identity and its principal, the resource
//!    server and the assignment. So the source is at the revision the
//!    evidence was verified under, and the binding is not selected again:
//!    the grant's revision guards its allowed bindings.
//! 3. `Grant`: the decision's rules 2 to 7 hold again at the time, over the
//!    request the candidate was decided for (its mode, source, grant and
//!    audience; none of them reads the scope): the source, the grant, the
//!    tenant, the grant's `valid_until`, the actor and the service.
//! 4. `Grant(Proof)`: the proof is the source kind's and current: a token's
//!    `exp` is in a later second than the time, with a key version exactly
//!    for `uploaded_jwks`; a TokenReview result is at most 10 seconds old
//!    and not later than the time.
//! 5. `Key`: for an uploaded key, its keyset and the exact version are of
//!    the tenant, enabled, at the revisions the verifier read, the version
//!    with the keyset, fingerprint and validity window it read, and the
//!    window `[effective_at, expires_at)` holds the time.
//! 6. `Grant(Replay)`: the source is `reusable`.
//! 7. `Grant(Binding)`: the grant allows the selected binding's ID, and
//!    each row of it is of the grant's tenant and actor, on the source and
//!    enabled.
//! 8. `Target`: the decision's rule 12 holds again.
//! 9. `Expired`: the proposed token's `exp` is in a later second than the
//!    time.
//! 10. `Snapshot`: the snapshot has an ID, is not invalidated, is of the
//!     `wif` profile, names the decision's tenant, resource server,
//!     dependencies, binding and grant and no human access policy, and
//!     holds the scopes, in their order, and the constraints: the version
//!     and the same dimensions in any order, each with its values in their
//!     order.
//!
//! The permit holds the candidate's claims unchanged (`sub`, `aud`, `iat`,
//! `nbf`, `exp`, `jti`, the scopes, the tenant, the grant, the mode and the
//! constraints) and its workload and service; `typ` is
//! `skyoauth-access+jwt`, `alg` the algorithm's name, `iss` the issuer, and
//! `act`, for delegation only, the issuer and the workload; the policy
//! revision is the snapshot's ID.
//!
//! The decision's binding match against the evidence and its scope and
//! constraint rules are not repeated: they rest on the unchanged revisions.
//!
//! What the finalizer leaves to its callers:
//!
//! - that a row at an unchanged revision has unchanged contents;
//! - the issuer comes from the configuration and the algorithm from the
//!   active signing key, never from the request; the signer signs with the
//!   checked `alg` (`check_signable` rule 1);
//! - the locks, their order, and that the authority was read under them,
//!   completely and by one tenant;
//! - that the snapshot is the row its ID names, read back in the same
//!   transaction and protected against invalidation through signing;
//! - the time sample, and that the permit is signed once inside the
//!   transaction.
//!
//! A pending consumption's candidate is not finished here: it cannot be
//! taken out of the `Pending`,
//!
//! ```compile_fail,E0507
//! use skyoauth_core::exchange::{Authority, Pending};
//! use skyoauth_core::finish::{PolicySnapshot, finish_reusable};
//! use skyoauth_core::issuance::SigningAlgorithm;
//! use skyoauth_core::opaque::{Issuer, Microseconds};
//! fn skip(pending: &Pending, current: &Authority, snapshot: &PolicySnapshot, issuer: &Issuer) {
//!     let algorithm = SigningAlgorithm::Es256;
//!     let _ = finish_reusable(*pending.candidate(), current, snapshot, Microseconds(0), issuer, &algorithm);
//! }
//! ```
//!
//! not even when it is owned:
//!
//! ```compile_fail,E0616
//! use skyoauth_core::exchange::{Authority, Pending};
//! use skyoauth_core::finish::{PolicySnapshot, finish_reusable};
//! use skyoauth_core::issuance::SigningAlgorithm;
//! use skyoauth_core::opaque::{Issuer, Microseconds};
//! fn skip(pending: Pending, current: &Authority, snapshot: &PolicySnapshot, issuer: &Issuer) {
//!     let algorithm = SigningAlgorithm::Es256;
//!     let _ = finish_reusable(pending.candidate, current, snapshot, Microseconds(0), issuer, &algorithm);
//! }
//! ```
//!
//! and a candidate is finished once:
//!
//! ```compile_fail,E0382
//! use skyoauth_core::exchange::{Authority, Candidate};
//! use skyoauth_core::finish::{PolicySnapshot, finish_reusable};
//! use skyoauth_core::issuance::SigningAlgorithm;
//! use skyoauth_core::opaque::{Issuer, Microseconds};
//! fn twice(candidate: Candidate, current: &Authority, snapshot: &PolicySnapshot, issuer: &Issuer) {
//!     let algorithm = SigningAlgorithm::Es256;
//!     let _ = finish_reusable(candidate, current, snapshot, Microseconds(0), issuer, &algorithm);
//!     let _ = finish_reusable(candidate, current, snapshot, Microseconds(0), issuer, &algorithm);
//! }
//! ```

use vstd::prelude::*;

use crate::approval::ObjectKey;
use crate::bytes::equal;
use crate::exchange::{
    Authority, BindingRow, Candidate, Dependencies, ExchangeRequest, GrantRefusal, GrantRow,
    KeyVersion, KeyVersionRow, KeysetRow, ProofFacts, Proposed, ReplayMode, SourceRow, SourceType,
    check_actor, check_grant_row, check_service, check_target, check_tenant, check_unexpired,
    enabled,
};
use crate::issuance::{
    Actor, Allowlist, Dimension, ExchangeMode, IssuancePermit, SigningAlgorithm, WifClaims,
};
use crate::opaque::{
    BindingId, BindingKind, GrantId, HumanPolicyId, Issuer, Microseconds, Opaque, PolicyRevisionId,
    ResourceServerId, Revision, ScopeToken, TenantId, contains, copy,
};
use crate::scope::ScopeRequest;

// Specification items, which only the verifier sees.
#[cfg(verus_keep_ghost)]
use crate::opaque::views;

verus! {

/// `policy_revision.profile`.
pub enum PolicyProfile {
    Wif,
    HumanCli,
    HumanSession,
}

/// A `policy_revision` row, as read back by its ID in the finalize
/// transaction.
pub struct PolicySnapshot {
    pub id: PolicyRevisionId,
    pub tenant: TenantId,
    pub profile: PolicyProfile,
    pub resource_server: ResourceServerId,
    /// `dependency_revisions`, typed.
    pub dependencies: Dependencies,
    /// `selected_binding_id`.
    pub binding: Option<BindingId>,
    /// `grant_id`.
    pub grant: Option<GrantId>,
    /// `human_access_policy_id`.
    pub human_policy: Option<HumanPolicyId>,
    /// `effective_scopes`, in their order.
    pub scopes: Vec<ScopeToken>,
    /// `effective_constraints`.
    pub constraints: Allowlist,
    /// Whether `invalidated_at` is set.
    pub invalidated: bool,
}

/// The first rule broken.
pub enum FinishRefusal {
    /// Input the finalizer is not defined on.
    Malformed,
    /// A dependency is absent, or at another ID or revision.
    Moved,
    /// A rule of the decision's, or the source's replay mode, at the time.
    Grant(GrantRefusal),
    /// The uploaded key's keyset or version.
    Key,
    /// The audience, at the time.
    Target,
    /// The proposed token has expired.
    Expired,
    /// The policy snapshot.
    Snapshot,
}

// ---------------------------------------------------------------------
// The rules.
// ---------------------------------------------------------------------

/// The request the candidate was decided for, as the decision's rules 2 to
/// 7 and 12 read it: they read no scope.
pub open spec fn decided_request(candidate: Candidate) -> ExchangeRequest {
    ExchangeRequest {
        mode: candidate.spec_proposed().mode,
        source: candidate.spec_dependencies().source.id,
        grant: candidate.spec_dependencies().grant.id,
        audience: candidate.spec_proposed().aud,
        scope: ScopeRequest::Omitted,
    }
}

/// Whether `rows` hold the binding of `key`, each row of its ID at its
/// revision.
pub open spec fn binding_unmoved(rows: Seq<BindingRow>, key: ObjectKey<BindingKind>) -> bool {
    &&& exists|i: int| 0 <= i < rows.len() && (#[trigger] rows[i]).binding.id.bytes@ == key.id.bytes@
    &&& forall|i: int|
        0 <= i < rows.len() && (#[trigger] rows[i]).binding.id.bytes@ == key.id.bytes@
            ==> rows[i].binding.revision == key.revision
}

/// Rule 2.
pub open spec fn unmoved(dependencies: Dependencies, current: Authority) -> bool {
    &&& current.tenant is Some
    &&& crate::exchange::keyed(
        dependencies.tenant,
        current.tenant->0.id.bytes@,
        current.tenant->0.revision,
    )
    &&& current.source is Some
    &&& crate::exchange::keyed(
        dependencies.source,
        current.source->0.id.bytes@,
        current.source->0.revision,
    )
    &&& current.grant is Some
    &&& crate::exchange::keyed(
        dependencies.grant,
        current.grant->0.id.bytes@,
        current.grant->0.revision,
    )
    &&& current.actor is Some
    &&& crate::exchange::keyed(
        dependencies.actor,
        current.actor->0.id.bytes@,
        current.actor->0.revision,
    )
    &&& binding_unmoved(current.bindings@, dependencies.binding)
    &&& match dependencies.service {
        Some(key) => current.service is Some && crate::exchange::keyed(
            key,
            current.service->0.id.bytes@,
            current.service->0.revision,
        ),
        None => true,
    }
    &&& match dependencies.service_principal {
        Some(key) => current.service_principal is Some && crate::exchange::keyed(
            key,
            current.service_principal->0.id.bytes@,
            current.service_principal->0.revision,
        ),
        None => true,
    }
    &&& current.resource_server is Some
    &&& crate::exchange::keyed(
        dependencies.resource_server,
        current.resource_server->0.id.bytes@,
        current.resource_server->0.revision,
    )
    &&& current.assignment is Some
    &&& crate::exchange::keyed(
        dependencies.assignment,
        current.assignment->0.id.bytes@,
        current.assignment->0.revision,
    )
}

/// Rule 4.
pub open spec fn facts_hold(source: SourceRow, facts: ProofFacts, now: Microseconds) -> bool {
    match source.kind {
        SourceType::KubernetesTokenReview => {
            &&& facts.exp is None
            &&& facts.key_version is None
            &&& facts.reviewed_at is Some
            &&& (facts.reviewed_at->0).0 <= now.0
            &&& now.0 - (facts.reviewed_at->0).0 <= 10_000_000
        },
        _ => {
            &&& facts.exp is Some
            &&& facts.reviewed_at is None
            &&& (facts.key_version is Some <==> source.kind is UploadedJwks)
            &&& crate::exchange::second(now) < (facts.exp->0).0
        },
    }
}

/// Rule 5.
pub open spec fn key_holds(
    key: Option<KeyVersion>,
    tenant: TenantId,
    keyset: Option<KeysetRow>,
    version: Option<KeyVersionRow>,
    now: Microseconds,
) -> bool {
    match key {
        None => true,
        Some(key) => {
            &&& keyset is Some
            &&& keyset->0.id.bytes@ == key.keyset.bytes@
            &&& keyset->0.tenant.bytes@ == tenant.bytes@
            &&& keyset->0.status is Enabled
            &&& keyset->0.revision == key.keyset_revision
            &&& version is Some
            &&& version->0.id.bytes@ == key.id.bytes@
            &&& version->0.tenant.bytes@ == tenant.bytes@
            &&& version->0.keyset.bytes@ == key.keyset.bytes@
            &&& version->0.status is Enabled
            &&& version->0.revision == key.revision
            &&& version->0.fingerprint.bytes@ == key.fingerprint.bytes@
            &&& version->0.effective_at == key.effective_at
            &&& version->0.expires_at == key.expires_at
            &&& key.effective_at.0 <= now.0
            &&& match key.expires_at {
                Some(end) => now.0 < end.0,
                None => true,
            }
        },
    }
}

/// Rule 7.
pub open spec fn binding_holds(
    rows: Seq<BindingRow>,
    key: ObjectKey<BindingKind>,
    grant: GrantRow,
    source: SourceRow,
) -> bool {
    &&& views(grant.allowed_binding_ids@).contains(key.id.bytes@)
    &&& forall|i: int|
        0 <= i < rows.len() && (#[trigger] rows[i]).binding.id.bytes@ == key.id.bytes@
            ==> crate::exchange::eligible(rows[i], grant, source)
}

/// Whether `recorded` is `decided`'s ID at its revision.
pub open spec fn same_key<Kind>(recorded: ObjectKey<Kind>, decided: ObjectKey<Kind>) -> bool {
    crate::exchange::keyed(recorded, decided.id.bytes@, decided.revision)
}

/// [`same_key`], of keys that may be absent.
pub open spec fn same_optional_key<Kind>(
    recorded: Option<ObjectKey<Kind>>,
    decided: Option<ObjectKey<Kind>>,
) -> bool {
    match (recorded, decided) {
        (Some(recorded), Some(decided)) => same_key(recorded, decided),
        (None, None) => true,
        _ => false,
    }
}

/// Whether `recorded` names the dependencies `decided` does.
pub open spec fn same_dependencies(recorded: Dependencies, decided: Dependencies) -> bool {
    &&& same_key(recorded.tenant, decided.tenant)
    &&& same_key(recorded.source, decided.source)
    &&& same_key(recorded.grant, decided.grant)
    &&& same_key(recorded.actor, decided.actor)
    &&& same_key(recorded.binding, decided.binding)
    &&& same_optional_key(recorded.service, decided.service)
    &&& same_optional_key(recorded.service_principal, decided.service_principal)
    &&& same_key(recorded.resource_server, decided.resource_server)
    &&& same_key(recorded.assignment, decided.assignment)
}

/// Whether `list` has `dimension`'s name and values.
pub open spec fn has_dimension(list: Seq<Dimension>, dimension: Dimension) -> bool {
    exists|k: int|
        0 <= k < list.len() && crate::exchange::same_dimension(#[trigger] list[k], dimension)
}

/// Whether `recorded` are the constraints `issued`: the version, and the
/// same dimensions in any order, each with its values in their order.
pub open spec fn same_constraints(recorded: Allowlist, issued: Allowlist) -> bool {
    &&& recorded.version == issued.version
    &&& recorded.dimensions@.len() == issued.dimensions@.len()
    &&& forall|i: int|
        0 <= i < issued.dimensions@.len() ==> has_dimension(
            recorded.dimensions@,
            #[trigger] issued.dimensions@[i],
        )
    &&& forall|j: int|
        0 <= j < recorded.dimensions@.len() ==> has_dimension(
            issued.dimensions@,
            #[trigger] recorded.dimensions@[j],
        )
}

/// Rule 10.
pub open spec fn snapshot_holds(
    snapshot: PolicySnapshot,
    proposed: Proposed,
    dependencies: Dependencies,
) -> bool {
    &&& snapshot.id.bytes@.len() > 0
    &&& !snapshot.invalidated
    &&& snapshot.profile is Wif
    &&& snapshot.tenant.bytes@ == proposed.tenant.bytes@
    &&& snapshot.resource_server.bytes@ == dependencies.resource_server.id.bytes@
    &&& same_dependencies(snapshot.dependencies, dependencies)
    &&& snapshot.binding is Some
    &&& snapshot.binding->0.bytes@ == dependencies.binding.id.bytes@
    &&& snapshot.grant is Some
    &&& snapshot.grant->0.bytes@ == dependencies.grant.id.bytes@
    &&& snapshot.human_policy is None
    &&& views(snapshot.scopes@) == views(proposed.scope@)
    &&& same_constraints(snapshot.constraints, proposed.constraints)
}

/// The first rule broken, if any.
pub open spec fn finish_refusal(
    candidate: Candidate,
    current: Authority,
    snapshot: PolicySnapshot,
    now: Microseconds,
) -> Option<FinishRefusal> {
    let proposed = candidate.spec_proposed();
    let dependencies = candidate.spec_dependencies();
    let facts = candidate.spec_facts();
    let request = decided_request(candidate);
    let source = current.source->0;
    let grant = current.grant->0;
    if now.0 < 0 || crate::exchange::second(now) < proposed.iat.0 {
        Some(FinishRefusal::Malformed)
    } else if !unmoved(dependencies, current) {
        Some(FinishRefusal::Moved)
    } else if !crate::exchange::source_holds(request, current.source) {
        Some(FinishRefusal::Grant(GrantRefusal::Source))
    } else if !crate::exchange::grant_holds(request, current.grant) {
        Some(FinishRefusal::Grant(GrantRefusal::Grant))
    } else if !crate::exchange::tenant_holds(source, grant, current.tenant) {
        Some(FinishRefusal::Grant(GrantRefusal::Tenant))
    } else if !crate::exchange::grant_unexpired(grant, now) {
        Some(FinishRefusal::Grant(GrantRefusal::Expired))
    } else if !crate::exchange::actor_holds(grant, current.actor) {
        Some(FinishRefusal::Grant(GrantRefusal::Actor))
    } else if !crate::exchange::service_holds(
        grant,
        current.service,
        current.service_principal,
    ) {
        Some(FinishRefusal::Grant(GrantRefusal::Service))
    } else if !facts_hold(source, facts, now) {
        Some(FinishRefusal::Grant(GrantRefusal::Proof))
    } else if !key_holds(facts.key_version, proposed.tenant, current.keyset, current.key_version, now) {
        Some(FinishRefusal::Key)
    } else if !(source.replay_mode is Reusable) {
        Some(FinishRefusal::Grant(GrantRefusal::Replay))
    } else if !binding_holds(current.bindings@, dependencies.binding, grant, source) {
        Some(FinishRefusal::Grant(GrantRefusal::Binding))
    } else if !crate::exchange::target_holds(
        request,
        grant,
        current.service,
        current.resource_server,
        current.assignment,
    ) {
        Some(FinishRefusal::Target)
    } else if !(crate::exchange::second(now) < proposed.exp.0) {
        Some(FinishRefusal::Expired)
    } else if !snapshot_holds(snapshot, proposed, dependencies) {
        Some(FinishRefusal::Snapshot)
    } else {
        None
    }
}

/// Whether `permit` holds the candidate's claims, the issuer, the
/// algorithm and the snapshot's ID.
pub open spec fn permitted(
    permit: IssuancePermit,
    candidate: Candidate,
    snapshot: PolicySnapshot,
    issuer: Issuer,
    algorithm: SigningAlgorithm,
) -> bool {
    let claims = permit.spec_claims();
    let proposed = candidate.spec_proposed();
    &&& claims.typ@ == b"skyoauth-access+jwt"@
    &&& claims.alg@ == crate::issuance::algorithm_name(algorithm)
    &&& claims.iss.bytes@ == issuer.bytes@
    &&& claims.sub == proposed.sub
    &&& claims.aud == proposed.aud
    &&& match proposed.mode {
        ExchangeMode::Direct => claims.act is None,
        ExchangeMode::Delegation => {
            &&& claims.act is Some
            &&& claims.act->0.iss.bytes@ == issuer.bytes@
            &&& claims.act->0.sub.bytes@ == proposed.workload.bytes@
        },
    }
    &&& claims.iat == proposed.iat
    &&& claims.nbf == proposed.nbf
    &&& claims.exp == proposed.exp
    &&& claims.jti == proposed.jti
    &&& claims.scope == proposed.scope
    &&& claims.tenant == proposed.tenant
    &&& claims.grant == proposed.grant
    &&& claims.mode == proposed.mode
    &&& claims.policy_revision.bytes@ == snapshot.id.bytes@
    &&& claims.constraints == proposed.constraints
    &&& permit.spec_workload() == proposed.workload
    &&& permit.spec_service() == proposed.service
}

/// The finalizer's specification: the first rule broken, or, when none is,
/// the permit.
pub open spec fn finish_decided(
    finished: Result<IssuancePermit, FinishRefusal>,
    candidate: Candidate,
    current: Authority,
    snapshot: PolicySnapshot,
    now: Microseconds,
    issuer: Issuer,
    algorithm: SigningAlgorithm,
) -> bool {
    match finished {
        Ok(permit) => {
            &&& finish_refusal(candidate, current, snapshot, now) is None
            &&& permitted(permit, candidate, snapshot, issuer, algorithm)
        },
        Err(refused) => finish_refusal(candidate, current, snapshot, now) == Some(refused),
    }
}

// ---------------------------------------------------------------------
// The rows of V3 (M2 decision record, "V3: finalizers"), each stated on
// its own; `finish_decided` implies them.
// ---------------------------------------------------------------------

/// The decision's eligibility and audience rules that read a row or the time
/// hold at `now` (not the binding match against the evidence, nor the scope
/// and constraint rules), and no proof, grant or proposed token has expired
/// then.
pub open spec fn eligible_again(candidate: Candidate, current: Authority, now: Microseconds) -> bool {
    let request = decided_request(candidate);
    let source = current.source->0;
    let grant = current.grant->0;
    let facts = candidate.spec_facts();
    &&& crate::exchange::source_holds(request, current.source)
    &&& crate::exchange::grant_holds(request, current.grant)
    &&& crate::exchange::tenant_holds(source, grant, current.tenant)
    &&& crate::exchange::actor_holds(grant, current.actor)
    &&& crate::exchange::service_holds(grant, current.service, current.service_principal)
    &&& source.replay_mode is Reusable
    &&& binding_holds(current.bindings@, candidate.spec_dependencies().binding, grant, source)
    &&& crate::exchange::target_holds(
        request,
        grant,
        current.service,
        current.resource_server,
        current.assignment,
    )
    &&& crate::exchange::grant_unexpired(grant, now)
    &&& (!(source.kind is KubernetesTokenReview) ==> {
        &&& facts.exp is Some
        &&& crate::exchange::second(now) < (facts.exp->0).0
    })
    &&& crate::exchange::second(now) < candidate.spec_proposed().exp.0
}

/// The source is at the revision the evidence was verified under; an
/// uploaded key's keyset and exact version are enabled, unchanged and in
/// their validity window at `now`; a TokenReview result is at most 10
/// seconds old then.
pub open spec fn verified_under(candidate: Candidate, current: Authority, now: Microseconds) -> bool {
    let facts = candidate.spec_facts();
    &&& current.source is Some
    &&& current.source->0.revision == candidate.spec_dependencies().source.revision
    &&& key_holds(
        facts.key_version,
        candidate.spec_proposed().tenant,
        current.keyset,
        current.key_version,
        now,
    )
    &&& (current.source->0.kind is UploadedJwks ==> facts.key_version is Some)
    &&& (current.source->0.kind is KubernetesTokenReview ==> {
        &&& facts.reviewed_at is Some
        &&& (facts.reviewed_at->0).0 <= now.0
        &&& now.0 - (facts.reviewed_at->0).0 <= 10_000_000
    })
}

// ---------------------------------------------------------------------
// The finalizer.
// ---------------------------------------------------------------------

/// Finishes a reusable exchange: the first rule broken, or the permit (see
/// the module docs).
pub fn finish_reusable(
    candidate: Candidate,
    current: &Authority,
    snapshot: &PolicySnapshot,
    final_now: Microseconds,
    issuer: &Issuer,
    algorithm: &SigningAlgorithm,
) -> (finished: Result<IssuancePermit, FinishRefusal>)
    ensures
        finish_decided(finished, candidate, *current, *snapshot, final_now, *issuer, *algorithm),
        // A permit requires the candidate's identities and revision vector
        // to equal the current authority's.
        finished is Ok ==> unmoved(candidate.spec_dependencies(), *current),
        // The decision's eligibility and audience rules that read a row or
        // the time hold again at `final_now`, and no proof, grant or
        // proposed token is expired then.
        finished is Ok ==> eligible_again(candidate, *current, final_now),
        // The source is at the revision the evidence was verified under; an
        // uploaded key's parent and exact version are enabled and in their
        // validity interval at `final_now`; a TokenReview result is at most
        // 10 seconds old then.
        finished is Ok ==> verified_under(candidate, *current, final_now),
        // The snapshot matches the decision and is not invalidated.
        finished is Ok ==> snapshot_holds(
            *snapshot,
            candidate.spec_proposed(),
            candidate.spec_dependencies(),
        ),
        match finished {
            Ok(permit) => {
                // The permit's `sub`, `act.sub` and `jti` are the
                // candidate's.
                &&& permit.spec_claims().sub == candidate.spec_proposed().sub
                &&& (permit.spec_claims().act is Some ==> permit.spec_claims().act->0.sub.bytes@
                    == candidate.spec_proposed().workload.bytes@)
                &&& permit.spec_claims().jti == candidate.spec_proposed().jti
                // The snapshot's ID is the signed policy revision.
                &&& permit.spec_claims().policy_revision.bytes@ == snapshot.id.bytes@
                // The token's expiry is the candidate's, never later.
                &&& permit.spec_claims().exp == candidate.spec_proposed().exp
            },
            Err(_) => true,
        },
{
    if let Some(refused) = check_finish(&candidate, current, snapshot, &final_now) {
        return Err(refused);
    }
    Ok(permit(candidate, snapshot, issuer, algorithm))
}

/// The first rule broken, if any.
fn check_finish(
    candidate: &Candidate,
    current: &Authority,
    snapshot: &PolicySnapshot,
    now: &Microseconds,
) -> (refused: Option<FinishRefusal>)
    ensures
        refused == finish_refusal(*candidate, *current, *snapshot, *now),
{
    let proposed = candidate.proposed();
    let dependencies = candidate.dependencies();
    let facts = candidate.facts();
    if now.0 < 0 || now.0 / 1_000_000 < proposed.iat.0 {
        return Some(FinishRefusal::Malformed);
    }
    if !check_unmoved(dependencies, current) {
        return Some(FinishRefusal::Moved);
    }
    let (source, grant) = match (&current.source, &current.grant) {
        (Some(source), Some(grant)) => (source, grant),
        _ => return Some(FinishRefusal::Moved),
    };
    let request = ExchangeRequest {
        mode: copy_mode(&proposed.mode),
        source: copy(&dependencies.source.id),
        grant: copy(&dependencies.grant.id),
        audience: copy(&proposed.aud),
        scope: ScopeRequest::Omitted,
    };
    let ghost decided = decided_request(*candidate);
    assert(request.mode == decided.mode);
    assert(request.source.bytes@ == decided.source.bytes@);
    assert(request.grant.bytes@ == decided.grant.bytes@);
    assert(request.audience.bytes@ == decided.audience.bytes@);
    if !(equal(source.id.bytes.as_slice(), request.source.bytes.as_slice()) && enabled(
        &source.status,
    )) {
        return Some(FinishRefusal::Grant(GrantRefusal::Source));
    }
    if !check_grant_row(&request, grant) {
        return Some(FinishRefusal::Grant(GrantRefusal::Grant));
    }
    if !check_tenant(source, grant, &current.tenant) {
        return Some(FinishRefusal::Grant(GrantRefusal::Tenant));
    }
    if !check_unexpired(grant, now) {
        return Some(FinishRefusal::Grant(GrantRefusal::Expired));
    }
    if !check_actor(grant, &current.actor) {
        return Some(FinishRefusal::Grant(GrantRefusal::Actor));
    }
    if !check_service(grant, &current.service, &current.service_principal) {
        return Some(FinishRefusal::Grant(GrantRefusal::Service));
    }
    if !check_facts(source, facts, now) {
        return Some(FinishRefusal::Grant(GrantRefusal::Proof));
    }
    if !check_key(&facts.key_version, &proposed.tenant, &current.keyset, &current.key_version, now) {
        return Some(FinishRefusal::Key);
    }
    if !matches!(source.replay_mode, ReplayMode::Reusable) {
        return Some(FinishRefusal::Grant(GrantRefusal::Replay));
    }
    if !check_binding(current.bindings.as_slice(), &dependencies.binding, grant, source) {
        return Some(FinishRefusal::Grant(GrantRefusal::Binding));
    }
    if !check_target(&request, grant, &current.service, &current.resource_server, &current.assignment) {
        return Some(FinishRefusal::Target);
    }
    if !(now.0 / 1_000_000 < proposed.exp.0) {
        return Some(FinishRefusal::Expired);
    }
    if !check_snapshot(snapshot, proposed, dependencies) {
        return Some(FinishRefusal::Snapshot);
    }
    None
}

/// The permit of the candidate.
fn permit(
    candidate: Candidate,
    snapshot: &PolicySnapshot,
    issuer: &Issuer,
    algorithm: &SigningAlgorithm,
) -> (permit: IssuancePermit)
    ensures
        permitted(permit, candidate, *snapshot, *issuer, *algorithm),
{
    let proposed = candidate.into_proposed();
    let act = match &proposed.mode {
        ExchangeMode::Direct => None,
        ExchangeMode::Delegation => Some(Actor { iss: copy(issuer), sub: copy(&proposed.workload) }),
    };
    let typ: &[u8] = b"skyoauth-access+jwt";
    let alg: &[u8] = match algorithm {
        SigningAlgorithm::Es256 => b"ES256",
        SigningAlgorithm::Es384 => b"ES384",
    };
    let claims = WifClaims {
        typ: vstd::slice::slice_to_vec(typ),
        alg: vstd::slice::slice_to_vec(alg),
        iss: copy(issuer),
        sub: proposed.sub,
        aud: proposed.aud,
        act,
        iat: proposed.iat,
        nbf: proposed.nbf,
        exp: proposed.exp,
        jti: proposed.jti,
        scope: proposed.scope,
        tenant: proposed.tenant,
        grant: proposed.grant,
        mode: proposed.mode,
        policy_revision: copy(&snapshot.id),
        constraints: proposed.constraints,
    };
    IssuancePermit::new(claims, proposed.workload, proposed.service)
}

/// A copy of `mode`.
fn copy_mode(mode: &ExchangeMode) -> (copied: ExchangeMode)
    ensures
        copied == *mode,
{
    match mode {
        ExchangeMode::Direct => ExchangeMode::Direct,
        ExchangeMode::Delegation => ExchangeMode::Delegation,
    }
}

/// Whether `key` is `id` at `revision`.
fn at_key<Kind>(key: &ObjectKey<Kind>, id: &Opaque<Kind>, revision: &Revision) -> (holds: bool)
    ensures
        holds == crate::exchange::keyed(*key, id.bytes@, *revision),
{
    equal(key.id.bytes.as_slice(), id.bytes.as_slice()) && key.revision.0 == revision.0
}

/// Rule 2.
fn check_unmoved(dependencies: &Dependencies, current: &Authority) -> (holds: bool)
    ensures
        holds == unmoved(*dependencies, *current),
{
    let tenant = match &current.tenant {
        Some(row) => at_key(&dependencies.tenant, &row.id, &row.revision),
        None => false,
    };
    let source = match &current.source {
        Some(row) => at_key(&dependencies.source, &row.id, &row.revision),
        None => false,
    };
    let grant = match &current.grant {
        Some(row) => at_key(&dependencies.grant, &row.id, &row.revision),
        None => false,
    };
    let actor = match &current.actor {
        Some(row) => at_key(&dependencies.actor, &row.id, &row.revision),
        None => false,
    };
    let binding = check_binding_unmoved(current.bindings.as_slice(), &dependencies.binding);
    let service = match (&dependencies.service, &current.service) {
        (Some(key), Some(row)) => at_key(key, &row.id, &row.revision),
        (Some(_), None) => false,
        (None, _) => true,
    };
    let principal = match (&dependencies.service_principal, &current.service_principal) {
        (Some(key), Some(row)) => at_key(key, &row.id, &row.revision),
        (Some(_), None) => false,
        (None, _) => true,
    };
    let server = match &current.resource_server {
        Some(row) => at_key(&dependencies.resource_server, &row.id, &row.revision),
        None => false,
    };
    let assignment = match &current.assignment {
        Some(row) => at_key(&dependencies.assignment, &row.id, &row.revision),
        None => false,
    };
    tenant && source && grant && actor && binding && service && principal && server && assignment
}

/// Whether `rows` hold the binding of `key`, each row of its ID at its
/// revision.
fn check_binding_unmoved(rows: &[BindingRow], key: &ObjectKey<BindingKind>) -> (holds: bool)
    ensures
        holds == binding_unmoved(rows@, *key),
{
    let mut found = false;
    let mut at: usize = 0;
    while at < rows.len()
        invariant
            at <= rows@.len(),
            found ==> exists|i: int|
                0 <= i < at && (#[trigger] rows@[i]).binding.id.bytes@ == key.id.bytes@,
            !found ==> forall|i: int|
                0 <= i < at ==> (#[trigger] rows@[i]).binding.id.bytes@ != key.id.bytes@,
            forall|i: int|
                0 <= i < at && (#[trigger] rows@[i]).binding.id.bytes@ == key.id.bytes@
                    ==> rows@[i].binding.revision == key.revision,
        decreases rows@.len() - at,
    {
        let row = &rows[at];
        if equal(row.binding.id.bytes.as_slice(), key.id.bytes.as_slice()) {
            if row.binding.revision.0 != key.revision.0 {
                assert(rows@[at as int].binding.revision != key.revision);
                return false;
            }
            found = true;
        }
        at += 1;
    }
    found
}

/// Rule 4.
fn check_facts(source: &SourceRow, facts: &ProofFacts, now: &Microseconds) -> (holds: bool)
    requires
        now.0 >= 0,
    ensures
        holds == facts_hold(*source, *facts, *now),
{
    match source.kind {
        SourceType::KubernetesTokenReview => facts.exp.is_none() && facts.key_version.is_none()
            && match &facts.reviewed_at {
            Some(at) => at.0 <= now.0 && match now.0.checked_sub(at.0) {
                Some(age) => age <= 10_000_000,
                None => false,
            },
            None => false,
        },
        _ => {
            let uploaded = matches!(source.kind, SourceType::UploadedJwks);
            facts.reviewed_at.is_none() && facts.key_version.is_some() == uploaded && match &facts.exp {
                Some(exp) => now.0 / 1_000_000 < exp.0,
                None => false,
            }
        },
    }
}

/// Whether two times that may be absent are the same.
fn same_time(a: &Option<Microseconds>, b: &Option<Microseconds>) -> (same: bool)
    ensures
        same == (*a == *b),
{
    match (a, b) {
        (Some(a), Some(b)) => a.0 == b.0,
        (None, None) => true,
        _ => false,
    }
}

/// Rule 5.
fn check_key(
    key: &Option<KeyVersion>,
    tenant: &TenantId,
    keyset: &Option<KeysetRow>,
    version: &Option<KeyVersionRow>,
    now: &Microseconds,
) -> (holds: bool)
    ensures
        holds == key_holds(*key, *tenant, *keyset, *version, *now),
{
    let key = match key {
        Some(key) => key,
        None => return true,
    };
    let (keyset, version) = match (keyset, version) {
        (Some(keyset), Some(version)) => (keyset, version),
        _ => return false,
    };
    let keyset_holds = equal(keyset.id.bytes.as_slice(), key.keyset.bytes.as_slice()) && equal(
        keyset.tenant.bytes.as_slice(),
        tenant.bytes.as_slice(),
    ) && enabled(&keyset.status) && keyset.revision.0 == key.keyset_revision.0;
    let version_holds = equal(version.id.bytes.as_slice(), key.id.bytes.as_slice()) && equal(
        version.tenant.bytes.as_slice(),
        tenant.bytes.as_slice(),
    ) && equal(version.keyset.bytes.as_slice(), key.keyset.bytes.as_slice()) && enabled(
        &version.status,
    ) && version.revision.0 == key.revision.0 && equal(
        version.fingerprint.bytes.as_slice(),
        key.fingerprint.bytes.as_slice(),
    ) && version.effective_at.0 == key.effective_at.0 && same_time(
        &version.expires_at,
        &key.expires_at,
    );
    let in_window = key.effective_at.0 <= now.0 && match &key.expires_at {
        Some(end) => now.0 < end.0,
        None => true,
    };
    keyset_holds && version_holds && in_window
}

/// Whether the row is of the grant's tenant and actor, on the source and
/// enabled.
fn check_eligible(row: &BindingRow, grant: &GrantRow, source: &SourceRow) -> (holds: bool)
    ensures
        holds == crate::exchange::eligible(*row, *grant, *source),
{
    equal(row.tenant.bytes.as_slice(), grant.tenant.bytes.as_slice()) && equal(
        row.source.bytes.as_slice(),
        source.id.bytes.as_slice(),
    ) && equal(row.workload.bytes.as_slice(), grant.actor.bytes.as_slice()) && enabled(
        &row.status,
    )
}

/// Rule 7.
fn check_binding(
    rows: &[BindingRow],
    key: &ObjectKey<BindingKind>,
    grant: &GrantRow,
    source: &SourceRow,
) -> (holds: bool)
    ensures
        holds == binding_holds(rows@, *key, *grant, *source),
{
    if !contains(grant.allowed_binding_ids.as_slice(), key.id.bytes.as_slice()) {
        return false;
    }
    let mut at: usize = 0;
    while at < rows.len()
        invariant
            at <= rows@.len(),
            forall|i: int|
                0 <= i < at && (#[trigger] rows@[i]).binding.id.bytes@ == key.id.bytes@
                    ==> crate::exchange::eligible(rows@[i], *grant, *source),
        decreases rows@.len() - at,
    {
        let row = &rows[at];
        if equal(row.binding.id.bytes.as_slice(), key.id.bytes.as_slice()) && !check_eligible(
            row,
            grant,
            source,
        ) {
            return false;
        }
        at += 1;
    }
    true
}

/// Whether two lists hold the same strings in the same order.
fn same_strings<Kind>(a: &[Opaque<Kind>], b: &[Opaque<Kind>]) -> (same: bool)
    ensures
        same == (views(a@) == views(b@)),
{
    if a.len() != b.len() {
        assert(views(a@).len() != views(b@).len());
        return false;
    }
    let mut at: usize = 0;
    while at < a.len()
        invariant
            a@.len() == b@.len(),
            at <= a@.len(),
            forall|i: int| 0 <= i < at ==> #[trigger] views(a@)[i] == views(b@)[i],
        decreases a@.len() - at,
    {
        if !equal(a[at].bytes.as_slice(), b[at].bytes.as_slice()) {
            assert(views(a@)[at as int] != views(b@)[at as int]);
            return false;
        }
        at += 1;
    }
    assert(views(a@) =~= views(b@));
    true
}

/// Whether `recorded` is `decided`'s ID at its revision.
fn check_same_key<Kind>(recorded: &ObjectKey<Kind>, decided: &ObjectKey<Kind>) -> (same: bool)
    ensures
        same == same_key(*recorded, *decided),
{
    at_key(recorded, &decided.id, &decided.revision)
}

/// [`check_same_key`], of keys that may be absent.
fn check_same_optional_key<Kind>(
    recorded: &Option<ObjectKey<Kind>>,
    decided: &Option<ObjectKey<Kind>>,
) -> (same: bool)
    ensures
        same == same_optional_key(*recorded, *decided),
{
    match (recorded, decided) {
        (Some(recorded), Some(decided)) => check_same_key(recorded, decided),
        (None, None) => true,
        _ => false,
    }
}

/// Whether `recorded` names the dependencies `decided` does.
fn check_dependencies(recorded: &Dependencies, decided: &Dependencies) -> (same: bool)
    ensures
        same == same_dependencies(*recorded, *decided),
{
    check_same_key(&recorded.tenant, &decided.tenant) && check_same_key(
        &recorded.source,
        &decided.source,
    ) && check_same_key(&recorded.grant, &decided.grant) && check_same_key(
        &recorded.actor,
        &decided.actor,
    ) && check_same_key(&recorded.binding, &decided.binding) && check_same_optional_key(
        &recorded.service,
        &decided.service,
    ) && check_same_optional_key(&recorded.service_principal, &decided.service_principal)
        && check_same_key(&recorded.resource_server, &decided.resource_server) && check_same_key(
        &recorded.assignment,
        &decided.assignment,
    )
}

/// Whether `list` has `dimension`'s name and values.
fn find_dimension(list: &[Dimension], dimension: &Dimension) -> (found: bool)
    ensures
        found == has_dimension(list@, *dimension),
{
    let mut at: usize = 0;
    while at < list.len()
        invariant
            at <= list@.len(),
            forall|k: int|
                0 <= k < at ==> !crate::exchange::same_dimension(#[trigger] list@[k], *dimension),
        decreases list@.len() - at,
    {
        let other = &list[at];
        if equal(other.name.bytes.as_slice(), dimension.name.bytes.as_slice()) && same_strings(
            other.values.as_slice(),
            dimension.values.as_slice(),
        ) {
            assert(crate::exchange::same_dimension(list@[at as int], *dimension));
            return true;
        }
        at += 1;
    }
    false
}

/// Whether `list` has each of `dimensions`.
fn find_all(dimensions: &[Dimension], list: &[Dimension]) -> (found: bool)
    ensures
        found == forall|i: int|
            0 <= i < dimensions@.len() ==> has_dimension(list@, #[trigger] dimensions@[i]),
{
    let mut at: usize = 0;
    while at < dimensions.len()
        invariant
            at <= dimensions@.len(),
            forall|i: int| 0 <= i < at ==> has_dimension(list@, #[trigger] dimensions@[i]),
        decreases dimensions@.len() - at,
    {
        if !find_dimension(list, &dimensions[at]) {
            return false;
        }
        at += 1;
    }
    true
}

/// Whether `recorded` are the constraints `issued`.
fn check_constraints(recorded: &Allowlist, issued: &Allowlist) -> (same: bool)
    ensures
        same == same_constraints(*recorded, *issued),
{
    recorded.version == issued.version && recorded.dimensions.len() == issued.dimensions.len()
        && find_all(issued.dimensions.as_slice(), recorded.dimensions.as_slice()) && find_all(
        recorded.dimensions.as_slice(),
        issued.dimensions.as_slice(),
    )
}

/// Rule 10.
fn check_snapshot(snapshot: &PolicySnapshot, proposed: &Proposed, dependencies: &Dependencies) -> (holds:
    bool)
    ensures
        holds == snapshot_holds(*snapshot, *proposed, *dependencies),
{
    let binding = match &snapshot.binding {
        Some(binding) => equal(binding.bytes.as_slice(), dependencies.binding.id.bytes.as_slice()),
        None => false,
    };
    let grant = match &snapshot.grant {
        Some(grant) => equal(grant.bytes.as_slice(), dependencies.grant.id.bytes.as_slice()),
        None => false,
    };
    !snapshot.id.bytes.is_empty() && !snapshot.invalidated && matches!(
        snapshot.profile,
        PolicyProfile::Wif,
    ) && equal(snapshot.tenant.bytes.as_slice(), proposed.tenant.bytes.as_slice()) && equal(
        snapshot.resource_server.bytes.as_slice(),
        dependencies.resource_server.id.bytes.as_slice(),
    ) && check_dependencies(&snapshot.dependencies, dependencies) && binding && grant
        && snapshot.human_policy.is_none() && same_strings(
        snapshot.scopes.as_slice(),
        proposed.scope.as_slice(),
    ) && check_constraints(&snapshot.constraints, &proposed.constraints)
}

} // verus!
