//! The expected rows of trust-source writes: a helper module of the `pg`
//! target, not a scenario (no test, no name matching `a\d\d_`). Moved
//! unchanged from the A54 tests (`security::a54`), which use both helpers,
//! so that the demo journeys M1a-9 and M1a-1 (`demo::m1a_9`, `demo::m1a_1`) use the same
//! projections instead of a copy.

use skyoauth_service::persistence::registry::{NewTrustSource, TrustSource, TrustSourceChanges};

/// `new` as stored at `revision`.
pub(crate) fn stored(new: &NewTrustSource, revision: i64) -> TrustSource {
    TrustSource {
        id: new.id.clone(),
        tenant_id: new.tenant_id.clone(),
        name: new.name.clone(),
        kind: new.kind,
        exact_issuer: new.exact_issuer.clone(),
        discovery_url: new.discovery_url.clone(),
        jwks_keyset_id: new.jwks_keyset_id.clone(),
        cluster_id: new.cluster_id.clone(),
        token_review_endpoint: new.token_review_endpoint.clone(),
        ca_bundle_ref: new.ca_bundle_ref.clone(),
        ca_fingerprint: new.ca_fingerprint.clone(),
        reviewer_credential_ref: new.reviewer_credential_ref.clone(),
        review_timeout_ms: new.review_timeout_ms,
        audiences: new.audiences.clone(),
        algorithms: new.algorithms.clone(),
        proof_bounds: new.proof_bounds.clone(),
        assertion_profile: new.assertion_profile,
        stale_revocation_acknowledged: new.stale_revocation_acknowledged,
        replay_mode: new.replay_mode,
        status: new.status,
        revision,
    }
}

/// The mutable columns of `source`, unchanged.
pub(crate) fn changes(source: &TrustSource) -> TrustSourceChanges {
    TrustSourceChanges {
        name: source.name.clone(),
        exact_issuer: source.exact_issuer.clone(),
        discovery_url: source.discovery_url.clone(),
        token_review_endpoint: source.token_review_endpoint.clone(),
        ca_bundle_ref: source.ca_bundle_ref.clone(),
        ca_fingerprint: source.ca_fingerprint.clone(),
        reviewer_credential_ref: source.reviewer_credential_ref.clone(),
        review_timeout_ms: source.review_timeout_ms,
        audiences: source.audiences.clone(),
        algorithms: source.algorithms.clone(),
        proof_bounds: source.proof_bounds.clone(),
        assertion_profile: source.assertion_profile,
        stale_revocation_acknowledged: source.stale_revocation_acknowledged,
        replay_mode: source.replay_mode,
        status: source.status,
    }
}
