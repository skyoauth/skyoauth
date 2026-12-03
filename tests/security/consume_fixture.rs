//! The consumption rows of a `single_use` source: a helper module of the
//! `pg` target, not a scenario (no test, no name matching `a\d\d_`). Moved
//! unchanged from the A24 tests (`security::a24`), which use every helper
//! here but [`key_rows`], so that the demo journey M1a-8 (`demo::m1a_8`)
//! builds its source, its proofs and its read-back with the same code
//! instead of a copy. Only [`consumption`] and [`key_rows`] are new:
//! [`consumption`] is the body of A24's `proof` with the tenant, source and
//! digest given (A24's `proof` calls it), and [`key_rows`] is [`rows`]
//! filtered to one key.
//!
//! The times are fixed constants passed by the caller, as the service's
//! caller passes them (the registry reads no clock).

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use skyoauth_service::persistence::{
    PgPool,
    registry::{
        AssertionProfile, Consumption, JsonObject, NewConsumedAssertion, NewTrustSource,
        RegistryError, ReplayMode, Status, TrustSourceKind,
    },
};

/// The issuer of every `single_use` source here.
pub(crate) const ISSUER: &str = "https://token.actions.githubusercontent.com";

/// 2026-01-02T03:04:05Z, in seconds from the Unix epoch: the fixed
/// `consumed_at` of every row.
pub(crate) const T0: u64 = 1_767_323_045;

/// The fixed retention window: `retain_until` is `T0` plus ten minutes.
pub(crate) const RETENTION: u64 = 600;

pub(crate) fn at(secs: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(secs)
}

/// A `single_use` source: `on_demand_jwt` on `oidc_discovery`.
pub(crate) fn single_use_source(tenant: &str, id: &str, name: &str) -> NewTrustSource {
    NewTrustSource {
        id: id.into(),
        tenant_id: tenant.into(),
        name: name.into(),
        kind: TrustSourceKind::OidcDiscovery,
        exact_issuer: ISSUER.into(),
        discovery_url: Some(format!("{ISSUER}/.well-known/openid-configuration")),
        jwks_keyset_id: None,
        cluster_id: None,
        token_review_endpoint: None,
        ca_bundle_ref: None,
        ca_fingerprint: None,
        reviewer_credential_ref: None,
        review_timeout_ms: None,
        audiences: vec!["https://skyoauth.example".into()],
        algorithms: Some(vec!["RS256".into()]),
        proof_bounds: JsonObject::new(),
        assertion_profile: AssertionProfile::OnDemandJwt,
        stale_revocation_acknowledged: None,
        replay_mode: ReplayMode::SingleUse,
        status: Status::Enabled,
    }
}

/// The proof with replay key `digest` of `tenant`'s source `source` under
/// digest-key `version`, consumed at `T0` and kept for `RETENTION`.
pub(crate) fn consumption(
    tenant: &str,
    source: &str,
    digest: Vec<u8>,
    version: &str,
) -> NewConsumedAssertion {
    NewConsumedAssertion {
        tenant_id: tenant.into(),
        trust_source_id: source.into(),
        replay_key_digest: digest,
        digest_key_version: version.into(),
        consumed_at: at(T0),
        retain_until: at(T0 + RETENTION),
    }
}

/// A stored row: tenant, source, digest, digest-key version, and
/// `consumed_at` and `retain_until` in microseconds.
pub(crate) type Row = (String, String, Vec<u8>, String, i64, i64);

pub(crate) fn stored(new: &NewConsumedAssertion) -> Row {
    let micros = |time: SystemTime| {
        i64::try_from(time.duration_since(UNIX_EPOCH).unwrap().as_micros()).unwrap()
    };
    (
        new.tenant_id.clone(),
        new.trust_source_id.clone(),
        new.replay_key_digest.clone(),
        new.digest_key_version.clone(),
        micros(new.consumed_at),
        micros(new.retain_until),
    )
}

/// Every row of `consumed_assertion`, in key order.
pub(crate) async fn rows(pool: &PgPool) -> Vec<Row> {
    sqlx::query_as(
        "SELECT tenant_id::text, trust_source_id::text, replay_key_digest, \
                digest_key_version::text, \
                (extract(epoch FROM consumed_at) * 1000000)::bigint, \
                (extract(epoch FROM retain_until) * 1000000)::bigint \
           FROM consumed_assertion \
          ORDER BY tenant_id COLLATE \"C\", trust_source_id COLLATE \"C\", replay_key_digest",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

/// The rows of one key, `(tenant, source, digest)`: none, or the one row
/// that consumed it. [`rows`], filtered: a read only.
pub(crate) async fn key_rows(pool: &PgPool, tenant: &str, source: &str, digest: &[u8]) -> Vec<Row> {
    rows(pool)
        .await
        .into_iter()
        .filter(|row| row.0 == tenant && row.1 == source && row.2 == digest)
        .collect()
}

/// The replicas whose outcome is `Consumed`; every other outcome must be a
/// `Replay`, and an error fails the test at the caller's line.
#[track_caller]
pub(crate) fn consumed_by(outcomes: Vec<Result<Consumption, RegistryError>>) -> Vec<usize> {
    let mut consumed = Vec::new();
    for (replica, outcome) in outcomes.into_iter().enumerate() {
        match outcome {
            Ok(Consumption::Consumed) => consumed.push(replica),
            Ok(Consumption::Replay) => {}
            Err(err) => panic!("replica {replica}: {err:?}"),
        }
    }
    consumed
}
