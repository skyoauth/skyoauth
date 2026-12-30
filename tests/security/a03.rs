//! A03: selected source proof issuer, key or audience mismatch. Expected:
//! denied, no alternate verifier or key source (tasks §8; T11.5, T11.7,
//! T21.3, T52.1).
//!
//! **Partial evidence for A03's M2 stage, which stays `planned`.** It drives
//! the `uploaded_jwks` verifier (`skyoauth_service::verifier`) as a library,
//! against a real PostgreSQL server, and checks what the verifier answers.
//! Still open: per-source call counts (a read of another source, or a
//! verifier call, whose result is discarded would not show), sources whose
//! keys are fetched (discovery, JWKS and TokenReview, with no fetch for a
//! source that was not selected; counted by the mocks once the fetcher
//! exists) and the token exchange's denial.
//!
//! **The neighbours.** Tenants `ten_a` and `ten_b` each have a source with
//! its own keyset; `ten_a` has a second one. All three have the same issuer,
//! audience and key ID, and three different keys, so only the named source
//! tells them apart. Each tenant also has a source like these whose stored
//! keys do not parse: naming it answers `VerifyError::StoredData` (the
//! control), which no mismatch at another source may answer.
//!
//! What `service/tests/verifier.rs` pins (version windows, conflicting keys,
//! unusable sources and keysets) is not repeated here.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use skyoauth_scenarios::{jws::RsaKey, pg::TestDb};
use skyoauth_service::{
    jws::{ClockSkew, JwsError},
    persistence::{
        PgPool,
        registry::{
            self, AssertionProfile, NewTenant, NewTrustKeyset, NewTrustKeysetVersion,
            NewTrustSource, ReplayMode, Status, TrustSourceKind,
        },
    },
    verifier::{SourceEvidence, SourceVerifier, VerifyError},
};

const ISSUER: &str = "https://issuer.example/ci";
const AUDIENCE: &str = "https://skyoauth.example";
const KID: &str = "ci";
/// The verification time: 2027-01-15T08:00:00Z.
const NOW: u64 = 1_800_000_000;

/// The sources with keys that parse: (tenant, source, the name of its key in
/// `_oidc/oidc.test-key.json`).
const SOURCES: [(&str, &str, &str); 3] = [
    ("ten_a", "src_a", "signing"),
    ("ten_a", "src_a2", "rotation"),
    ("ten_b", "src_b", "unrelated"),
];
/// The sources whose stored keys do not parse: (tenant, source).
const UNREADABLE: [(&str, &str); 2] = [("ten_a", "src_bad_a"), ("ten_b", "src_bad_b")];

fn at(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(seconds)
}

/// A proof of `key` for `issuer` and `audience`, under the key ID `kid`.
fn proof(key: &RsaKey, issuer: &str, audience: &str, kid: &str) -> String {
    key.compact(
        &json!({"alg": "RS256", "kid": kid}),
        &json!({"iss": issuer, "aud": audience, "sub": "job", "iat": NOW, "exp": NOW + 600}),
    )
}

/// One enabled source of `tenant` with a keyset of its own that holds `jwk`
/// in one open-ended version.
async fn source(pool: &PgPool, tenant: &str, id: &str, jwk: Value) {
    let keyset = format!("ks_{id}");
    registry::test_support::create_trust_keyset(
        pool,
        &NewTrustKeyset {
            id: keyset.clone(),
            tenant_id: tenant.into(),
            name: keyset.clone(),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    registry::test_support::create_trust_keyset_version(
        pool,
        &NewTrustKeysetVersion {
            id: format!("v_{id}"),
            tenant_id: tenant.into(),
            keyset_id: keyset.clone(),
            public_jwks: json!({ "keys": [jwk] }).as_object().unwrap().clone(),
            fingerprint: format!("fp-{id}"),
            effective_at: at(NOW - 100),
            expires_at: None,
            status: Status::Enabled,
            provenance: json!({}).as_object().unwrap().clone(),
        },
    )
    .await
    .unwrap();
    registry::test_support::create_trust_source(
        pool,
        &NewTrustSource {
            id: id.into(),
            tenant_id: tenant.into(),
            name: id.into(),
            kind: TrustSourceKind::UploadedJwks,
            exact_issuer: ISSUER.into(),
            discovery_url: None,
            jwks_keyset_id: Some(keyset),
            cluster_id: None,
            token_review_endpoint: None,
            ca_bundle_ref: None,
            ca_fingerprint: None,
            reviewer_credential_ref: None,
            review_timeout_ms: None,
            audiences: vec![AUDIENCE.into()],
            algorithms: Some(vec!["RS256".into()]),
            proof_bounds: json!({}).as_object().unwrap().clone(),
            assertion_profile: AssertionProfile::OnDemandJwt,
            stale_revocation_acknowledged: None,
            replay_mode: ReplayMode::Reusable,
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
}

/// The two tenants and their five sources, and the keys of [`SOURCES`].
async fn fixture() -> (TestDb, PgPool, [RsaKey; 3]) {
    let db = TestDb::create().await;
    let pool = db.pool().await;
    for tenant in ["ten_a", "ten_b"] {
        registry::test_support::create_tenant(
            &pool,
            &NewTenant {
                id: tenant.into(),
                name: tenant.into(),
                secret_namespace: format!("ns_{tenant}"),
                status: Status::Enabled,
            },
        )
        .await
        .unwrap();
    }
    let keys = SOURCES.map(|(_, _, name)| RsaKey::fixture(KID, name));
    for ((tenant, id, _), key) in SOURCES.iter().zip(&keys) {
        source(&pool, tenant, id, key.public_jwk()).await;
    }
    for (tenant, id) in UNREADABLE {
        source(&pool, tenant, id, json!({"kty": "unreadable", "kid": KID})).await;
    }
    (db, pool, keys)
}

async fn verify(pool: &PgPool, id: &str, token: &str) -> Result<SourceEvidence, VerifyError> {
    // A verifier of its own: nothing cached from another call.
    SourceVerifier::new()
        .verify(pool, id, token, at(NOW), ClockSkew::DEFAULT)
        .await
}

#[tokio::test]
async fn a03_pos_the_selected_source_verifies_its_own_proof() {
    let (db, pool, keys) = fixture().await;
    for ((tenant, id, _), key) in SOURCES.iter().zip(&keys) {
        let evidence = verify(&pool, id, &proof(key, ISSUER, AUDIENCE, KID))
            .await
            .unwrap_or_else(|err| panic!("{id}: {err}"));
        assert_eq!(evidence.tenant_id(), *tenant, "{id}");
        assert_eq!(evidence.source_id(), *id);
        assert_eq!(evidence.keyset_id(), format!("ks_{id}"));
        assert_eq!(evidence.version_id(), format!("v_{id}"));
    }
    db.drop([pool]).await;
}

#[tokio::test]
async fn a03_neg_an_issuer_audience_or_key_mismatch_is_rejected() {
    let (db, pool, keys) = fixture().await;
    let token = proof(&keys[0], ISSUER, AUDIENCE, KID);
    // The control of the neighbours: reading such a source is an error of its
    // own.
    for (_, id) in UNREADABLE {
        let read = verify(&pool, id, &token).await;
        assert!(
            matches!(read, Err(VerifyError::StoredData)),
            "{id}: {read:?}"
        );
    }

    for ((_, id, _), own) in SOURCES.iter().zip(&keys) {
        for (case, token, expected) in [
            (
                "another issuer",
                proof(own, "https://issuer.example/other", AUDIENCE, KID),
                JwsError::Issuer,
            ),
            (
                "another audience",
                proof(own, ISSUER, "https://other.example", KID),
                JwsError::Audience,
            ),
            (
                "an unknown key ID",
                proof(own, ISSUER, AUDIENCE, "other"),
                JwsError::UnknownKid,
            ),
        ] {
            let refused = verify(&pool, id, &token).await;
            assert!(
                matches!(&refused, Err(VerifyError::Proof(err)) if *err == expected),
                "{id}, {case}: {refused:?}"
            );
        }
        // Every other source's key, which that source accepts (the positive).
        for ((_, other, _), key) in SOURCES.iter().zip(&keys) {
            if other == id {
                continue;
            }
            let token = proof(key, ISSUER, AUDIENCE, KID);
            verify(&pool, other, &token)
                .await
                .unwrap_or_else(|err| panic!("{other}: {err}"));
            let refused = verify(&pool, id, &token).await;
            // The key sizes differ, so some are told by the length alone.
            assert!(
                matches!(
                    refused,
                    Err(VerifyError::Proof(
                        JwsError::Signature | JwsError::SignatureLength
                    ))
                ),
                "{id}, the key of {other}: {refused:?}"
            );
        }
    }
    db.drop([pool]).await;
}
