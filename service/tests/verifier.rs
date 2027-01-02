//! The selected-source verifier (`skyoauth_service::verifier`; T11.7,
//! T24.1, T24.2, identity-registry IR-052 and IR-153) against a real
//! PostgreSQL server: only the named source's keyset verifies, a rotation
//! overlaps within the versions' windows, and every unusable source, keyset
//! or version is refused.
//!
//! These tests need `SKYOAUTH_IT_DATABASE_URL` (see `common/mod.rs`); each
//! test creates and drops its own database. They claim no conformance
//! scenario (A04 belongs to the test session in `tests/security`).
//!
//! No test name here may match the scenario pattern
//! `(^|::)a[0-9]{2}(_[0-9]{2})?_(pos|neg)_`, so `scenarios-pg` never selects them.

mod common;

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use common::TestDb;
use serde_json::{Value, json};
use skyoauth_service::{
    jws::{ClockSkew, JwsError},
    persistence::{
        self, PgPool,
        registry::{
            self, AssertionProfile, EgressPurpose, NewEgressAllowlistEntry, NewTenant,
            NewTrustKeyset, NewTrustKeysetVersion, NewTrustSource, ReplayMode, Status,
            TrustKeysetChanges, TrustSourceKind,
        },
    },
    verifier::{SourceEvidence, SourceVerifier, VerifyError},
};

const ISSUER: &str = "https://issuer.example/ci";
const AUDIENCE: &str = "https://skyoauth.example";
/// The verification time: 2027-01-15T08:00:00Z.
const NOW: u64 = 1_800_000_000;

fn at(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(seconds)
}

fn base64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut text = String::new();
    for chunk in bytes.chunks(3) {
        let mut group = [0; 4];
        group[1..=chunk.len()].copy_from_slice(chunk);
        let group = u32::from_be_bytes(group);
        for index in 0..=chunk.len() {
            text.push(char::from(
                ALPHABET[(group >> (18 - 6 * index)) as usize & 63],
            ));
        }
    }
    text
}

/// An Ed25519 key and its `kid`.
struct Signer {
    kid: &'static str,
    pair: Ed25519KeyPair,
}

impl Signer {
    fn new(kid: &'static str) -> Self {
        Self {
            kid,
            pair: Ed25519KeyPair::generate().unwrap(),
        }
    }

    fn jwk(&self) -> Value {
        json!({"kty": "OKP", "crv": "Ed25519", "kid": self.kid,
               "x": base64url(self.pair.public_key().as_ref())})
    }

    /// A proof issued at `NOW` that lives `lifetime` seconds.
    fn proof(&self, lifetime: u64) -> String {
        self.signed(ISSUER, AUDIENCE, lifetime)
    }

    /// [`Self::proof`] of `issuer` for `audience`.
    fn signed(&self, issuer: &str, audience: &str, lifetime: u64) -> String {
        let header = json!({"alg": "EdDSA", "kid": self.kid}).to_string();
        let claims = json!({"iss": issuer, "aud": audience, "sub": "job",
                            "iat": NOW, "exp": NOW + lifetime})
        .to_string();
        let input = format!(
            "{}.{}",
            base64url(header.as_bytes()),
            base64url(claims.as_bytes())
        );
        let signature = self.pair.sign(input.as_bytes());
        format!("{input}.{}", base64url(signature.as_ref()))
    }
}

/// Tenants `ten_a` and `ten_b`, no keyset yet.
async fn seeded() -> (TestDb, PgPool) {
    let db = TestDb::create().await;
    let pool = db.pool().await;
    persistence::migrate(&pool).await.unwrap();
    for tenant in ["ten_a", "ten_b"] {
        registry::test_support::create_tenant(
            &pool,
            &NewTenant {
                id: tenant.into(),
                name: format!("Tenant {tenant}"),
                secret_namespace: format!("ns_{tenant}"),
                status: Status::Enabled,
            },
        )
        .await
        .unwrap();
    }
    (db, pool)
}

async fn keyset(pool: &PgPool, id: &str, tenant_id: &str) {
    registry::test_support::create_trust_keyset(
        pool,
        &NewTrustKeyset {
            id: id.into(),
            tenant_id: tenant_id.into(),
            name: format!("keyset-{id}"),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
}

/// A version of `keyset_id` (of `ten_a`) holding `keys`, its window
/// `[from, until)` in seconds.
async fn version(
    pool: &PgPool,
    id: &str,
    keyset_id: &str,
    keys: &[&Signer],
    window: (u64, Option<u64>),
) {
    version_of_tenant(pool, "ten_a", id, keyset_id, keys, window).await;
}

/// [`version`] of `tenant_id`.
async fn version_of_tenant(
    pool: &PgPool,
    tenant_id: &str,
    id: &str,
    keyset_id: &str,
    keys: &[&Signer],
    (from, until): (u64, Option<u64>),
) {
    let keys: Vec<Value> = keys.iter().map(|key| key.jwk()).collect();
    registry::test_support::create_trust_keyset_version(
        pool,
        &NewTrustKeysetVersion {
            id: id.into(),
            tenant_id: tenant_id.into(),
            keyset_id: keyset_id.into(),
            public_jwks: json!({ "keys": keys }).as_object().unwrap().clone(),
            fingerprint: format!("fp-{id}"),
            effective_at: at(from),
            expires_at: until.map(at),
            status: Status::Enabled,
            provenance: json!({}).as_object().unwrap().clone(),
        },
    )
    .await
    .unwrap();
}

/// An enabled `uploaded_jwks` source of `ten_a` on `keyset_id`.
fn uploaded(id: &str, keyset_id: &str) -> NewTrustSource {
    NewTrustSource {
        id: id.into(),
        tenant_id: "ten_a".into(),
        name: format!("source-{id}"),
        kind: TrustSourceKind::UploadedJwks,
        exact_issuer: ISSUER.into(),
        discovery_url: None,
        jwks_keyset_id: Some(keyset_id.into()),
        cluster_id: None,
        token_review_endpoint: None,
        ca_bundle_ref: None,
        ca_fingerprint: None,
        reviewer_credential_ref: None,
        review_timeout_ms: None,
        audiences: vec![AUDIENCE.into()],
        algorithms: Some(vec!["EdDSA".into()]),
        proof_bounds: json!({}).as_object().unwrap().clone(),
        assertion_profile: AssertionProfile::OnDemandJwt,
        stale_revocation_acknowledged: None,
        replay_mode: ReplayMode::Reusable,
        status: Status::Enabled,
    }
}

async fn source(pool: &PgPool, new: NewTrustSource) {
    registry::test_support::create_trust_source(pool, &new)
        .await
        .unwrap();
}

async fn verify(
    verifier: &SourceVerifier,
    pool: &PgPool,
    source_id: &str,
    token: &str,
    now: u64,
) -> Result<SourceEvidence, VerifyError> {
    verifier
        .verify(pool, source_id, token, at(now), ClockSkew::DEFAULT)
        .await
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn only_the_named_sources_keyset_verifies() {
    let (mut db, pool) = seeded().await;
    let (a, b) = (Signer::new("a"), Signer::new("b"));
    for (ks, key) in [("ks_a", &a), ("ks_b", &b)] {
        keyset(&pool, ks, "ten_a").await;
        version(&pool, &format!("v_{ks}"), ks, &[key], (NOW - 10, None)).await;
    }
    // Two sources of one issuer and audience: neither is found by them.
    source(&pool, uploaded("src_a", "ks_a")).await;
    source(&pool, uploaded("src_b", "ks_b")).await;
    let verifier = SourceVerifier::new();

    let evidence = verify(&verifier, &pool, "src_a", &a.proof(600), NOW)
        .await
        .unwrap();
    assert_eq!(evidence.tenant_id(), "ten_a");
    assert_eq!(evidence.source_id(), "src_a");
    assert_eq!(evidence.source_revision(), 1);
    assert_eq!(evidence.keyset_id(), "ks_a");
    assert_eq!(evidence.keyset_revision(), Some(1));
    assert_eq!(evidence.version_id(), "v_ks_a");
    assert_eq!(evidence.version_revision(), Some(1));
    assert_eq!(evidence.version_fingerprint(), "fp-v_ks_a");
    assert_eq!(evidence.version_effective_at(), Some(at(NOW - 10)));
    assert_eq!(evidence.version_expires_at(), None);
    assert_eq!(evidence.replay_mode(), ReplayMode::Reusable);
    assert_eq!(evidence.assertion_profile(), AssertionProfile::OnDemandJwt);
    assert_eq!(evidence.proof().subject(), Some("job"));

    let other = verify(&verifier, &pool, "src_a", &b.proof(600), NOW).await;
    assert!(
        matches!(other, Err(VerifyError::Proof(JwsError::UnknownKid))),
        "{other:?}"
    );
    let unknown = verify(&verifier, &pool, "src_c", &a.proof(600), NOW).await;
    assert!(
        matches!(unknown, Err(VerifyError::UnknownSource)),
        "{unknown:?}"
    );
    let nul = verify(&verifier, &pool, "src\0a", &a.proof(600), NOW).await;
    assert!(matches!(nul, Err(VerifyError::UnknownSource)), "{nul:?}");

    // The server's runtime role reads all it needs.
    let runtime = db.runtime_pool().await;
    verify(&verifier, &runtime, "src_b", &b.proof(600), NOW)
        .await
        .unwrap();

    db.drop([pool, runtime]).await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_rotation_overlaps_within_the_versions_windows() {
    let (db, pool) = seeded().await;
    let (old, kept, new) = (Signer::new("old"), Signer::new("kept"), Signer::new("new"));
    keyset(&pool, "ks", "ten_a").await;
    version(
        &pool,
        "v1",
        "ks",
        &[&old, &kept],
        (NOW - 100, Some(NOW + 100)),
    )
    .await;
    version(&pool, "v2", "ks", &[&new, &kept], (NOW - 10, None)).await;
    source(&pool, uploaded("src", "ks")).await;
    let verifier = SourceVerifier::new();
    let version_of = |signer: &Signer, now: u64| {
        let token = signer.proof(600);
        let (verifier, pool) = (&verifier, &pool);
        async move {
            verify(verifier, pool, "src", &token, now)
                .await
                .map(|evidence| evidence.version_id().to_owned())
        }
    };

    // In the overlap both keys verify; the key in both versions is reported
    // under the one that expires last.
    assert_eq!(version_of(&old, NOW).await.unwrap(), "v1");
    assert_eq!(version_of(&new, NOW).await.unwrap(), "v2");
    assert_eq!(version_of(&kept, NOW).await.unwrap(), "v2");
    // The window holds its start and not its end.
    assert_eq!(version_of(&old, NOW + 99).await.unwrap(), "v1");
    let ended = version_of(&old, NOW + 100).await;
    assert!(
        matches!(ended, Err(VerifyError::Proof(JwsError::UnknownKid))),
        "{ended:?}"
    );
    assert_eq!(version_of(&kept, NOW - 11).await.unwrap(), "v1");
    assert_eq!(version_of(&kept, NOW - 10).await.unwrap(), "v2");
    let before = version_of(&old, NOW - 101).await;
    assert!(
        matches!(before, Err(VerifyError::NoActiveVersion)),
        "{before:?}"
    );

    // A disabled version's keys are gone at once, cached or not.
    registry::test_support::update_trust_keyset_version(&pool, "ten_a", "v2", 1, Status::Disabled)
        .await
        .unwrap();
    let disabled = version_of(&new, NOW).await;
    assert!(
        matches!(disabled, Err(VerifyError::Proof(JwsError::UnknownKid))),
        "{disabled:?}"
    );
    assert_eq!(version_of(&kept, NOW).await.unwrap(), "v1");

    db.drop([pool]).await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_tenants_source_never_verifies_with_anothers_key_of_the_same_kid() {
    let (db, pool) = seeded().await;
    let (a, b) = (Signer::new("k"), Signer::new("k"));
    for (tenant, ks, key) in [("ten_a", "ks_a", &a), ("ten_b", "ks_b", &b)] {
        keyset(&pool, ks, tenant).await;
        let version = format!("v_{ks}");
        version_of_tenant(&pool, tenant, &version, ks, &[key], (NOW - 10, None)).await;
    }
    source(&pool, uploaded("src_a", "ks_a")).await;
    source(
        &pool,
        NewTrustSource {
            tenant_id: "ten_b".into(),
            ..uploaded("src_b", "ks_b")
        },
    )
    .await;
    let verifier = SourceVerifier::new();

    // Both cached first, then crossed.
    for (source_id, key, tenant) in [("src_a", &a, "ten_a"), ("src_b", &b, "ten_b")] {
        let evidence = verify(&verifier, &pool, source_id, &key.proof(600), NOW)
            .await
            .unwrap();
        assert_eq!(evidence.tenant_id(), tenant);
    }
    for (source_id, key) in [("src_a", &b), ("src_b", &a)] {
        let crossed = verify(&verifier, &pool, source_id, &key.proof(600), NOW).await;
        assert!(
            matches!(crossed, Err(VerifyError::Proof(JwsError::Signature))),
            "{crossed:?}"
        );
    }

    db.drop([pool]).await;
}

/// The source's issuer, audiences and `algorithms` bind a proof, and its
/// `kid` selects a key, never stands for one.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_sources_issuer_audiences_and_algorithms_bind() {
    let (db, pool) = seeded().await;
    let (key, forged) = (Signer::new("k"), Signer::new("k"));
    keyset(&pool, "ks", "ten_a").await;
    version(&pool, "v1", "ks", &[&key], (NOW - 10, None)).await;
    source(&pool, uploaded("src", "ks")).await;
    source(
        &pool,
        NewTrustSource {
            algorithms: Some(vec!["ES256".into()]),
            ..uploaded("src_es", "ks")
        },
    )
    .await;
    let verifier = SourceVerifier::new();
    let refusal = async |source_id: &str, token: String| match verify(
        &verifier, &pool, source_id, &token, NOW,
    )
    .await
    {
        Err(VerifyError::Proof(error)) => error,
        other => panic!("{other:?}"),
    };

    verify(&verifier, &pool, "src", &key.proof(600), NOW)
        .await
        .unwrap();
    assert!(matches!(
        refusal("src_es", key.proof(600)).await,
        JwsError::AlgorithmNotAllowed(_)
    ));
    let issuer = key.signed("https://issuer.example/other", AUDIENCE, 600);
    assert!(matches!(refusal("src", issuer).await, JwsError::Issuer));
    let audience = key.signed(ISSUER, "https://other.example", 600);
    assert!(matches!(refusal("src", audience).await, JwsError::Audience));
    assert!(matches!(
        refusal("src", forged.proof(600)).await,
        JwsError::Signature
    ));

    db.drop([pool]).await;
}

/// A key in several active versions is reported under the one that expires
/// last, then the one of the lowest ID.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_key_in_two_versions_is_reported_in_one_order() {
    let (db, pool) = seeded().await;
    let (later, tied) = (Signer::new("later"), Signer::new("tied"));
    keyset(&pool, "ks", "ten_a").await;
    // Each version has its own start, so another row's window shows.
    // The later expiry wins over the lower ID.
    version(&pool, "v1", "ks", &[&later], (NOW - 40, Some(NOW + 100))).await;
    version(&pool, "v2", "ks", &[&later], (NOW - 30, Some(NOW + 200))).await;
    // Of equal expiries the lower ID, inserted second.
    version(&pool, "v4", "ks", &[&tied], (NOW - 20, Some(NOW + 300))).await;
    version(&pool, "v3", "ks", &[&tied], (NOW - 10, Some(NOW + 300))).await;
    source(&pool, uploaded("src", "ks")).await;
    let verifier = SourceVerifier::new();

    for (key, version_id, from, until) in [
        (&later, "v2", NOW - 30, NOW + 200),
        (&tied, "v3", NOW - 10, NOW + 300),
    ] {
        let evidence = verify(&verifier, &pool, "src", &key.proof(600), NOW)
            .await
            .unwrap();
        assert_eq!(evidence.version_id(), version_id);
        // The window is the reported version's.
        assert_eq!(evidence.version_effective_at(), Some(at(from)));
        assert_eq!(evidence.version_expires_at(), Some(at(until)));
    }

    db.drop([pool]).await;
}

/// One conflict among the active versions refuses every proof, also one
/// whose `kid` is not in it, until the conflicting version's window ends.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn conflicting_active_versions_refuse_every_proof() {
    let (db, pool) = seeded().await;
    let (old, other, apart) = (Signer::new("old"), Signer::new("old"), Signer::new("apart"));
    keyset(&pool, "ks", "ten_a").await;
    version(&pool, "v1", "ks", &[&old, &apart], (NOW - 100, None)).await;
    // No write path leaves two live keys under one `kid`.
    version(&pool, "v2", "ks", &[&other], (NOW - 10, Some(NOW + 50))).await;
    source(&pool, uploaded("src", "ks")).await;
    let verifier = SourceVerifier::new();

    for key in [&old, &other, &apart] {
        let refused = verify(&verifier, &pool, "src", &key.proof(600), NOW).await;
        assert!(
            matches!(refused, Err(VerifyError::ConflictingKeys)),
            "{refused:?}"
        );
    }
    for key in [&old, &apart] {
        let evidence = verify(&verifier, &pool, "src", &key.proof(600), NOW + 50)
            .await
            .unwrap();
        assert_eq!(evidence.version_id(), "v1");
    }

    db.drop([pool]).await;
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn an_unusable_source_or_keyset_refuses() {
    let (db, pool) = seeded().await;
    let key = Signer::new("k");
    keyset(&pool, "ks", "ten_a").await;
    version(&pool, "v1", "ks", &[&key], (NOW - 10, None)).await;
    source(&pool, uploaded("src", "ks")).await;
    source(
        &pool,
        NewTrustSource {
            status: Status::Disabled,
            ..uploaded("src_off", "ks")
        },
    )
    .await;
    source(
        &pool,
        NewTrustSource {
            proof_bounds: json!({"max_lifetime_seconds": 300})
                .as_object()
                .unwrap()
                .clone(),
            ..uploaded("src_short", "ks")
        },
    )
    .await;
    source(
        &pool,
        NewTrustSource {
            proof_bounds: json!({"max_ttl_s": 600}).as_object().unwrap().clone(),
            ..uploaded("src_bounds", "ks")
        },
    )
    .await;
    let discovery = "https://issuer.example/ci/.well-known/openid-configuration";
    registry::test_support::create_egress_allowlist_entry(
        &pool,
        &NewEgressAllowlistEntry {
            id: "egr_1".into(),
            purpose: EgressPurpose::OidcDiscovery,
            exact_destination: discovery.into(),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    source(
        &pool,
        NewTrustSource {
            kind: TrustSourceKind::OidcDiscovery,
            discovery_url: Some(discovery.into()),
            jwks_keyset_id: None,
            ..uploaded("src_oidc", "ks")
        },
    )
    .await;
    // A stored key that is not a key: no write path leaves one.
    keyset(&pool, "ks_bad", "ten_a").await;
    registry::test_support::create_trust_keyset_version(
        &pool,
        &NewTrustKeysetVersion {
            id: "v_bad".into(),
            tenant_id: "ten_a".into(),
            keyset_id: "ks_bad".into(),
            public_jwks: json!({"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": "k",
                                          "x": base64url(&[0; 32])}]})
            .as_object()
            .unwrap()
            .clone(),
            fingerprint: "fp-bad".into(),
            effective_at: at(NOW - 10),
            expires_at: None,
            status: Status::Enabled,
            provenance: json!({}).as_object().unwrap().clone(),
        },
    )
    .await
    .unwrap();
    source(&pool, uploaded("src_bad", "ks_bad")).await;
    let verifier = SourceVerifier::new();
    let token = key.proof(600);

    let oidc = verify(&verifier, &pool, "src_oidc", &token, NOW).await;
    assert!(
        matches!(oidc, Err(VerifyError::NotUploadedKeys)),
        "{oidc:?}"
    );
    let bad = verify(&verifier, &pool, "src_bad", &token, NOW).await;
    assert!(matches!(bad, Err(VerifyError::StoredData)), "{bad:?}");
    // The token's form is checked before any key is parsed.
    let malformed = verify(&verifier, &pool, "src_bad", "a.b", NOW).await;
    assert!(
        matches!(malformed, Err(VerifyError::Proof(JwsError::Malformed))),
        "{malformed:?}"
    );

    let off = verify(&verifier, &pool, "src_off", &token, NOW).await;
    assert!(matches!(off, Err(VerifyError::SourceDisabled)), "{off:?}");
    let bounds = verify(&verifier, &pool, "src_bounds", &token, NOW).await;
    assert!(
        matches!(bounds, Err(VerifyError::ProofBounds)),
        "{bounds:?}"
    );
    let long = verify(&verifier, &pool, "src_short", &token, NOW).await;
    assert!(matches!(long, Err(VerifyError::Proof(_))), "{long:?}");
    verify(&verifier, &pool, "src_short", &key.proof(300), NOW)
        .await
        .unwrap();
    // The default bound, 3600 s.
    verify(&verifier, &pool, "src", &key.proof(3600), NOW)
        .await
        .unwrap();
    let past = verify(&verifier, &pool, "src", &key.proof(3601), NOW).await;
    assert!(matches!(past, Err(VerifyError::Proof(_))), "{past:?}");

    registry::test_support::update_trust_keyset(
        &pool,
        "ten_a",
        "ks",
        1,
        &TrustKeysetChanges {
            name: "keyset-ks".into(),
            status: Status::Disabled,
        },
    )
    .await
    .unwrap();
    let parent = verify(&verifier, &pool, "src", &token, NOW).await;
    assert!(
        matches!(parent, Err(VerifyError::KeysetDisabled)),
        "{parent:?}"
    );

    pool.close().await;
    let closed = verify(&verifier, &pool, "src", &token, NOW).await;
    assert!(matches!(closed, Err(VerifyError::Store(_))), "{closed:?}");

    db.drop([pool]).await;
}
