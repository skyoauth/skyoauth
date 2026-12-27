//! A49, identical operator labels in two tenants on the trust objects: a
//! trust keyset, its version (the same `kid` and key) and a trust source,
//! each created by the tenant's `trust_admin` over the served routes with
//! the same name, take distinct server-generated IDs that hold no label
//! (tasks §8; T10.2). The workload objects are [`super::a49`]'s and
//! [`super::a49_services`]'.
//!
//! The stage is [`super::a49_workload_wire`]'s ([`stage`]); its sources'
//! egress allowlist entry allows the source created here.

use std::collections::BTreeSet;
use std::time::UNIX_EPOCH;

use axum::http::{Method, StatusCode};
use serde_json::{Value, json};

use super::a49_workload_wire::{RIGHTFUL, stage, tenant};
use super::wire_fixture::{at, key};

const LABEL: &str = "partner-shared";

/// The P-256 key of RFC 7517 appendix A.1.
fn jwks() -> Value {
    json!({"keys": [{
        "kty": "EC", "kid": LABEL, "crv": "P-256",
        "x": "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
        "y": "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM",
    }]})
}

#[tokio::test]
async fn a49_pos_identical_trust_object_labels_in_two_tenants_get_distinct_generated_ids() {
    let fixture = stage().await;
    let effective_at = at(0).duration_since(UNIX_EPOCH).unwrap().as_micros();
    let effective_at = i64::try_from(effective_at).unwrap();
    let mut ids = Vec::new();
    for (who, seed, l) in RIGHTFUL {
        let own = tenant(l);
        let create = async |objects: String, body: Value| {
            let uri = format!("/admin/v1/tenants/{own}/{objects}");
            let what = format!("{who} POST {uri}");
            let peer = key(seed);
            let answer = fixture
                .send(Some(&peer), &Method::POST, &uri, &body.to_string())
                .await;
            let object = fixture.assert_applied(&answer, StatusCode::CREATED, &what);
            assert_eq!(object["tenant_id"], own, "{what}");
            object["id"].as_str().expect("an ID").to_owned()
        };
        let keyset = create(
            "keysets".into(),
            json!({"name": LABEL, "status": "enabled", "acknowledge_widening": true}),
        )
        .await;
        let version = create(
            format!("keysets/{keyset}/versions"),
            json!({
                "public_jwks": jwks(), "effective_at": effective_at, "expires_at": null,
                "status": "enabled", "provenance": {"supplied_by": "a49"},
                "acknowledge_widening": true,
            }),
        )
        .await;
        let source = create(
            "trust-sources".into(),
            json!({
                "name": LABEL, "kind": "oidc_discovery",
                "exact_issuer": "https://issuer.example",
                "discovery_url": "https://issuer.example/.well-known/openid-configuration",
                "jwks_keyset_id": null, "token_review_endpoint": null,
                "ca_bundle_ref": null, "ca_fingerprint": null,
                "reviewer_credential_ref": null, "review_timeout_ms": null,
                "audiences": ["https://identity.example.com"], "algorithms": ["ES256"],
                "proof_bounds": {}, "assertion_profile": "on_demand_jwt",
                "stale_revocation_acknowledged": null, "replay_mode": "single_use",
                "status": "enabled", "acknowledge_widening": true,
            }),
        )
        .await;
        ids.extend([keyset, version, source]);
    }
    assert_eq!(ids.iter().collect::<BTreeSet<_>>().len(), 6, "{ids:?}");
    for id in &ids {
        assert!(!id.contains(LABEL) && !id.contains("ten_"), "{id}");
    }
    fixture.drop().await;
}
