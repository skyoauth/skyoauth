//! A38, part of stage M2 "metadata and issuance; a re-enable does not revive
//! issuance-time dependency_revisions evidence", at `POST /oauth/token` of
//! the built server (`token_fixture`): the metadata advertises neither the
//! device grant nor impersonation, their grant types and a request naming a
//! dormant impersonation grant issue nothing, and a token issued after a grant's
//! disable and re-enable records the grant's new revision, the earlier
//! evidence unchanged.
//!
//! Not covered: a capability gain that does not activate, and the refusal of
//! the earlier evidence by a live check (none exists yet).

use serde_json::{Value, json};
use skyoauth_service::persistence::registry::{
    self, ActivationState, GrantMode, NewServiceGrant, Status,
};

use super::{
    selection_fixture::{A, Side},
    token_fixture::{Exchange, ISSUER, JOB_A, Request, proof, selector, set_grant_status},
};

const DEVICE: &str = "urn:ietf:params:oauth:grant-type:device_code";
const IMPERSONATION: &str = "urn:skyoauth:params:oauth:grant-type:impersonation";

/// `dependency_revisions` of the policy revision of the token with `claims`.
async fn evidence(exchange: &Exchange, claims: &Value) -> Value {
    sqlx::query_scalar("SELECT dependency_revisions FROM policy_revision WHERE id = $1")
        .bind(claims["skyoauth_policy_revision"].as_str().unwrap())
        .fetch_one(&exchange.pool)
        .await
        .unwrap()
}

/// The revision `evidence` records of the grant.
fn grant_revision(evidence: &Value, side: Side) -> i64 {
    let grant = selector(side, "grt_direct");
    let entry = evidence.as_array().unwrap().iter();
    let mut grants = entry.filter(|entry| entry["id"] == grant.as_str());
    let entry = grants.next().expect("the grant");
    assert!(grants.next().is_none());
    assert_eq!(entry["role"], "grant", "{entry}");
    assert_eq!(entry["kind"], "service_grant", "{entry}");
    entry["revision"].as_i64().unwrap()
}

/// `grt_imp` of `side`: impersonation of `svc_1` by `wld_a`, disabled and
/// requiring reapproval, the only state the registry stores one in.
async fn create_dormant_grant(exchange: &Exchange, side: Side) {
    registry::test_support::create_service_grant(
        &exchange.pool,
        &NewServiceGrant {
            id: selector(side, "grt_imp"),
            tenant_id: side.tenant.into(),
            name: "grt-imp".into(),
            actor_principal_id: side.id("wld_a"),
            target_service_id: Some(side.id("svc_1")),
            mode: GrantMode::Impersonation,
            scopes: vec!["read".into()],
            default_scopes: Some(vec!["read".into()]),
            resource_constraints: Default::default(),
            max_ttl: 300,
            valid_until: None,
            status: Status::Disabled,
            activation_state: ActivationState::RequiresReapproval,
            allowed_binding_ids: vec![side.id("bnd_a")],
            resource_server_ids: vec![side.id("rs_1")],
        },
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn a38_neg_metadata_advertises_no_device_grant_or_impersonation() {
    let exchange = Exchange::start().await;
    let reply = exchange
        .get("/.well-known/oauth-authorization-server")
        .await;
    assert_eq!(reply.status, 200, "{}", reply.body);
    // The whole document, so that nothing else is in it.
    assert_eq!(
        reply.body,
        json!({
            "issuer": ISSUER,
            "token_endpoint": format!("{ISSUER}/oauth/token"),
            "jwks_uri": format!("{ISSUER}/.well-known/jwks.json"),
            "grant_types_supported": [
                "urn:ietf:params:oauth:grant-type:token-exchange",
                "urn:skyoauth:params:oauth:grant-type:service-delegation",
            ],
            "response_types_supported": [],
            "token_endpoint_auth_methods_supported": ["none"],
            "skyoauth_token_profiles_supported": ["wif"],
            "skyoauth_profile_versions_supported": [1],
        })
    );
    exchange.finish().await;
}

#[tokio::test]
async fn a38_neg_device_and_impersonation_requests_issue_nothing() {
    let exchange = Exchange::start().await;
    let request = Request::direct(&proof(JOB_A), A, "grt_direct");
    for grant_type in [DEVICE, IMPERSONATION] {
        let reply = exchange
            .post(&request.clone().with("grant_type", grant_type))
            .await;
        reply.assert_refused("unsupported_grant_type", grant_type);
    }
    // Both served grant types, naming an impersonation grant as stored.
    create_dormant_grant(&exchange, A).await;
    let proof = proof(JOB_A);
    for (case, request) in [
        ("direct", Request::direct(&proof, A, "grt_imp")),
        ("delegation", Request::delegation(&proof, A, "grt_imp")),
    ] {
        let reply = exchange.post(&request).await;
        reply.assert_refused("invalid_grant", case);
    }
    assert_eq!(exchange.issued().await, 0);
    exchange.post(&request).await.claims("the control");
    exchange.finish().await;
}

#[tokio::test]
async fn a38_neg_a_reenable_records_new_evidence_and_keeps_the_old() {
    let exchange = Exchange::start().await;
    let request = Request::direct(&proof(JOB_A), A, "grt_direct");
    let id = selector(A, "grt_direct");
    let stored = registry::get_service_grant(&exchange.pool, A.tenant, &id)
        .await
        .unwrap()
        .revision;
    let before = exchange.post(&request).await.claims("before");
    let old = evidence(&exchange, &before).await;
    assert_eq!(grant_revision(&old, A), stored);

    set_grant_status(&exchange.pool, A, "grt_direct", Status::Disabled).await;
    let reply = exchange.post(&request).await;
    reply.assert_refused("invalid_grant", "disabled");
    let enabled = set_grant_status(&exchange.pool, A, "grt_direct", Status::Enabled).await;
    assert_eq!(enabled, stored + 2);

    let after = exchange.post(&request).await.claims("after");
    let new = evidence(&exchange, &after).await;
    assert_eq!(grant_revision(&new, A), enabled);
    assert_eq!(evidence(&exchange, &before).await, old);
    exchange.finish().await;
}
