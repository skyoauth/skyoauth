//! A38, part of stage M2 "metadata and issuance; a re-enable does not revive
//! issuance-time dependency_revisions evidence", at `POST /oauth/token` of
//! the built server (`token_fixture`): the device grant type and an
//! impersonation grant issue nothing, and a token issued after a grant's
//! disable and re-enable records the grant's new revision, the earlier
//! evidence unchanged.
//!
//! Not covered: metadata (no route serves it yet), so neither "not
//! advertised" nor a capability gain, and the refusal of the earlier
//! evidence by a live check (none exists yet).

use serde_json::Value;
use skyoauth_service::persistence::registry::{self, ServiceGrantChanges, Status};

use super::{
    selection_fixture::{A, Side},
    token_fixture::{Exchange, JOB_A, Request, proof},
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
    let grant = side.id("grt_direct");
    let entry = evidence.as_array().unwrap().iter();
    let mut grants = entry.filter(|entry| entry["id"] == grant.as_str());
    let revision = grants.next().expect("the grant")["revision"].as_i64();
    assert!(grants.next().is_none());
    revision.unwrap()
}

async fn set_grant(exchange: &Exchange, status: Status) {
    let id = A.id("grt_direct");
    let now = registry::get_service_grant(&exchange.pool, A.tenant, &id)
        .await
        .unwrap();
    let changes = ServiceGrantChanges {
        name: now.name,
        scopes: now.scopes,
        default_scopes: now.default_scopes,
        resource_constraints: now.resource_constraints,
        max_ttl: now.max_ttl,
        valid_until: now.valid_until,
        status,
        activation_state: now.activation_state,
    };
    registry::test_support::update_service_grant(
        &exchange.pool,
        A.tenant,
        &id,
        now.revision,
        &changes,
    )
    .await
    .unwrap();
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
    assert_eq!(exchange.issued().await, 0);
    exchange.post(&request).await.claims("the control");
    exchange.finish().await;
}

#[tokio::test]
async fn a38_neg_a_reenable_records_new_evidence_and_keeps_the_old() {
    let exchange = Exchange::start().await;
    let request = Request::direct(&proof(JOB_A), A, "grt_direct");
    let before = exchange.post(&request).await.claims("before");
    let old = evidence(&exchange, &before).await;

    set_grant(&exchange, Status::Disabled).await;
    let reply = exchange.post(&request).await;
    reply.assert_refused("invalid_grant", "disabled");
    set_grant(&exchange, Status::Enabled).await;

    let after = exchange.post(&request).await.claims("after");
    let new = evidence(&exchange, &after).await;
    assert_eq!(grant_revision(&new, A), grant_revision(&old, A) + 2);
    assert_eq!(evidence(&exchange, &before).await, old);
    exchange.finish().await;
}
