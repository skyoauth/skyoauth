//! A23, part of stage M2 "full row", at `POST /oauth/token` of the built
//! server (`token_fixture`), for an `uploaded_jwks` source: a reusable proof
//! used twice gives two tokens with their own `jti`, and once its binding,
//! grant, workload or key version is disabled the same proof gets
//! `invalid_grant`.
//!
//! Not covered: a GitHub OIDC or TokenReview source, which the route does
//! not verify yet, and disabling the other records the exchange stands on
//! (the tenant, source, keyset, resource server and assignment).

use skyoauth_service::persistence::registry::{
    self, PrincipalBindingChanges, PrincipalPatch, ServiceGrantChanges, Status,
};

use super::{
    selection_fixture::{A, DIRECTIONS, Side},
    token_fixture::{Exchange, JOB_A, Request, proof, selector},
};

/// A record the exchange of `grt_direct` through `bnd_a` stands on.
#[derive(Clone, Copy, Debug)]
enum Stands {
    Binding,
    Grant,
    Workload,
    KeyVersion,
}

const RECORDS: [Stands; 4] = [
    Stands::Binding,
    Stands::Grant,
    Stands::Workload,
    Stands::KeyVersion,
];

/// Sets the status of `record` in `side`.
async fn set(exchange: &Exchange, side: Side, record: Stands, status: Status) {
    use registry::test_support as write;

    let (pool, tenant) = (&exchange.pool, side.tenant);
    match record {
        Stands::Binding => {
            let id = side.id("bnd_a");
            let now = registry::get_principal_binding(pool, tenant, &id)
                .await
                .unwrap();
            let changes = PrincipalBindingChanges {
                name: now.name,
                profile: now.profile,
                claim_match_policy: now.claim_match_policy,
                status,
            };
            write::update_principal_binding(pool, tenant, &id, now.revision, &changes)
                .await
                .unwrap();
        }
        Stands::Grant => {
            let id = selector(side, "grt_direct");
            let now = registry::get_service_grant(pool, tenant, &id)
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
            write::update_service_grant(pool, tenant, &id, now.revision, &changes)
                .await
                .unwrap();
        }
        Stands::Workload => {
            let id = side.id("wld_a");
            let now = registry::get_principal(pool, tenant, &id).await.unwrap();
            let patch = PrincipalPatch {
                name: None,
                status: Some(status),
            };
            write::update_principal(pool, tenant, &id, now.revision, &patch)
                .await
                .unwrap();
        }
        Stands::KeyVersion => {
            let id = side.id("ksv_1");
            let now = registry::get_trust_keyset_version(pool, tenant, &id)
                .await
                .unwrap();
            write::update_trust_keyset_version(pool, tenant, &id, now.revision, status)
                .await
                .unwrap();
        }
    }
}

#[tokio::test]
async fn a23_pos_a_reusable_proof_used_twice_gets_two_jtis() {
    let exchange = Exchange::start().await;
    for (side, _) in DIRECTIONS {
        let request = Request::direct(&proof(JOB_A), side, "grt_direct");
        let first = exchange.post(&request).await.claims("the first use");
        let second = exchange.post(&request).await.claims("the second use");
        assert_ne!(first["jti"], second["jti"]);
        // Each jti has its own record.
        exchange.record(&first).await;
        exchange.record(&second).await;
    }
    assert_eq!(exchange.issued().await, 4);
    exchange.finish().await;
}

#[tokio::test]
async fn a23_neg_a_repeat_after_revocation_is_invalid_grant() {
    let exchange = Exchange::start().await;
    let request = Request::direct(&proof(JOB_A), A, "grt_direct");
    exchange.post(&request).await.claims("before");
    for (done, record) in (1..).zip(RECORDS) {
        set(&exchange, A, record, Status::Disabled).await;
        let case = format!("{record:?} disabled");
        let reply = exchange.post(&request).await;
        reply.assert_refused("invalid_grant", &case);
        assert_eq!(exchange.issued().await, done, "{case}");
        // Restored, the same proof issues again: the refusal was the
        // record's.
        set(&exchange, A, record, Status::Enabled).await;
        exchange.post(&request).await.claims(&case);
    }
    exchange.finish().await;
}
