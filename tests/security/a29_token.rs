//! A29, stage M2 "exchange": two tenants whose sources share an issuer,
//! audience, key and names, at `POST /oauth/token` of the built server
//! (`token_fixture`). One proof exchanges in either tenant, by that tenant's
//! IDs; a proof at one tenant's source with the other tenant's grant issues
//! nothing.

use super::{
    selection_fixture::DIRECTIONS,
    token_fixture::{Exchange, JOB_A, Request, audience, proof, selector},
};

#[tokio::test]
async fn a29_pos_one_proof_issues_in_each_tenant_by_its_own_ids() {
    let exchange = Exchange::start().await;
    let proof = proof(JOB_A);
    for (side, _) in DIRECTIONS {
        let request = Request::direct(&proof, side, "grt_direct");
        let claims = exchange.post(&request).await.claims(side.tenant);
        assert_eq!(claims["skyoauth_tenant"], side.tenant);
        assert_eq!(claims["sub"], side.id("wld_a"));
        let record = exchange.record(&claims).await;
        assert_eq!(record.tenant_id, side.tenant);
        assert_eq!(record.selected_binding_id, side.id("bnd_a"));
    }
    exchange.finish().await;
}

#[tokio::test]
async fn a29_neg_one_tenants_source_with_the_others_grant_issues_nothing() {
    let exchange = Exchange::start().await;
    let proof = proof(JOB_A);
    for (side, other) in DIRECTIONS {
        for (grant, delegation) in [("grt_direct", false), ("grt_svc1", true)] {
            // The proof fits both tenants' sources and bindings, so only
            // the crossing is wrong.
            let own = if delegation {
                Request::delegation(&proof, side, grant)
            } else {
                Request::direct(&proof, side, grant)
            };
            let crossed = own
                .clone()
                .with("skyoauth_grant_id", selector(other, grant));
            for (case, request) in [
                ("the other's grant", crossed.clone()),
                (
                    "the other's grant and audience",
                    crossed.with("audience", audience(other, "rs_1")),
                ),
                (
                    "the other's source",
                    own.clone()
                        .with("skyoauth_trust_source", selector(other, "src")),
                ),
            ] {
                let case = format!("{} {grant}: {case}", side.tenant);
                let reply = exchange.post(&request).await;
                reply.assert_refused("invalid_grant", &case);
            }
        }
    }
    assert_eq!(exchange.issued().await, 0);
    for (side, _) in DIRECTIONS {
        let request = Request::direct(&proof, side, "grt_direct");
        exchange.post(&request).await.claims("the control");
    }
    exchange.finish().await;
}
