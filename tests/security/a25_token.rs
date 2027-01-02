//! A25, stage M2 "exchange": multiple same-audience grants, at `POST
//! /oauth/token` of the built server (`token_fixture`). The grant named by
//! the request chooses the actor and target, after the proof is verified at
//! the selected source; a mode override, a wrong or crossed tenant, a grant
//! name and a subject or target override are denied on the wire
//! (public-api API-010 to API-015).

use serde_json::Value;

use super::{
    selection_fixture::{DIRECTIONS, Side},
    token_fixture::{
        Exchange, JOB_A, JOB_B, KEY, Record, Request, audience, proof, proof_by, selector,
    },
};

/// A grant of the fixture: ID base, actor's proof subject, actor, binding
/// and target.
type Grant = (
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    Option<&'static str>,
);

const GRANTS: [Grant; 4] = [
    ("grt_direct", JOB_A, "wld_a", "bnd_a", None),
    ("grt_svc1", JOB_A, "wld_a", "bnd_a", Some("svc_1")),
    ("grt_svc2", JOB_A, "wld_a", "bnd_a", Some("svc_2")),
    ("grt_b_svc1", JOB_B, "wld_b", "bnd_b", Some("svc_1")),
];

/// The request of `grant` of `side` in its own mode, with a proof of `sub`.
fn request(side: Side, grant: &str, sub: &str, delegation: bool) -> Request {
    if delegation {
        Request::delegation(&proof(sub), side, grant)
    } else {
        Request::direct(&proof(sub), side, grant)
    }
}

#[tokio::test]
async fn a25_pos_each_grant_id_issues_for_its_own_actor_and_target() {
    let exchange = Exchange::start().await;
    for (side, _) in DIRECTIONS {
        for (grant, sub, actor, binding, target) in GRANTS {
            let case = selector(side, grant);
            let reply = exchange
                .post(&request(side, grant, sub, target.is_some()))
                .await;
            let claims = reply.claims(&case);
            let subject = side.id(target.unwrap_or(actor));
            assert_eq!(claims["sub"], subject, "{case}");
            assert_eq!(claims["skyoauth_tenant"], side.tenant, "{case}");
            assert_eq!(claims["aud"], audience(side, "rs_1"), "{case}");
            let act = claims.get("act").map(|act| &act["sub"]);
            let expected = target.map(|_| Value::from(side.id(actor)));
            assert_eq!(act, expected.as_ref(), "{case}");
            assert_eq!(
                exchange.record(&claims).await,
                Record {
                    tenant_id: side.tenant.into(),
                    grant_id: selector(side, grant),
                    mode: if target.is_some() {
                        "delegation"
                    } else {
                        "direct"
                    }
                    .into(),
                    sub: subject,
                    act_sub: target.map(|_| side.id(actor)),
                    audience: audience(side, "rs_1"),
                    selected_binding_id: side.id(binding),
                    revision_grant_id: selector(side, grant),
                    effective_scopes: vec!["read".into()],
                },
                "{case}"
            );
        }
    }
    assert_eq!(exchange.issued().await, 8);
    exchange.finish().await;
}

#[tokio::test]
async fn a25_neg_selectors_that_cross_the_grant_are_invalid_grant() {
    let exchange = Exchange::start().await;
    let mut refusals = Vec::new();
    for (side, other) in DIRECTIONS {
        let mut cases = Vec::new();
        for (grant, sub, _, _, target) in GRANTS {
            let delegation = target.is_some();
            // The other mode, with that mode's own parameters.
            cases.push((
                format!("mode override of {grant}"),
                request(side, grant, sub, !delegation),
            ));
            // The grant, the source, or both, of the other tenant.
            let own = request(side, grant, sub, delegation);
            cases.push((
                format!("{grant} of the other tenant"),
                own.clone()
                    .with("skyoauth_grant_id", selector(other, grant)),
            ));
            cases.push((
                format!("{grant} through the other tenant's source"),
                own.clone()
                    .with("skyoauth_trust_source", selector(other, "src")),
            ));
            cases.push((
                format!("{grant} by name"),
                own.with("skyoauth_grant_id", grant.replace('_', "-")),
            ));
        }
        // The proof of the actor that is not the grant's.
        cases.push((
            "wld_b's proof for wld_a's grant".into(),
            request(side, "grt_direct", JOB_B, false),
        ));
        cases.push((
            "wld_a's proof for wld_b's grant".into(),
            request(side, "grt_b_svc1", JOB_A, true),
        ));
        // Selection is no substitute for the proof: the enrolled `kid` under
        // another key, for a grant the request names correctly.
        cases.push((
            "a proof the selected source does not verify".into(),
            Request::direct(&proof_by((9, KEY.1), JOB_A), side, "grt_direct"),
        ));
        for (case, request) in cases {
            let case = format!("{}: {case}", side.tenant);
            let reply = exchange.post(&request).await;
            reply.assert_refused("invalid_grant", &case);
            refusals.push((case, reply.body));
        }
    }
    // One error, whatever the cause.
    for (case, body) in &refusals {
        assert_eq!(body, &refusals[0].1, "{case}");
    }
    assert_eq!(exchange.issued().await, 0);
    exchange.finish().await;
}

#[tokio::test]
async fn a25_neg_subject_target_and_mode_overrides_are_refused() {
    let exchange = Exchange::start().await;
    let (side, other) = DIRECTIONS[0];
    // A request that issues, so each refusal is the added parameter's.
    let good = || request(side, "grt_svc1", JOB_A, true);
    for (name, value) in [
        ("sub", side.id("svc_2")),
        ("subject", side.id("svc_2")),
        ("act", side.id("wld_b")),
        ("skyoauth_target_service_id", side.id("svc_2")),
        ("skyoauth_actor_id", side.id("wld_b")),
        ("skyoauth_tenant", other.tenant.into()),
        ("skyoauth_mode", "direct".into()),
        // The other profile's proof parameter beside its own.
        ("subject_token", proof(JOB_A)),
    ] {
        let reply = exchange.post(&good().with(name, value)).await;
        reply.assert_refused("invalid_request", name);
    }
    assert_eq!(exchange.issued().await, 0);
    exchange.post(&good()).await.claims("the control");
    exchange.finish().await;
}
