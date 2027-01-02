//! A26, stage M2 "exchange": scope omitted with and without defaults, empty
//! and excessive scopes, at `POST /oauth/token` of the built server
//! (`token_fixture`). An omitted scope issues the grant's explicit defaults;
//! a refused one gives `invalid_scope` and no token, never a trimmed set or
//! the ceiling; a `resource` parameter and an audience outside the grant or
//! the tenant give `invalid_target`, and another requested token type
//! `invalid_request` (public-api API-015, identity-registry IR-063).

use skyoauth_service::persistence::registry::{self, AudienceTenantAssignmentChanges};

use super::{
    selection_fixture::{A, DIRECTIONS, Side},
    token_fixture::{ACCESS_TOKEN, Exchange, JOB_A, Request, audience, proof},
};

fn direct(side: Side, grant: &str) -> Request {
    Request::direct(&proof(JOB_A), side, grant)
}

fn delegation(side: Side) -> Request {
    Request::delegation(&proof(JOB_A), side, "grt_svc1")
}

/// Sets the scopes `side`'s assignment of `rs_1` allows.
async fn allow(exchange: &Exchange, side: Side, scopes: &[&str]) {
    let id = side.id("ata_rs_1");
    let current = registry::get_audience_tenant_assignment(&exchange.pool, &id)
        .await
        .unwrap();
    registry::test_support::update_audience_tenant_assignment(
        &exchange.pool,
        &id,
        current.revision,
        &AudienceTenantAssignmentChanges {
            allowed_profiles: current.allowed_profiles,
            allowed_scopes: scopes.iter().map(|scope| scope.to_string()).collect(),
            constraint_versions: current.constraint_versions,
            status: current.status,
        },
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn a26_pos_omitted_scope_issues_the_grants_explicit_defaults() {
    let exchange = Exchange::start().await;
    for (side, _) in DIRECTIONS {
        // The ceilings and the grant allow read and write; the default is
        // read alone, and a request inside the ceiling is issued as asked.
        for (case, request, scopes) in [
            ("direct, omitted", direct(side, "grt_direct"), &["read"][..]),
            ("delegation, omitted", delegation(side), &["read"]),
            (
                "direct, explicit",
                direct(side, "grt_direct").with("scope", "write read"),
                &["read", "write"],
            ),
            (
                "no defaults, explicit",
                direct(side, "grt_nodef").with("scope", "write"),
                &["write"],
            ),
            (
                "the access token type by name",
                direct(side, "grt_direct").with("requested_token_type", ACCESS_TOKEN),
                &["read"],
            ),
        ] {
            let case = format!("{}: {case}", side.tenant);
            let reply = exchange.post(&request).await;
            let claims = reply.claims(&case);
            assert_eq!(claims["scope"], scopes.join(" "), "{case}");
            let record = exchange.record(&claims).await;
            assert_eq!(record.effective_scopes, scopes, "{case}");
        }
    }
    exchange.finish().await;
}

#[tokio::test]
async fn a26_neg_refused_scopes_are_invalid_scope_and_issue_nothing() {
    let exchange = Exchange::start().await;
    for (side, _) in DIRECTIONS {
        for (case, request) in [
            ("omitted with no defaults", direct(side, "grt_nodef")),
            ("empty", direct(side, "grt_direct").with("scope", "")),
            // The resource server defines admin; no ceiling allows it.
            (
                "outside the ceiling",
                direct(side, "grt_direct").with("scope", "admin"),
            ),
            (
                "partly outside, not trimmed",
                direct(side, "grt_direct").with("scope", "read admin"),
            ),
            (
                "undefined",
                direct(side, "grt_direct").with("scope", "deploy"),
            ),
            (
                "delegation, outside",
                delegation(side).with("scope", "read admin"),
            ),
            ("delegation, empty", delegation(side).with("scope", "")),
        ] {
            let case = format!("{}: {case}", side.tenant);
            let reply = exchange.post(&request).await;
            reply.assert_refused("invalid_scope", &case);
        }
    }
    // A ceiling narrowed below the stored defaults: omission is refused,
    // not answered with what remains; what remains issues when asked for.
    allow(&exchange, A, &["write"]).await;
    for (case, request) in [
        ("direct", direct(A, "grt_direct")),
        ("delegation", delegation(A)),
    ] {
        let reply = exchange.post(&request).await;
        reply.assert_refused("invalid_scope", case);
    }
    assert_eq!(exchange.issued().await, 0);
    let control = direct(A, "grt_direct").with("scope", "write");
    exchange
        .post(&control)
        .await
        .claims("inside the narrowed ceiling");
    exchange.finish().await;
}

#[tokio::test]
async fn a26_neg_resource_audience_and_token_type_are_refused() {
    let exchange = Exchange::start().await;
    let (side, other) = DIRECTIONS[0];
    let mut targets = Vec::new();
    for (request, mode) in [
        (direct(side, "grt_direct"), "direct"),
        (delegation(side), "delegation"),
    ] {
        for (case, name, value) in [
            ("resource", "resource", audience(side, "rs_1")),
            ("empty resource", "resource", String::new()),
            (
                "assigned, not in the grant",
                "audience",
                audience(side, "rs_2"),
            ),
            ("not assigned", "audience", audience(side, "rs_3")),
            ("another tenant's", "audience", audience(other, "rs_1")),
            ("unknown", "audience", "https://unknown.example".into()),
        ] {
            let case = format!("{mode}: {case}");
            let reply = exchange.post(&request.clone().with(name, value)).await;
            reply.assert_refused("invalid_target", &case);
            if name == "audience" {
                targets.push((case, reply.body));
            }
        }
        for value in [
            "urn:ietf:params:oauth:token-type:refresh_token",
            "urn:ietf:params:oauth:token-type:jwt",
            "",
        ] {
            let case = format!("{mode}: requested_token_type {value:?}");
            let request = request.clone().with("requested_token_type", value);
            let reply = exchange.post(&request).await;
            reply.assert_refused("invalid_request", &case);
        }
        assert_eq!(exchange.issued().await, i64::from(mode == "delegation"));
        exchange.post(&request).await.claims(mode);
    }
    // One answer for every audience the grant does not have.
    for (case, body) in &targets {
        assert_eq!(body, &targets[0].1, "{case}");
    }
    exchange.finish().await;
}
