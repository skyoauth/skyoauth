//! A26, stage M2 "exchange": scope omitted with and without defaults, empty
//! and excessive scopes, at `POST /oauth/token` of the built server
//! (`token_fixture`). An omitted scope issues the grant's explicit defaults;
//! a refused one gives `invalid_scope` and no token, never a trimmed set or
//! the ceiling; a `resource` parameter and an audience outside the grant or
//! the tenant give `invalid_target`, and another requested token type
//! `invalid_request`, in ERR-024's order (public-api API-015,
//! identity-registry IR-063). The target service and the resource server
//! each refuse a scope on their own, and a disabled grant or assignment
//! issues nothing.

use skyoauth_service::persistence::registry::{
    self, AudienceTenantAssignmentChanges, ResourceServerChanges, ServiceGrantChanges,
    ServiceIdentityChanges, Status,
};

use super::{
    selection_fixture::{A, DIRECTIONS, Side},
    token_fixture::{
        ACCESS_TOKEN, Exchange, JOB_A, JOB_B, Request, audience, create_grant, proof, selector,
    },
};

fn direct(side: Side, grant: &str) -> Request {
    Request::direct(&proof(JOB_A), side, grant)
}

fn delegation(side: Side) -> Request {
    Request::delegation(&proof(JOB_A), side, "grt_svc1")
}

/// Sets the scopes `side`'s assignment of `rs_1` allows, and its status.
async fn assignment(exchange: &Exchange, side: Side, scopes: &[&str], status: Status) {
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
            allowed_scopes: strings(scopes),
            constraint_versions: current.constraint_versions,
            status,
        },
    )
    .await
    .unwrap();
}

/// Sets the most scopes `side`'s service `svc_1` may hold.
async fn service_scopes(exchange: &Exchange, side: Side, scopes: &[&str]) {
    let (pool, id) = (&exchange.pool, side.id("svc_1"));
    let current = registry::get_service_identity(pool, side.tenant, &id)
        .await
        .unwrap();
    registry::test_support::update_service_identity(
        pool,
        side.tenant,
        &id,
        current.revision,
        &ServiceIdentityChanges {
            name: current.name,
            max_scopes: strings(scopes),
            max_resource_constraints: current.max_resource_constraints,
            status: current.status,
        },
    )
    .await
    .unwrap();
}

/// Sets the scopes `side`'s resource server `rs_1` defines.
async fn server_scopes(exchange: &Exchange, side: Side, scopes: &[&str]) {
    let (pool, id) = (&exchange.pool, side.id("rs_1"));
    let current = registry::get_resource_server(pool, &id).await.unwrap();
    registry::test_support::update_resource_server(
        pool,
        &id,
        current.revision,
        &ResourceServerChanges {
            name: current.name,
            allowed_profiles: current.allowed_profiles,
            scopes: strings(scopes),
            constraint_versions: current.constraint_versions,
            status: current.status,
        },
    )
    .await
    .unwrap();
}

async fn disable_grant(exchange: &Exchange, side: Side, grant: &str) {
    let (pool, id) = (&exchange.pool, selector(side, grant));
    let current = registry::get_service_grant(pool, side.tenant, &id)
        .await
        .unwrap();
    registry::test_support::update_service_grant(
        pool,
        side.tenant,
        &id,
        current.revision,
        &ServiceGrantChanges {
            name: current.name,
            scopes: current.scopes,
            default_scopes: current.default_scopes,
            resource_constraints: current.resource_constraints,
            max_ttl: current.max_ttl,
            valid_until: current.valid_until,
            status: Status::Disabled,
            activation_state: current.activation_state,
        },
    )
    .await
    .unwrap();
}

fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| value.to_string()).collect()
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
    // A grant defaulting to both: issued whole while the ceiling holds both.
    create_grant(
        &exchange.pool,
        A,
        "grt_both",
        ("wld_a", None),
        &["bnd_a"],
        (&["read", "write"], Some(&["read", "write"])),
    )
    .await;
    let reply = exchange.post(&direct(A, "grt_both")).await;
    assert_eq!(reply.claims("both defaults")["scope"], "read write");

    // A ceiling narrowed below the stored defaults: omission is refused,
    // not answered with what remains; what remains issues when asked for.
    assignment(&exchange, A, &["write"], Status::Enabled).await;
    for (case, request) in [
        ("direct", direct(A, "grt_direct")),
        ("delegation", delegation(A)),
        ("one default of two left", direct(A, "grt_both")),
    ] {
        let reply = exchange.post(&request).await;
        reply.assert_refused("invalid_scope", case);
    }
    assert_eq!(exchange.issued().await, 1);
    let reply = exchange
        .post(&direct(A, "grt_both").with("scope", "write"))
        .await;
    assert_eq!(
        reply.claims("the default left, asked for")["scope"],
        "write"
    );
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

#[tokio::test]
async fn a26_neg_the_target_service_and_the_server_each_refuse_on_their_own() {
    let exchange = Exchange::start().await;
    // The grant and the assignment still allow read and write throughout.
    // First the target service, which bounds the delegation alone, loses
    // read: the omitted default is refused.
    service_scopes(&exchange, A, &["write"]).await;
    for (case, request) in [
        ("omitted", delegation(A)),
        ("explicit", delegation(A).with("scope", "read")),
    ] {
        let reply = exchange.post(&request).await;
        reply.assert_refused("invalid_scope", case);
    }
    assert_eq!(exchange.issued().await, 0);
    for (case, request) in [
        ("inside the service", delegation(A).with("scope", "write")),
        ("no target", direct(A, "grt_direct")),
    ] {
        exchange.post(&request).await.claims(case);
    }

    // Then the resource server stops defining write.
    service_scopes(&exchange, A, &["read", "write"]).await;
    server_scopes(&exchange, A, &["read", "admin"]).await;
    for (case, request) in [
        ("direct", direct(A, "grt_direct").with("scope", "write")),
        ("delegation", delegation(A).with("scope", "read write")),
    ] {
        let reply = exchange.post(&request).await;
        reply.assert_refused("invalid_scope", case);
    }
    assert_eq!(exchange.issued().await, 2);
    let claims = exchange.post(&delegation(A)).await.claims("still defined");
    assert_eq!(claims["scope"], "read");
    exchange.finish().await;
}

#[tokio::test]
async fn a26_neg_an_earlier_error_answers_before_the_scope() {
    let exchange = Exchange::start().await;
    let (side, other) = DIRECTIONS[0];
    // `admin` alone is invalid_scope; each addition has an earlier error.
    let bad = || direct(side, "grt_direct").with("scope", "admin");
    let outside = || audience(side, "rs_2");
    let stranger = || Request::direct(&proof(JOB_B), side, "grt_direct");
    for (case, request, code) in [
        ("the scope alone", bad(), "invalid_scope"),
        (
            "an unknown parameter",
            bad().with("skyoauth_unknown", "1"),
            "invalid_request",
        ),
        (
            "an unknown parameter and the other tenant's grant",
            bad()
                .with("skyoauth_unknown", "1")
                .with("skyoauth_grant_id", selector(other, "grt_direct")),
            "invalid_request",
        ),
        (
            "an unknown parameter and an audience outside the grant",
            bad()
                .with("skyoauth_unknown", "1")
                .with("audience", outside()),
            "invalid_request",
        ),
        (
            "the other tenant's grant",
            bad().with("skyoauth_grant_id", selector(other, "grt_direct")),
            "invalid_grant",
        ),
        (
            "an audience outside the grant",
            bad().with("audience", outside()),
            "invalid_target",
        ),
        (
            "another actor's proof and that audience",
            stranger().with("audience", outside()),
            "invalid_grant",
        ),
    ] {
        exchange.post(&request).await.assert_refused(code, case);
    }
    assert_eq!(exchange.issued().await, 0);
    exchange.finish().await;
}

#[tokio::test]
async fn a26_neg_a_disabled_grant_or_assignment_issues_nothing() {
    let exchange = Exchange::start().await;
    disable_grant(&exchange, A, "grt_direct").await;
    let reply = exchange.post(&direct(A, "grt_direct")).await;
    reply.assert_refused("invalid_grant", "a disabled grant");
    exchange.post(&delegation(A)).await.claims("another grant");
    // A disabled assignment assigns the audience to no one (API-015).
    assignment(&exchange, A, &["read", "write"], Status::Disabled).await;
    let reply = exchange.post(&delegation(A)).await;
    reply.assert_refused("invalid_target", "a disabled assignment");
    assert_eq!(exchange.issued().await, 1);
    exchange.finish().await;
}
