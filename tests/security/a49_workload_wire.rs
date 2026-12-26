//! A49, the wire half of the cross-tenant probe for the workload write
//! routes of a tenant's path (S10a-7, S10a-8 and S10a-9 of
//! `docs/proposals/workload-admin-routes.md`, served by the admin router,
//! `skyoauth_service::admin_http::admin_router`): the principals, the
//! service identities and their audiences, the principal bindings, and the
//! service grants with their binding and audience sets (tasks §8; T10.2;
//! identity-registry IR-020 to IR-024). Expected: each tenant's
//! `trust_admin` applies its writes on its own path, and another tenant's
//! path, object or reference answers exactly as a tenant, object or
//! reference that does not exist, writing nothing.
//!
//! **A49 partial: these tests are no claim, and A49's M1a stage stays
//! `planned`, with no stamp.** They are registered on that planned stage,
//! beside [`super::a49_wire`]'s, so the reporter lists their results as not
//! counted. The stage's export and reapply half (T10.5, T14.8) is not built
//! and stays open. The body references are probed in
//! [`super::a49_workload_refs`], and the instance routes and the one 401 of
//! every route here and there in [`super::a49_workload_instance`]; all
//! three modules share this module's stage and request builder.
//!
//! **What they prove, and what they do not**, as [`super::a49_wire`] says:
//! they drive the router with `tower::ServiceExt::oneshot` and an
//! already-verified peer (`admin_http::test_support::with_admin_peer`), so
//! they prove isolation by the routes' role check, their parent rule (the
//! path's tenant, and the object under it, joined to the tenant row in the
//! write's transaction, module docs of `admin_http`, "Principals and service
//! identities", "Principal bindings", "Service grants") and the library's
//! reference checks; not the mTLS leg (`a49_tls.rs` and `a22_tls.rs`).
//!
//! **The routes are taken from `ADMIN_WRITE_ROUTES`** ([`tenant_routes`]):
//! every (method, path) on a tenant's path but the ones [`super::a49_wire`]
//! probes ([`probed_by_a49_wire`]: the operation, keyset and trust source
//! routes). [`tenant_write`] panics for a route it has no request of, so a
//! new tenant route fails these tests until it is probed here.
//!
//! **The stage** ([`stage`]), one fresh database per test, on
//! [`super::a49_wire`]'s fixture (the instance, its `security_admin`
//! `adm_first`, tenants `ten_a` and `ten_b`, the `trust_admin`s and
//! `auditor`s and their operations) and its trust sources (`tsrc_a1`,
//! `tsrc_b1`, `seed_sources`), with `registry::test_support`'s unaudited
//! writers, the same rows in each tenant, their IDs naming the tenant's
//! letter `l` (`a` or `b`; the letter `z` names IDs no row holds):
//!
//! - the resource server `rsrv_l`, assigned to `ten_l` only (`asgn_l`); and
//!   `rsrv_n`, assigned to no tenant;
//! - the workload principals `wld_l_p` (the principal `PATCH`'s) and
//!   `wld_l_g` (the actor of every grant and the principal of the
//!   bindings);
//! - the service principals with their service identities `svc_l_x` (the
//!   service `PATCH`'s), `svc_l_y` (an audience added), `svc_l_z` (holding
//!   `rsrv_l`, removed) and `svc_l_t` (holding `rsrv_l`, a grant's
//!   target);
//! - the bindings of `tsrc_l1` and `wld_l_g`: `bnd_l_x` (the binding
//!   `PATCH`'s), `bnd_l_y` (disabled, the binding `DELETE`'s), `bnd_l_g`
//!   (held by every grant) and `bnd_l_h` (added and removed);
//! - the direct grants of `wld_l_g` holding `bnd_l_g`: `grt_l_x` (the grant
//!   `PATCH`'s), `grt_l_y` (disabled, the grant `DELETE`'s), `grt_l_ba`
//!   (`bnd_l_h` added), `grt_l_br` (holding it, removed), `grt_l_aa`
//!   (`rsrv_l` added) and `grt_l_ar` (holding it, removed).
//!
//! Every row is at revision 1, so each route's request names its own row
//! and no write of one route moves another's revision. The bootstrapped
//! policy has `widening_second_approver` off, so an acknowledged widening
//! write applies at once (201 or 200).
//!
//! **"The same answer"** is [`Answer`]'s equality: the status, the header
//! map and the body bytes; every refusal is also checked against the wire
//! error catalogue (`super::wire_fixture`). "Writes nothing" is the shared
//! ledger (`super::ledger`): every table, the workload tables included, and
//! the audit chain's head, as before.
//!
//! - **Positive**
//!   (`a49_pos_each_trust_admin_applies_its_workload_writes_on_its_own_path`):
//!   each tenant's `trust_admin` sends every route's request on its own
//!   path, naming its own rows: each is applied (201 for a create, 200
//!   otherwise), the object is its tenant's and, but for a delete (404
//!   after), reads back on its own path as the write answered it; the other
//!   tenant's pages read as before.
//! - **Another tenant's path is the 403 of a tenant that does not exist**
//!   (`a49_neg_a_workload_write_on_the_other_tenants_path_is_the_403_of_a_tenant_that_does_not_exist`):
//!   each tenant's `trust_admin`, every route on the other tenant's path
//!   and on unknown-tenant forms, naming the other tenant's rows, its own
//!   or missing ones, gets the answer of the same write on `ten_zzz`, the
//!   403 `forbidden`, writing nothing. The control: the other tenant's
//!   `trust_admin` sends each of those requests on its own path and it is
//!   applied.
//! - **Another tenant's object on the caller's own path is the 404 of a
//!   missing one**
//!   (`a49_neg_another_tenants_workload_object_on_own_path_is_the_404_of_a_missing_one`):
//!   on its own path, each tenant's `trust_admin` naming the other tenant's
//!   principal, service, binding or grant in the path (with the members and
//!   references of either tenant) gets the answer of the same write naming
//!   a missing one, the 404 `not_found`, writing nothing. The controls: the
//!   same requests by the rightful tenant's `trust_admin` on its path, and
//!   by each caller naming its own row, are applied.
//!
//! # Not covered here
//!
//! - The routes' own semantics (the classes, the gate and its pending
//!   operations, stale revisions, the size bound, the 400s of the request
//!   layer): the service tests (`service/tests/admin_http_principals.rs`,
//!   `admin_http_services.rs`, `admin_http_bindings.rs`,
//!   `admin_http_grants.rs`), which claim no scenario.
//! - A pending workload write's operation on the other tenant's path: the
//!   gate stays off here; [`super::a49_wire`] probes the pending trust
//!   source and keyset writes.
//! - The reads of these objects across tenants: only the read back of the
//!   positive test, on the writer's own path.
//! - The full-replace bodies of the principal, service, binding and grant
//!   `PATCH` routes: each is probed with its short disable only.
//! - The mTLS leg, export and reapply, the M2 exchange and timing: as
//!   [`super::a49_wire`] says.

use axum::http::{Method, StatusCode};
use serde_json::{Value, json};
use skyoauth_service::{
    admin_http::{
        ADMIN_WRITE_ROUTES, BINDING, BINDINGS, CHECKER_TENANT, CHECKER_TENANTS, GRANT,
        GRANT_AUDIENCE, GRANT_AUDIENCES, GRANT_BINDING, GRANT_BINDINGS, GRANTS, PRINCIPAL,
        PRINCIPALS, SERVICE, SERVICE_AUDIENCE, SERVICE_AUDIENCES, SERVICES,
    },
    persistence::{
        PgPool,
        registry::{
            self, ActivationState, BindingProfile, GrantMode, JsonObject,
            NewAudienceTenantAssignment, NewPrincipal, NewPrincipalBinding, NewResourceServer,
            NewServiceGrant, NewServiceIdentity, PrincipalKind, Profile, Status,
        },
    },
};

use super::a49_wire::{
    Fixture, TRUST_A, TRUST_B, fixture, probed_write_routes, seed_sources, short_disable,
};
use super::ledger::{assert_unchanged, ledger};
use super::wire_fixture::{Answer, assert_wire_error, key, wire_error};

// ---------------------------------------------------------------------------
// The routes

/// One write request: its method, URI and body.
pub(super) type Write = (Method, String, String);

/// Whether [`super::a49_wire`] probes `method` on `route`, the one 401
/// included (its [`probed_write_routes`]): the approve, cancel and reject
/// routes and the toggle, the keyset and keyset version routes, the trust
/// source routes and the operator routes.
pub(super) fn probed_by_a49_wire(method: &Method, route: &str) -> bool {
    probed_write_routes()
        .iter()
        .any(|(probed, path)| probed == method && *path == route)
}

/// The write routes of `ADMIN_WRITE_ROUTES` on a tenant's path that
/// [`super::a49_wire`] does not probe: every one is probed here.
pub(super) fn tenant_routes() -> Vec<(Method, &'static str)> {
    ADMIN_WRITE_ROUTES
        .iter()
        .filter(|(method, route)| {
            route.starts_with("/admin/v1/tenants/{tenant}/") && !probed_by_a49_wire(method, route)
        })
        .cloned()
        .collect()
}

/// A route that names an object of the path's tenant in its path (all but
/// the four creates).
pub(super) fn has_parent(route: &str) -> bool {
    route.matches('{').count() > 1
}

/// The status of an applied write of `route`: 201 for a create.
pub(super) fn applied_status(method: &Method, route: &str) -> StatusCode {
    if *method == Method::POST && [PRINCIPALS, SERVICES, BINDINGS, GRANTS].contains(&route) {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    }
}

// ---------------------------------------------------------------------------
// The requests

/// A tenant's letter in the stage's IDs: `a`, `b`, or `z` for IDs no row
/// holds (and `n` for the audience assigned to no tenant).
pub(super) type Letter = &'static str;

/// What a request names beside its path's tenant, besides its parent.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Field {
    /// A binding create's trust source.
    Source,
    /// A binding create's workload principal, a grant create's actor.
    Principal,
    /// A grant create's target service.
    Target,
    /// A grant create's binding, a grant's binding added or removed.
    Binding,
    /// A service's or a grant's audience (resource server), created with,
    /// added or removed.
    Audience,
}

/// Whose rows a request names: the object in its path (`parent`) and each
/// [`Field`].
#[derive(Clone, Copy, Debug)]
pub(super) struct Of {
    pub(super) parent: Letter,
    source: Letter,
    principal: Letter,
    target: Letter,
    binding: Letter,
    audience: Letter,
}

impl Of {
    /// Every row of the tenant of `letter`.
    pub(super) const fn all(letter: Letter) -> Self {
        Self {
            parent: letter,
            source: letter,
            principal: letter,
            target: letter,
            binding: letter,
            audience: letter,
        }
    }

    /// The same with the parent of `letter`.
    pub(super) const fn parent(self, letter: Letter) -> Self {
        Self {
            parent: letter,
            ..self
        }
    }

    /// The same with `field` of `letter`.
    pub(super) fn with(self, field: Field, letter: Letter) -> Self {
        let mut of = self;
        match field {
            Field::Source => of.source = letter,
            Field::Principal => of.principal = letter,
            Field::Target => of.target = letter,
            Field::Binding => of.binding = letter,
            Field::Audience => of.audience = letter,
        }
        of
    }
}

/// The fields the request of `route` names (not its parent), each a
/// reference the library checks or a member the route adds or removes.
pub(super) fn references(route: &str) -> &'static [Field] {
    match route {
        SERVICES | SERVICE_AUDIENCES | SERVICE_AUDIENCE | GRANT_AUDIENCES | GRANT_AUDIENCE => {
            &[Field::Audience]
        }
        BINDINGS => &[Field::Source, Field::Principal],
        GRANTS => &[
            Field::Principal,
            Field::Target,
            Field::Binding,
            Field::Audience,
        ],
        GRANT_BINDINGS | GRANT_BINDING => &[Field::Binding],
        _ => &[],
    }
}

/// The tenant of `letter`.
pub(super) fn tenant(letter: Letter) -> &'static str {
    match letter {
        "a" => "ten_a",
        "b" => "ten_b",
        other => panic!("no tenant {other}"),
    }
}

/// The one request of the tenant write route `(method, route)` on
/// `path`'s path, naming the rows of [`Of`]: a create named `a49-<tag>` (a
/// workload principal; a service of the audience; a binding of the source
/// and principal, acknowledged; a delegation grant of the actor to the
/// target, holding the binding and the audience, acknowledged), the short
/// disable of `wld_p_p`, `svc_p_x`, `bnd_p_x` and `grt_p_x`, the delete
/// of the disabled `bnd_p_y` and `grt_p_y` (acknowledged), the audience
/// added to `svc_p_y` and `grt_p_aa` (the grant's acknowledged) and removed
/// from `svc_p_z` and `grt_p_ar`, and `bnd_b_h` added to `grt_p_ba`
/// (acknowledged) and removed from `grt_p_br`; each at revision 1. Panics
/// for a route it does not know: a new tenant write route needs a request
/// here.
pub(super) fn tenant_write(
    method: &Method,
    route: &'static str,
    path: &str,
    of: Of,
    tag: &str,
) -> Write {
    let p = of.parent;
    let name = format!("a49-{tag}");
    let audience = format!("rsrv_{}", of.audience);
    let fill = |pairs: &[(&str, String)]| {
        pairs.iter().fold(
            route.replace("{tenant}", path),
            |uri, (parameter, value)| uri.replace(parameter, value),
        )
    };
    let acknowledged = json!({"expected_revision": 1, "acknowledge_widening": true});
    let (uri, body) = match (method.as_str(), route) {
        ("POST", PRINCIPALS) => (fill(&[]), json!({"name": name, "status": "enabled"})),
        ("PATCH", PRINCIPAL) => (fill(&[("{principal}", format!("wld_{p}_p"))]), short()),
        ("POST", SERVICES) => (
            fill(&[]),
            json!({
                "name": name, "max_scopes": ["read"], "max_resource_constraints": {},
                "resource_server_ids": [audience], "status": "enabled",
            }),
        ),
        ("PATCH", SERVICE) => (fill(&[("{service}", format!("svc_{p}_x"))]), short()),
        ("POST", SERVICE_AUDIENCES) => (
            fill(&[("{service}", format!("svc_{p}_y"))]),
            json!({"resource_server_id": audience, "expected_revision": 1}),
        ),
        ("DELETE", SERVICE_AUDIENCE) => (
            fill(&[("{service}", format!("svc_{p}_z")), ("{rs}", audience)]),
            json!({"expected_revision": 1}),
        ),
        ("POST", BINDINGS) => (
            fill(&[]),
            json!({
                "name": name, "trust_source_id": format!("tsrc_{}1", of.source),
                "profile": "generic_production", "claim_match_policy": {"sub": name},
                "workload_principal_id": format!("wld_{}_g", of.principal),
                "status": "enabled", "acknowledge_widening": true,
            }),
        ),
        ("PATCH", BINDING) => (fill(&[("{binding}", format!("bnd_{p}_x"))]), short()),
        ("DELETE", BINDING) => (fill(&[("{binding}", format!("bnd_{p}_y"))]), acknowledged),
        ("POST", GRANTS) => (
            fill(&[]),
            json!({
                "name": name, "actor_principal_id": format!("wld_{}_g", of.principal),
                "target_service_id": format!("svc_{}_t", of.target), "mode": "delegation",
                "scopes": ["read"], "default_scopes": ["read"], "resource_constraints": {},
                "max_ttl": 300, "valid_until": null, "status": "enabled",
                "activation_state": "not_required",
                "allowed_binding_ids": [format!("bnd_{}_g", of.binding)],
                "resource_server_ids": [audience], "acknowledge_widening": true,
            }),
        ),
        ("PATCH", GRANT) => (fill(&[("{grant}", format!("grt_{p}_x"))]), short()),
        ("DELETE", GRANT) => (fill(&[("{grant}", format!("grt_{p}_y"))]), acknowledged),
        ("POST", GRANT_BINDINGS) => (
            fill(&[("{grant}", format!("grt_{p}_ba"))]),
            json!({
                "binding_id": format!("bnd_{}_h", of.binding), "expected_revision": 1,
                "acknowledge_widening": true,
            }),
        ),
        ("DELETE", GRANT_BINDING) => (
            fill(&[
                ("{grant}", format!("grt_{p}_br")),
                ("{binding}", format!("bnd_{}_h", of.binding)),
            ]),
            json!({"expected_revision": 1}),
        ),
        ("POST", GRANT_AUDIENCES) => (
            fill(&[("{grant}", format!("grt_{p}_aa"))]),
            json!({
                "resource_server_id": audience, "expected_revision": 1,
                "acknowledge_widening": true,
            }),
        ),
        ("DELETE", GRANT_AUDIENCE) => (
            fill(&[("{grant}", format!("grt_{p}_ar")), ("{rs}", audience)]),
            json!({"expected_revision": 1}),
        ),
        _ => panic!("no request for the tenant write route {method} {route}: probe it here"),
    };
    assert!(!uri.contains('{'), "{method} {uri}: a parameter left");
    (method.clone(), uri, body.to_string())
}

/// The short disable at revision 1, as JSON.
fn short() -> Value {
    serde_json::from_str(&short_disable(1)).unwrap()
}

/// `object` holds what the applied `write` of `route` asked for, so that an
/// unchanged row does not pass: its revision is the request's next (1 for a
/// create); a set route's added member is in the set and its removed one is
/// not; else every member of the request that the object has is as asked.
/// Not for a delete of a whole row, which its 404 after shows.
pub(super) fn assert_requested(route: &str, write: &Write, object: &Value) {
    let (method, uri, body) = write;
    let what = format!("{method} {uri} {body}: {object}");
    let body: Value = serde_json::from_str(body).unwrap();
    let revision = body["expected_revision"]
        .as_u64()
        .map_or(1, |held| held + 1);
    assert_eq!(object["revision"], revision, "{what}");
    let set = match route {
        SERVICE_AUDIENCES | SERVICE_AUDIENCE | GRANT_AUDIENCES | GRANT_AUDIENCE => {
            Some(("resource_server_ids", "resource_server_id"))
        }
        GRANT_BINDINGS | GRANT_BINDING => Some(("allowed_binding_ids", "binding_id")),
        CHECKER_TENANTS | CHECKER_TENANT => Some(("allowed_tenant_ids", "tenant_id")),
        _ => None,
    };
    if let Some((set, member)) = set {
        let held = object[set].as_array().expect("a set");
        if *method == Method::POST {
            assert!(held.contains(&body[member]), "{what}: not added");
        } else {
            let removed = json!(uri.rsplit_once('/').unwrap().1);
            assert!(!held.contains(&removed), "{what}: not removed");
        }
        return;
    }
    let mut compared = 0;
    for (member, asked) in body.as_object().expect("an object") {
        if let Some(held) = object.get(member).filter(|_| member != "expected_revision") {
            assert_eq!(held, asked, "{what}: {member}");
            compared += 1;
        }
    }
    assert!(compared > 0, "{what}: nothing compared");
}

/// The single read of the object `object` an applied write of `route` at
/// `uri` answered: the object's own path (a create's path and its ID, an
/// audience or binding set's object, or the path written).
pub(super) fn read_uri(route: &str, uri: &str, object: &Value) -> String {
    let id = object["id"].as_str().expect("an object ID");
    let up = |levels: usize| {
        let mut uri = uri;
        for _ in 0..levels {
            uri = uri.rsplit_once('/').expect("a parent path").0;
        }
        uri.to_owned()
    };
    let read = match route {
        PRINCIPALS | SERVICES | BINDINGS | GRANTS => format!("{uri}/{id}"),
        SERVICE_AUDIENCES | GRANT_BINDINGS | GRANT_AUDIENCES => up(1),
        SERVICE_AUDIENCE | GRANT_BINDING | GRANT_AUDIENCE => up(2),
        _ => uri.to_owned(),
    };
    assert!(read.ends_with(&format!("/{id}")), "{read} reads no {id}");
    read
}

// ---------------------------------------------------------------------------
// The stage

/// [`super::a49_wire`]'s fixture and trust sources, and the rows of the
/// module docs.
pub(super) async fn stage() -> Fixture {
    let fixture = fixture().await;
    let pool = &fixture.pool;
    seed_sources(pool).await;
    let server = |id: &str| NewResourceServer {
        id: id.into(),
        audience: format!("https://api-{id}.a49.example"),
        name: format!("a49 {id}"),
        allowed_profiles: vec![Profile::Wif],
        scopes: vec!["read".into()],
        constraint_versions: Vec::new(),
        status: Status::Enabled,
    };
    registry::test_support::create_resource_server(pool, &server("rsrv_n"))
        .await
        .unwrap();
    for l in ["a", "b"] {
        seed_tenant(pool, l, &server(&format!("rsrv_{l}"))).await;
    }
    fixture
}

/// The rows of the tenant of `l` ([`stage`]), its audience `server`.
async fn seed_tenant(pool: &PgPool, l: Letter, server: &NewResourceServer) {
    let tenant_id = tenant(l).to_owned();
    let audience = server.id.clone();
    registry::test_support::create_resource_server(pool, server)
        .await
        .unwrap();
    registry::test_support::create_audience_tenant_assignment(
        pool,
        &NewAudienceTenantAssignment {
            id: format!("asgn_{l}"),
            resource_server_id: audience.clone(),
            tenant_id: tenant_id.clone(),
            allowed_profiles: vec![Profile::Wif],
            allowed_scopes: vec!["read".into()],
            constraint_versions: Vec::new(),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    let workloads = ["p", "g"].map(|suffix| (format!("wld_{l}_{suffix}"), PrincipalKind::Workload));
    let services = ["x", "y", "z", "t"].map(|suffix| format!("svc_{l}_{suffix}"));
    let principals = workloads.into_iter().chain(
        services
            .iter()
            .map(|id| (id.clone(), PrincipalKind::Service)),
    );
    for (id, kind) in principals {
        registry::test_support::create_principal(
            pool,
            &NewPrincipal {
                id: id.clone(),
                tenant_id: tenant_id.clone(),
                kind,
                name: format!("a49-{id}"),
                status: Status::Enabled,
            },
        )
        .await
        .unwrap();
    }
    for id in &services {
        let audiences = if id.ends_with("_z") || id.ends_with("_t") {
            vec![audience.clone()]
        } else {
            Vec::new()
        };
        registry::test_support::create_service_identity(
            pool,
            &NewServiceIdentity {
                id: id.clone(),
                tenant_id: tenant_id.clone(),
                name: format!("a49-{id}"),
                max_scopes: vec!["read".into()],
                max_resource_constraints: JsonObject::new(),
                resource_server_ids: audiences,
                status: Status::Enabled,
            },
        )
        .await
        .unwrap();
    }
    for (suffix, status) in [
        ("x", Status::Enabled),
        ("y", Status::Disabled),
        ("g", Status::Enabled),
        ("h", Status::Enabled),
    ] {
        let id = format!("bnd_{l}_{suffix}");
        registry::test_support::create_principal_binding(
            pool,
            &NewPrincipalBinding {
                id: id.clone(),
                tenant_id: tenant_id.clone(),
                name: format!("a49-{id}"),
                trust_source_id: format!("tsrc_{l}1"),
                profile: BindingProfile::GenericProduction,
                claim_match_policy: [("sub".to_owned(), format!("a49-{id}"))].into(),
                workload_principal_id: format!("wld_{l}_g"),
                status,
            },
        )
        .await
        .unwrap();
    }
    // Each grant: its status, whether it also holds `bnd_l_h`, and
    // whether it holds the audience.
    for (suffix, status, second_binding, holds_audience) in [
        ("x", Status::Enabled, false, false),
        ("y", Status::Disabled, false, false),
        ("ba", Status::Enabled, false, false),
        ("br", Status::Enabled, true, false),
        ("aa", Status::Enabled, false, false),
        ("ar", Status::Enabled, false, true),
    ] {
        let id = format!("grt_{l}_{suffix}");
        let mut bindings = vec![format!("bnd_{l}_g")];
        if second_binding {
            bindings.push(format!("bnd_{l}_h"));
        }
        let grant = registry::test_support::create_service_grant(
            pool,
            &NewServiceGrant {
                id: id.clone(),
                tenant_id: tenant_id.clone(),
                name: format!("a49-{id}"),
                actor_principal_id: format!("wld_{l}_g"),
                target_service_id: None,
                mode: GrantMode::Direct,
                scopes: vec!["read".into()],
                default_scopes: None,
                resource_constraints: JsonObject::new(),
                max_ttl: 60,
                valid_until: None,
                status,
                activation_state: ActivationState::NotRequired,
                allowed_binding_ids: bindings,
                resource_server_ids: if holds_audience {
                    vec![audience.clone()]
                } else {
                    Vec::new()
                },
            },
        )
        .await
        .unwrap();
        assert_eq!(grant.revision, 1, "{id}");
    }
}

// ---------------------------------------------------------------------------
// Sending

impl Fixture {
    /// `write` with the verified peer of `seed`.
    pub(super) async fn write(&self, seed: u8, write: &Write) -> Answer {
        let (method, uri, body) = write;
        self.send(Some(&key(seed)), method, uri, body).await
    }

    /// `write` of `route` by `seed` is applied, with the route's status
    /// ([`applied_status`], `Fixture::assert_applied`); returns the object.
    pub(super) async fn apply(&self, who: &str, seed: u8, route: &str, write: &Write) -> Value {
        let (method, uri, body) = write;
        let answer = self.write(seed, write).await;
        self.assert_applied(
            &answer,
            applied_status(method, route),
            &format!("{who} {method} {uri} {body}"),
        )
    }
}

/// Each tenant's `trust_admin` and the letter of its rows.
pub(super) const RIGHTFUL: [(&str, u8, Letter); 2] = [
    ("ten_a's trust_admin", TRUST_A, "a"),
    ("ten_b's trust_admin", TRUST_B, "b"),
];

/// The pages of a tenant's workload objects its `trust_admin` reads.
fn pages(tenant: &str) -> [String; 4] {
    ["principals", "services", "bindings", "grants"]
        .map(|objects| format!("/admin/v1/tenants/{tenant}/{objects}?limit=500"))
}

// ---------------------------------------------------------------------------
// The tests

/// Each tenant's `trust_admin` applies every tenant write route of
/// [`tenant_routes`] on its own path, naming its own rows
/// ([`tenant_write`] with [`Of::all`] of its letter): each is applied with
/// its route's status, its object is of the caller's tenant, holds what was
/// asked for ([`assert_requested`]) and, for a route with a parent, is that
/// row; each object but a deleted one reads
/// back on the caller's path exactly as the write answered it, and a
/// deleted one is the 404 of a missing ID there. The other tenant's pages
/// of principals, services, bindings and grants read before and after as
/// the same bytes.
#[tokio::test]
async fn a49_pos_each_trust_admin_applies_its_workload_writes_on_its_own_path() {
    let fixture = stage().await;
    let not_found = wire_error("not_found");
    let routes = tenant_routes();
    assert!(!routes.is_empty());
    for (who, seed, l, other_seed, other) in [
        ("ten_a's trust_admin", TRUST_A, "a", TRUST_B, "b"),
        ("ten_b's trust_admin", TRUST_B, "b", TRUST_A, "a"),
    ] {
        let own = tenant(l);
        let mut before = Vec::new();
        for uri in pages(tenant(other)) {
            let answer = fixture.get(other_seed, &uri).await;
            let page = fixture.assert_ok(&answer, &uri);
            let rows = page.as_object().unwrap().values().find_map(Value::as_array);
            assert!(rows.is_some_and(|rows| !rows.is_empty()), "{uri}: no rows");
            assert!(page["next"].is_null(), "{uri}: not the whole list");
            before.push(answer);
        }
        for (method, route) in &routes {
            let write = tenant_write(method, route, own, Of::all(l), &format!("{l}-pos"));
            let object = fixture.apply(who, seed, route, &write).await;
            let what = format!("{who} {method} {}", write.1);
            assert_eq!(object["tenant_id"], own, "{what}");
            let read = read_uri(route, &write.1, &object);
            if has_parent(route) {
                assert!(
                    write.1.starts_with(&read),
                    "{what}: the object is not its path's"
                );
            }
            let whole_row = *method == Method::DELETE && [BINDING, GRANT].contains(route);
            if !whole_row {
                assert_requested(route, &write, &object);
            }
            let answer = fixture.get(seed, &read).await;
            if whole_row {
                assert_wire_error(&answer, &not_found, &format!("{what}: GET {read}"));
            } else {
                let json = fixture.assert_ok(&answer, &format!("{what}: GET {read}"));
                assert_eq!(json, object, "{what}: GET {read}");
            }
        }
        for (uri, earlier) in pages(tenant(other)).iter().zip(&before) {
            let answer = fixture.get(other_seed, uri).await;
            assert_eq!(&answer, earlier, "{who}'s writes: GET {uri}");
        }
    }
    fixture.drop().await;
}

/// On the other tenant's path, every tenant write route of
/// [`tenant_routes`] is the 403 `forbidden` of a tenant that does not
/// exist: each tenant's `trust_admin`'s request on `ten_b`'s (or
/// `ten_a`'s) path, on `ten_zzz`'s and on unknown-tenant forms (case
/// variants, a padded and a non-ASCII form), naming the other tenant's
/// rows, its own rows or missing ones ([`Of::all`] of each letter), gets
/// byte for byte the answer of the same request on `ten_zzz` naming the
/// other tenant's rows. Nothing is written. The controls, after: the
/// other tenant's `trust_admin` sends each request that named its own rows
/// on its path, and each is applied.
#[tokio::test]
async fn a49_neg_a_workload_write_on_the_other_tenants_path_is_the_403_of_a_tenant_that_does_not_exist()
 {
    let fixture = stage().await;
    let forbidden = wire_error("forbidden");
    let routes = tenant_routes();
    let directions = [
        ("ten_a's trust_admin", TRUST_A, "a", "b"),
        ("ten_b's trust_admin", TRUST_B, "b", "a"),
    ];
    let before = ledger(&fixture.pool).await;
    let mut probed = 0;
    for (who, seed, own, other) in directions {
        for (method, route) in &routes {
            let tag = format!("{other}-cross");
            let reference_write = tenant_write(method, route, "ten_zzz", Of::all(other), &tag);
            let reference = fixture.write(seed, &reference_write).await;
            let what = format!("{who} {method} {}", reference_write.1);
            assert_wire_error(&reference, &forbidden, &what);
            let paths = [
                tenant(other),
                "ten_zzz",
                "TEN_B",
                "Ten_a",
                "ten_b%20",
                "ten_%D0%B0",
            ];
            for path in paths {
                for letter in [other, own, "z"] {
                    let write = tenant_write(method, route, path, Of::all(letter), &tag);
                    let what = format!("{who} {method} {} {}", write.1, write.2);
                    let answer = fixture.write(seed, &write).await;
                    assert_wire_error(&answer, &forbidden, &what);
                    assert_eq!(
                        answer, reference,
                        "{what}: not the 403 of an unknown tenant"
                    );
                    probed += 1;
                }
            }
        }
    }
    assert_eq!(probed, directions.len() * routes.len() * 6 * 3);
    let after = ledger(&fixture.pool).await;
    assert_unchanged(
        "a workload write on the other tenant's path",
        &before,
        &after,
    );

    // The controls: the rightful `trust_admin` sends the same requests.
    for (who, seed, l) in RIGHTFUL {
        for (method, route) in &routes {
            let write = tenant_write(method, route, tenant(l), Of::all(l), &format!("{l}-cross"));
            fixture.apply(who, seed, route, &write).await;
        }
    }
    fixture.drop().await;
}

/// On its own path, a tenant write route naming the other tenant's
/// principal, service, binding or grant as the object of the path is the
/// 404 `not_found` of a missing one: each tenant's `trust_admin`, every
/// route of [`tenant_routes`] with a parent, the other tenant's row as the
/// parent and the members and references of either tenant, gets byte for
/// byte the answer of the same request naming the missing row of that kind
/// (`z`). Nothing is written. The controls, after: each tenant's
/// `trust_admin`, the rightful caller of every row probed, sends the same
/// requests on its own path naming its own rows, and each is applied.
#[tokio::test]
async fn a49_neg_another_tenants_workload_object_on_own_path_is_the_404_of_a_missing_one() {
    let fixture = stage().await;
    let not_found = wire_error("not_found");
    let routes: Vec<_> = tenant_routes()
        .into_iter()
        .filter(|(_, route)| has_parent(route))
        .collect();
    let callers = [
        ("ten_a's trust_admin", TRUST_A, "a", "b"),
        ("ten_b's trust_admin", TRUST_B, "b", "a"),
    ];
    let before = ledger(&fixture.pool).await;
    let mut probed = 0;
    for (who, seed, own, other) in callers {
        for (method, route) in &routes {
            for members in [own, other] {
                let of = Of::all(members);
                let write_of = |parent: Letter| {
                    tenant_write(method, route, tenant(own), of.parent(parent), "x")
                };
                let reference = fixture.write(seed, &write_of("z")).await;
                let what = format!("{who} {method} {}", write_of("z").1);
                assert_wire_error(&reference, &not_found, &what);
                let write = write_of(other);
                let what = format!("{who} {method} {} {}", write.1, write.2);
                let answer = fixture.write(seed, &write).await;
                assert_wire_error(&answer, &not_found, &what);
                assert_eq!(answer, reference, "{what}: not the 404 of a missing one");
                probed += 1;
            }
        }
    }
    assert_eq!(probed, callers.len() * routes.len() * 2);
    let after = ledger(&fixture.pool).await;
    assert_unchanged(
        "another tenant's workload object on the caller's path",
        &before,
        &after,
    );

    // The controls: the rightful `trust_admin` of each row, on its path.
    for (who, seed, l) in RIGHTFUL {
        for (method, route) in &routes {
            let write = tenant_write(method, route, tenant(l), Of::all(l), "x");
            fixture.apply(who, seed, route, &write).await;
        }
    }
    fixture.drop().await;
}
