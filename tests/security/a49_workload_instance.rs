//! A49, continued from [`super::a49_workload_wire`], on its stage and its
//! request builder: the instance write routes that hold or name a tenant's
//! objects (the egress allowlist, the resource servers, their tenant
//! assignments, actions and checkers with their tenant sets, and the
//! tenants themselves; S10a-1 to S10a-6 of
//! `docs/proposals/workload-admin-routes.md`), and the one 401 of every
//! write route of these modules (tasks §8; T10.2; identity-registry IR-020
//! to IR-024). Expected: the instance `security_admin` applies the
//! instance writes; a tenant's `trust_admin` gets one answer on them,
//! whatever they name; and no usable peer is one 401 everywhere, writing
//! nothing.
//!
//! **Evidence for A49's `implemented` M1a stage, as [`super::a49_wire`] is.**
//!
//! **The routes are taken from `ADMIN_WRITE_ROUTES`** ([`instance_routes`]):
//! every write route that is neither on a tenant's path
//! ([`tenant_routes`]) nor probed by [`super::a49_wire`]
//! ([`probed_by_a49_wire`]). [`instance_write`] panics for a route it has
//! no request of, as [`tenant_write`] does, so a new write route fails
//! these tests until it is probed.
//!
//! **The stage** ([`instance_stage`]): [`super::a49_workload_wire`]'s, and,
//! with `registry::test_support`'s unaudited writers, the tenants `ten_c`
//! and `ten_d` (no operator; `ten_d` the tenant `PATCH`'s), the egress allowlist entry `egr_inst`, the resource
//! servers `rsrv_inst` (the parent) and `rsrv_inst_p` (the `PATCH`'s), the
//! assignments of `ten_a` (`asgn_inst_a`) and `ten_b` (`asgn_inst_b`, the
//! `PATCH`'s) to `rsrv_inst`, its action `act_inst` and its checkers
//! `chk_inst_x` (the `PATCH`'s), `chk_inst_y` (`ten_a` added) and
//! `chk_inst_z` (holding `ten_a`, at revision 2, removed), and the standby
//! issuer key `isk_inst` with a validated audit sink; every other row
//! at revision 1. A missing ID is the existing one with `_missing`
//! appended; a missing tenant `ten_zzz`.
//!
//! - **Positive**
//!   (`a49_pos_the_instance_security_admin_applies_the_instance_writes`):
//!   the instance `security_admin` sends every instance route's request
//!   ([`instance_write`]: a create of each kind, the short disable of
//!   `egr_inst`, `rsrv_inst_p`, `asgn_inst_b` and `ten_d`, the full replace
//!   that disables `act_inst` and `chk_inst_x`, `ten_a` added to
//!   `chk_inst_y` and removed from `chk_inst_z`): each is applied (201 for
//!   a create, 200 otherwise) and reads back as the write answered it.
//! - **A tenant's `trust_admin` gets one answer on the instance routes**
//!   (`a49_neg_a_tenant_trust_admin_on_the_instance_routes_gets_one_answer_for_existing_and_missing_ids`):
//!   each tenant's `trust_admin`, every instance route naming existing or
//!   missing IDs and its own tenant, the other or `ten_zzz` where the route
//!   names a tenant (the assignment create's and the checker set's tenant,
//!   the tenant `PATCH`'s path), gets byte for byte one 403 `forbidden`,
//!   writing nothing. The controls: the instance `security_admin` gets the
//!   404 `not_found` of the missing IDs (so the existing and the missing
//!   differ to a caller who may know), writing nothing, and the requests
//!   naming the existing ones are applied.
//! - **No usable peer is one 401**
//!   (`a49_neg_the_workload_write_routes_without_a_usable_peer_are_one_401`):
//!   every route of [`tenant_routes`] (on `ten_a`'s, `ten_b`'s and
//!   `ten_zzz`'s path, naming either tenant's rows or missing ones) and of
//!   [`instance_routes`] (naming existing or missing IDs and tenants), with
//!   no peer (a well-formed body, and `[]`) or a verified key that names no
//!   credential (a well-formed body), gets the 401 `unauthenticated` of an
//!   operation list without a peer, byte for byte, writing nothing. Every
//!   route of `ADMIN_WRITE_ROUTES` is probed by this test or by
//!   [`super::a49_wire`]'s 401 tests. The controls: each tenant's
//!   `trust_admin` and the instance `security_admin` send the same
//!   requests naming their own rows, and each is applied.
//!
//! # Not covered here
//!
//! - The full-replace bodies of the egress entry, resource server,
//!   assignment and tenant `PATCH` routes: each is probed with its short
//!   disable only.
//!
//! - The instance routes' own semantics (the classes, the gate of an
//!   egress entry, stale revisions, the tenant set's bounds, the 400s): the
//!   service tests (`service/tests/admin_http_egress.rs`,
//!   `admin_http_resource_servers.rs`,
//!   `admin_http_audience_tenant_assignments.rs`,
//!   `admin_http_resource_actions.rs`, `admin_http_checkers.rs`,
//!   `admin_http_tenants.rs`), and who may write them A22's.
//! - The rest: as [`super::a49_workload_wire`] says.

use axum::http::{Method, StatusCode};
use serde_json::{Value, json};
use skyoauth_service::{
    admin_http::{
        ADMIN_WRITE_ROUTES, CHECKER_IDENTITIES, CHECKER_IDENTITY, CHECKER_TENANT, CHECKER_TENANTS,
        EGRESS_ALLOWLIST, EGRESS_ENTRY, ISSUER_KEY, ISSUER_KEYS, RESOURCE_ACTION, RESOURCE_ACTIONS,
        RESOURCE_SERVER, RESOURCE_SERVERS, TENANT, TENANT_ASSIGNMENT, TENANT_ASSIGNMENTS, TENANTS,
    },
    persistence::registry::{
        self, EgressPurpose, KeyAlgorithm, NewAudienceTenantAssignment, NewEgressAllowlistEntry,
        NewResourceAction, NewResourceServer, NewResourceServerChecker, NewTenant, Profile, Status,
    },
};

use super::a22_tls_write_refusals::{ISSUER_PUBLIC_KEY, seed_issuer_key};
use super::a49_wire::{Fixture, SEC, UNENROLLED, base64url, list_uri, short_disable};
use super::a49_workload_wire::{
    Of, RIGHTFUL, Write, assert_requested, probed_by_a49_wire, stage, tenant, tenant_routes,
    tenant_write,
};
use super::ledger::{assert_unchanged, ledger};
use super::wire_fixture::{assert_wire_error, get_with, key, spki_der, wire_error};

// ---------------------------------------------------------------------------
// The routes and the requests

/// The write routes of `ADMIN_WRITE_ROUTES` neither on a tenant's path nor
/// probed by [`super::a49_wire`]: every one is probed here.
pub(super) fn instance_routes() -> Vec<(Method, &'static str)> {
    ADMIN_WRITE_ROUTES
        .iter()
        .filter(|(method, route)| {
            !route.starts_with("/admin/v1/tenants/{tenant}/") && !probed_by_a49_wire(method, route)
        })
        .cloned()
        .collect()
}

/// The key of the checker the create registers.
const NEW_CHECKER: u8 = 0x74;

/// The status of an applied instance write of `route`: 201 for a create.
fn applied_status(route: &str) -> StatusCode {
    let creates = [
        EGRESS_ALLOWLIST,
        RESOURCE_SERVERS,
        TENANT_ASSIGNMENTS,
        RESOURCE_ACTIONS,
        CHECKER_IDENTITIES,
        TENANTS,
        ISSUER_KEYS,
    ];
    if creates.contains(&route) {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    }
}

/// The one request of the instance write route `(method, route)`, naming
/// the stage's rows if `exists`, else IDs no row holds (`_missing`), and
/// the tenant `named` where the route names one (`None`: the one its
/// applied request names, `ten_c` for the assignment create, `ten_d` for the
/// tenant `PATCH`, `ten_a` for the checker set; `ten_zzz` for a missing tenant
/// `PATCH`): a create of each kind named after `tag`, the short disable
/// of `egr_inst`, `rsrv_inst_p`, `asgn_inst_b` and the tenant, the full
/// replace that disables `act_inst` and `chk_inst_x` (neither has a short
/// form), and the tenant added to `chk_inst_y` (revision 1) and removed
/// from `chk_inst_z` (revision 2). Panics for a route it does not know: a
/// new instance write route needs a request here.
pub(super) fn instance_write(
    method: &Method,
    route: &'static str,
    exists: bool,
    named: Option<&str>,
    tag: &str,
) -> Write {
    let id = |base: &str| {
        if exists {
            base.to_owned()
        } else {
            format!("{base}_missing")
        }
    };
    let rs = |route: &str| route.replace("{rs}", &id("rsrv_inst"));
    let name = format!("a49-{tag}");
    let short: Value = serde_json::from_str(&short_disable(1)).unwrap();
    let (uri, body) = match (method.as_str(), route) {
        ("POST", EGRESS_ALLOWLIST) => (
            route.to_owned(),
            json!({
                "purpose": "oidc_discovery",
                "exact_destination": format!("https://{tag}.a49.example/.well-known/openid-configuration"),
                "status": "enabled", "acknowledge_widening": true,
            }),
        ),
        ("PATCH", EGRESS_ENTRY) => (route.replace("{entry}", &id("egr_inst")), short),
        ("POST", RESOURCE_SERVERS) => (
            route.to_owned(),
            json!({
                "audience": format!("https://api-{tag}.a49.example"), "name": name,
                "allowed_profiles": ["wif"], "scopes": ["read"],
                "constraint_versions": [{"version": 1, "dimensions": {}}], "status": "enabled",
            }),
        ),
        ("PATCH", RESOURCE_SERVER) => (route.replace("{rs}", &id("rsrv_inst_p")), short),
        ("POST", TENANT_ASSIGNMENTS) => (
            rs(route),
            json!({
                "tenant_id": named.unwrap_or("ten_c"), "allowed_profiles": ["wif"],
                "allowed_scopes": ["read"], "constraint_versions": [1], "status": "enabled",
            }),
        ),
        ("PATCH", TENANT_ASSIGNMENT) => {
            (rs(route).replace("{assignment}", &id("asgn_inst_b")), short)
        }
        ("POST", RESOURCE_ACTIONS) => (
            rs(route),
            json!({
                "action_name": name, "required_scopes": ["read"], "accepted_profiles": ["wif"],
                "required_resource_dimensions": [], "live_check_required": false, "stream_capable": false,
            "max_stream_duration_seconds": null, "max_session_lease_seconds": 15,
                "status": "enabled",
            }),
        ),
        ("PATCH", RESOURCE_ACTION) => (
            rs(route).replace("{action}", &id("act_inst")),
            json!({
                "required_scopes": ["read"], "accepted_profiles": ["wif"],
                "required_resource_dimensions": [], "live_check_required": false, "stream_capable": false,
            "max_stream_duration_seconds": null, "max_session_lease_seconds": 15,
                "status": "disabled", "expected_revision": 1,
            }),
        ),
        ("POST", CHECKER_IDENTITIES) => (
            rs(route),
            json!({"public_key_der": base64url(&spki_der(NEW_CHECKER)), "status": "enabled"}),
        ),
        ("PATCH", CHECKER_IDENTITY) => (
            rs(route).replace("{checker}", &id("chk_inst_x")),
            json!({"public_key_der": null, "status": "disabled", "expected_revision": 1}),
        ),
        ("POST", CHECKER_TENANTS) => (
            rs(route).replace("{checker}", &id("chk_inst_y")),
            json!({"tenant_id": named.unwrap_or("ten_a"), "expected_revision": 1}),
        ),
        ("DELETE", CHECKER_TENANT) => (
            rs(route)
                .replace("{checker}", &id("chk_inst_z"))
                .replace("{tenant}", named.unwrap_or("ten_a")),
            json!({"expected_revision": 2}),
        ),
        ("POST", TENANTS) => (route.to_owned(), json!({"name": name, "status": "enabled"})),
        ("PATCH", TENANT) => {
            let default = if exists { "ten_d" } else { "ten_zzz" };
            (route.replace("{tenant}", named.unwrap_or(default)), short)
        }
        ("POST", ISSUER_KEYS) => (
            route.to_owned(),
            json!({
                "algorithm": "ES256", "public_key_der": ISSUER_PUBLIC_KEY,
                "signing_key_reference": format!("{tag}.pem"),
            }),
        ),
        ("PATCH", ISSUER_KEY) => (route.replace("{kid}", &id("isk_inst")), short),
        _ => panic!("no request for the instance write route {method} {route}: probe it here"),
    };
    assert!(!uri.contains('{'), "{method} {uri}: a parameter left");
    (method.clone(), uri, body.to_string())
}

/// The single read of the object an applied instance write of `route` at
/// `uri` answered.
fn read_uri(route: &str, uri: &str, object: &Value) -> String {
    let id = object["id"].as_str().expect("an object ID");
    let read = match route {
        CHECKER_TENANTS => uri.rsplit_once('/').unwrap().0.to_owned(),
        CHECKER_TENANT => uri.rsplitn(3, '/').nth(2).unwrap().to_owned(),
        _ if applied_status(route) == StatusCode::CREATED => format!("{uri}/{id}"),
        _ => uri.to_owned(),
    };
    assert!(read.ends_with(&format!("/{id}")), "{read} reads no {id}");
    read
}

impl Fixture {
    /// `write` of the instance `route` by the instance `security_admin` is
    /// applied; returns the object.
    async fn apply_instance(&self, route: &str, write: &Write) -> Value {
        let (method, uri, body) = write;
        let answer = self.write(SEC, write).await;
        self.assert_applied(
            &answer,
            applied_status(route),
            &format!("the security_admin {method} {uri} {body}"),
        )
    }
}

// ---------------------------------------------------------------------------
// The stage

/// [`super::a49_workload_wire`]'s stage and the instance rows of the module
/// docs.
async fn instance_stage() -> Fixture {
    let fixture = stage().await;
    let pool = &fixture.pool;
    seed_issuer_key(pool, "isk_inst").await;
    registry::test_support::create_tenant(
        pool,
        &NewTenant {
            id: "ten_c".into(),
            name: "Tenant ten_c".into(),
            secret_namespace: "ns_c".into(),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    registry::test_support::create_tenant(
        pool,
        &NewTenant {
            id: "ten_d".into(),
            name: "Tenant ten_d".into(),
            secret_namespace: "ns_d".into(),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    registry::test_support::create_egress_allowlist_entry(
        pool,
        &NewEgressAllowlistEntry {
            id: "egr_inst".into(),
            purpose: EgressPurpose::OidcDiscovery,
            exact_destination: "https://inst.a49.example/.well-known/openid-configuration".into(),
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    for id in ["rsrv_inst", "rsrv_inst_p"] {
        registry::test_support::create_resource_server(
            pool,
            &NewResourceServer {
                id: id.into(),
                audience: format!("https://api-{id}.a49.example"),
                name: format!("a49 {id}"),
                allowed_profiles: vec![Profile::Wif],
                scopes: vec!["read".into()],
                constraint_versions: vec![json!({"version": 1, "dimensions": {}})],
                status: Status::Enabled,
            },
        )
        .await
        .unwrap();
    }
    for l in ["a", "b"] {
        registry::test_support::create_audience_tenant_assignment(
            pool,
            &NewAudienceTenantAssignment {
                id: format!("asgn_inst_{l}"),
                resource_server_id: "rsrv_inst".into(),
                tenant_id: tenant(l).into(),
                allowed_profiles: vec![Profile::Wif],
                allowed_scopes: vec!["read".into()],
                constraint_versions: vec![json!(1)],
                status: Status::Enabled,
            },
        )
        .await
        .unwrap();
    }
    registry::test_support::create_resource_action(
        pool,
        &NewResourceAction {
            id: "act_inst".into(),
            resource_server_id: "rsrv_inst".into(),
            action_name: "read".into(),
            required_scopes: vec!["read".into()],
            accepted_profiles: vec![Profile::Wif],
            required_resource_dimensions: Vec::new(),
            live_check_required: false,
            stream_capable: false,
            max_stream_duration_seconds: None,
            max_session_lease_seconds: 15,
            status: Status::Enabled,
        },
    )
    .await
    .unwrap();
    for (id, seed) in [
        ("chk_inst_x", 0x71),
        ("chk_inst_y", 0x72),
        ("chk_inst_z", 0x73),
    ] {
        registry::test_support::create_resource_server_checker(
            pool,
            &NewResourceServerChecker {
                id: id.into(),
                resource_server_id: "rsrv_inst".into(),
                public_mtls_identity: key(seed),
                key_algorithm: KeyAlgorithm::Ed25519,
                status: Status::Enabled,
            },
        )
        .await
        .unwrap();
    }
    let revision =
        registry::test_support::add_resource_server_checker_tenant(pool, "chk_inst_z", 1, "ten_a")
            .await
            .unwrap();
    assert_eq!(revision, 2, "chk_inst_z");
    fixture
}

// ---------------------------------------------------------------------------
// The tests

/// The instance `security_admin` applies every instance route's request
/// ([`instance_write`] naming the stage's rows): each with its route's
/// status, its object holding what was asked for ([`assert_requested`]) and
/// reading back on its own path exactly as the write answered it.
#[tokio::test]
async fn a49_pos_the_instance_security_admin_applies_the_instance_writes() {
    let fixture = instance_stage().await;
    let routes = instance_routes();
    assert!(!routes.is_empty());
    for (method, route) in &routes {
        let write = instance_write(method, route, true, None, "pos");
        let object = fixture.apply_instance(route, &write).await;
        assert_requested(route, &write, &object);
        // The request's DER is not a member the object has: its key is.
        if *route == CHECKER_IDENTITIES {
            assert_eq!(object["public_mtls_identity"], key(NEW_CHECKER), "{object}");
        }
        let read = read_uri(route, &write.1, &object);
        let what = format!("the security_admin {method} {}: GET {read}", write.1);
        let json = fixture.assert_ok(&fixture.get(SEC, &read).await, &what);
        assert_eq!(json, object, "{what}");
    }
    fixture.drop().await;
}

/// A tenant's `trust_admin` on the instance routes gets one answer, the 403
/// `forbidden`, for existing and missing IDs alike: each tenant's
/// `trust_admin`, every route of [`instance_routes`], naming the stage's
/// rows or missing ones, and, where the route names a tenant, its own
/// tenant, the other or `ten_zzz` (and the route's own, `None`), gets byte
/// for byte the answer of the request naming missing IDs and `ten_zzz`.
/// Nothing is written. The controls: the instance `security_admin` sending
/// the requests naming missing IDs gets the 404 `not_found` on every route
/// whose path names one, writing nothing; its requests naming the stage's
/// rows are applied.
#[tokio::test]
async fn a49_neg_a_tenant_trust_admin_on_the_instance_routes_gets_one_answer_for_existing_and_missing_ids()
 {
    let fixture = instance_stage().await;
    let forbidden = wire_error("forbidden");
    let not_found = wire_error("not_found");
    let routes = instance_routes();
    let named = [None, Some("ten_a"), Some("ten_b"), Some("ten_zzz")];
    let before = ledger(&fixture.pool).await;
    let mut probed = 0;
    for (who, seed, _) in RIGHTFUL {
        for (method, route) in &routes {
            let reference_write = instance_write(method, route, false, Some("ten_zzz"), "neg");
            let reference = fixture.write(seed, &reference_write).await;
            let what = format!("{who} {method} {}", reference_write.1);
            assert_wire_error(&reference, &forbidden, &what);
            for exists in [true, false] {
                for tenant in named {
                    let write = instance_write(method, route, exists, tenant, "neg");
                    let what = format!("{who} {method} {} {}", write.1, write.2);
                    let answer = fixture.write(seed, &write).await;
                    assert_wire_error(&answer, &forbidden, &what);
                    assert_eq!(answer, reference, "{what}: not one answer");
                    probed += 1;
                }
            }
        }
    }
    assert_eq!(probed, RIGHTFUL.len() * routes.len() * 2 * named.len());
    let after = ledger(&fixture.pool).await;
    assert_unchanged("a trust_admin on the instance routes", &before, &after);

    // The controls: to the instance `security_admin`, a missing ID is the
    // 404, and the stage's rows are written.
    let mut missing = 0;
    for (method, route) in &routes {
        if !route.contains('{') {
            continue;
        }
        let write = instance_write(method, route, false, None, "neg");
        let what = format!("the security_admin {method} {} {}", write.1, write.2);
        assert_wire_error(&fixture.write(SEC, &write).await, &not_found, &what);
        missing += 1;
    }
    assert!(missing > 0);
    assert_unchanged(
        "the security_admin naming missing IDs",
        &after,
        &ledger(&fixture.pool).await,
    );
    for (method, route) in &routes {
        let write = instance_write(method, route, true, None, "neg");
        fixture.apply_instance(route, &write).await;
    }
    fixture.drop().await;
}

/// Without a usable peer, every route of [`tenant_routes`] and
/// [`instance_routes`] is one 401 `unauthenticated`, byte for byte the 401
/// of an operation list without a peer, whatever it names: the tenant
/// routes on `ten_a`'s, `ten_b`'s and `ten_zzz`'s path naming either
/// tenant's rows or missing ones, the instance routes naming the stage's
/// rows or missing ones and the route's own tenant or `ten_zzz`; with no
/// peer (a well-formed body, and `[]`: the peer is checked before the path
/// or the body is read) and with a verified key that names no credential
/// (a well-formed body). Every route of `ADMIN_WRITE_ROUTES` is one of
/// these or probed by [`super::a49_wire`]. Nothing is written. The
/// controls: each tenant's `trust_admin` sends the requests on its path
/// naming its rows, and the instance `security_admin` those naming the
/// stage's rows: each is applied, not the 401.
#[tokio::test]
async fn a49_neg_the_workload_write_routes_without_a_usable_peer_are_one_401() {
    let fixture = instance_stage().await;
    let tenant_routes = tenant_routes();
    let instance_routes = instance_routes();
    for (method, route) in &ADMIN_WRITE_ROUTES {
        let here = tenant_routes
            .iter()
            .chain(&instance_routes)
            .any(|(probed, path)| probed == method && path == route);
        assert!(
            here != probed_by_a49_wire(method, route),
            "{method} {route}: probed by no 401 test, or by two"
        );
    }
    let unauthenticated = wire_error("unauthenticated");
    let reference_uri = list_uri("ten_a", "");
    let reference = get_with(&fixture.router, None, &reference_uri, &[]).await;
    assert_wire_error(
        &reference,
        &unauthenticated,
        &format!("GET {reference_uri} without a peer"),
    );
    let mut writes: Vec<Write> = Vec::new();
    for (method, route) in &tenant_routes {
        for path in ["ten_a", "ten_b", "ten_zzz"] {
            for letter in ["a", "b", "z"] {
                writes.push(tenant_write(method, route, path, Of::all(letter), "peer"));
            }
        }
    }
    for (method, route) in &instance_routes {
        for exists in [true, false] {
            for named in [None, Some("ten_zzz")] {
                writes.push(instance_write(method, route, exists, named, "peer"));
            }
        }
    }
    let before = ledger(&fixture.pool).await;
    let unenrolled = key(UNENROLLED);
    let mut probed = 0;
    for (method, uri, body) in &writes {
        for (who, peer, body) in [
            ("no peer", None, body.as_str()),
            ("no peer", None, "[]"),
            (
                "an unenrolled key",
                Some(unenrolled.as_str()),
                body.as_str(),
            ),
        ] {
            let what = format!("{method} {uri} {body} with {who}");
            let answer = fixture.send(peer, method, uri, body).await;
            assert_wire_error(&answer, &unauthenticated, &what);
            assert_eq!(answer, reference, "{what}: not the 401 of a read");
            probed += 1;
        }
    }
    assert_eq!(
        probed,
        3 * (tenant_routes.len() * 9 + instance_routes.len() * 4)
    );
    let after = ledger(&fixture.pool).await;
    assert_unchanged("a workload write without a usable peer", &before, &after);

    // The controls: the same requests by usable credentials are applied.
    for (who, seed, l) in RIGHTFUL {
        for (method, route) in &tenant_routes {
            let write = tenant_write(method, route, tenant(l), Of::all(l), "peer");
            fixture.apply(who, seed, route, &write).await;
        }
    }
    for (method, route) in &instance_routes {
        let write = instance_write(method, route, true, None, "peer");
        fixture.apply_instance(route, &write).await;
    }
    fixture.drop().await;
}
