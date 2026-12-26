//! A49, continued from [`super::a49_workload_wire`], on its stage and its
//! request builder: on its own tenant's path, a workload write whose body
//! (or whose path, after its parent) names another tenant's object answers
//! exactly as the same write naming an object that does not exist, writing
//! nothing (tasks §8; T10.2; identity-registry IR-020 to IR-024).
//!
//! **A49 partial, as [`super::a49_wire`] is: registered on A49's planned
//! M1a stage, no evidence for it and no claim.**
//!
//! The references are the library's checks, after the route's parent rule
//! (module docs of `admin_http`, "Principals and service identities",
//! "Principal bindings", "Service grants"): a binding create's trust source
//! and workload principal, a grant create's actor, target, binding and
//! audience, a service create's audience, the binding added to a grant and
//! the audience added to a service or a grant (each a 409 `conflict` when
//! it is not the tenant's), and the binding or audience removed from a
//! grant or a service, a member of the path after the parent (the 404
//! `not_found` of a member not listed). An audience is a resource server
//! of the instance: another tenant's audience is one assigned to that
//! tenant only (`rsrv_b` for `ten_a`), and the server assigned to no tenant
//! (`rsrv_n`) is probed beside it.
//!
//! - **Negative, body reference**
//!   (`a49_neg_a_body_reference_to_another_tenants_object_is_the_answer_to_a_missing_one`):
//!   each tenant's `trust_admin`, on its own path, for every route of
//!   [`tenant_routes`] and every reference it names ([`references`]),
//!   naming the other tenant's object there and its own everywhere else,
//!   gets byte for byte the answer of the same request naming the missing
//!   object of that kind (`z`): a 409 `conflict` for a reference the write
//!   adds, a 404 `not_found` for a member it removes; so does the audience
//!   assigned to no tenant. Nothing is written. The controls, after: the
//!   same requests naming the caller's own object are applied (201 or 200),
//!   so each refusal is the reference's alone.
//!
//! # Not covered here
//!
//! - The pending path (the gate on), where a create's references are read
//!   at the request rather than refused by the insert's foreign keys: the
//!   gate stays off here, as in [`super::a49_workload_wire`]. The library
//!   level probe is [`super::a49_services_probe`]'s.
//! - A reference that is the caller's own but of the wrong kind (a service
//!   principal as an actor, a disabled assignment, a binding of another
//!   actor of the same tenant): the service tests'.
//! - The rest: as [`super::a49_workload_wire`] says.

use axum::http::Method;
use skyoauth_service::admin_http::{
    BINDINGS, GRANT_AUDIENCE, GRANT_AUDIENCES, GRANT_BINDING, GRANT_BINDINGS, GRANTS,
    SERVICE_AUDIENCE, SERVICE_AUDIENCES, SERVICES,
};

use super::a49_workload_wire::{
    Field, Of, RIGHTFUL, references, stage, tenant, tenant_routes, tenant_write,
};
use super::ledger::{assert_unchanged, ledger};
use super::wire_fixture::{assert_wire_error, wire_error};

/// The refusal of a request of `route` naming a missing reference: the
/// 404 of a member not listed for a removal, else the 409 of a reference
/// the write cannot take.
fn missing_code(method: &Method, route: &str) -> &'static str {
    let removal = *method == Method::DELETE
        && [SERVICE_AUDIENCE, GRANT_BINDING, GRANT_AUDIENCE].contains(&route);
    if removal { "not_found" } else { "conflict" }
}

/// Each tenant's `trust_admin`, on its own path, naming in one reference of
/// a tenant write route the other tenant's object (and, for an audience,
/// the server assigned to no tenant) gets the very answer to the same
/// request naming a missing one, and writes nothing; the same request
/// naming its own object is then applied.
#[tokio::test]
async fn a49_neg_a_body_reference_to_another_tenants_object_is_the_answer_to_a_missing_one() {
    let fixture = stage().await;
    let probes: Vec<_> = tenant_routes()
        .into_iter()
        .flat_map(|(method, route)| {
            references(route)
                .iter()
                .map(move |field| (method.clone(), route, *field))
        })
        .collect();
    // Exactly these references are probed, so a pair dropped from
    // `references` fails here.
    let expected = [
        (Method::POST, SERVICES, Field::Audience),
        (Method::POST, SERVICE_AUDIENCES, Field::Audience),
        (Method::DELETE, SERVICE_AUDIENCE, Field::Audience),
        (Method::POST, BINDINGS, Field::Source),
        (Method::POST, BINDINGS, Field::Principal),
        (Method::POST, GRANTS, Field::Principal),
        (Method::POST, GRANTS, Field::Target),
        (Method::POST, GRANTS, Field::Binding),
        (Method::POST, GRANTS, Field::Audience),
        (Method::POST, GRANT_BINDINGS, Field::Binding),
        (Method::DELETE, GRANT_BINDING, Field::Binding),
        (Method::POST, GRANT_AUDIENCES, Field::Audience),
        (Method::DELETE, GRANT_AUDIENCE, Field::Audience),
    ];
    for probe in &expected {
        assert!(probes.contains(probe), "{probe:?}: not probed");
    }
    assert_eq!(probes.len(), expected.len(), "{probes:?}");
    let before = ledger(&fixture.pool).await;
    let mut probed = 0;
    for (who, seed, own) in RIGHTFUL {
        let other = if own == "a" { "b" } else { "a" };
        for (method, route, field) in &probes {
            let tag = format!("{own}-{field:?}").to_lowercase();
            let write_of = |letter| {
                tenant_write(
                    method,
                    route,
                    tenant(own),
                    Of::all(own).with(*field, letter),
                    &tag,
                )
            };
            let expected = wire_error(missing_code(method, route));
            let reference_write = write_of("z");
            let reference = fixture.write(seed, &reference_write).await;
            let what = format!("{who} {method} {} {}", reference_write.1, reference_write.2);
            assert_wire_error(&reference, &expected, &what);
            let mut foreign = vec![other];
            if *field == Field::Audience {
                foreign.push("n");
            }
            for letter in foreign {
                let write = write_of(letter);
                let what = format!("{who} {method} {} {}", write.1, write.2);
                let answer = fixture.write(seed, &write).await;
                assert_wire_error(&answer, &expected, &what);
                assert_eq!(answer, reference, "{what}: not the answer to a missing one");
                probed += 1;
            }
        }
    }
    let audiences = probes
        .iter()
        .filter(|(_, _, field)| *field == Field::Audience)
        .count();
    assert_eq!(probed, RIGHTFUL.len() * (probes.len() + audiences));
    let after = ledger(&fixture.pool).await;
    assert_unchanged("a reference to another tenant's object", &before, &after);

    // The controls: the same requests naming the caller's own object.
    for (who, seed, own) in RIGHTFUL {
        for (method, route, field) in &probes {
            let tag = format!("{own}-{field:?}").to_lowercase();
            let write = tenant_write(method, route, tenant(own), Of::all(own), &tag);
            fixture.apply(who, seed, route, &write).await;
        }
    }
    fixture.drop().await;
}
