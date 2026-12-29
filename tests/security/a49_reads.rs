//! A49, the cross-tenant probe of the reads [`super::a49_wire`] does not
//! probe: a tenant's principals, service identities, principal bindings,
//! service grants and trust keysets (each list and single read), one
//! keyset version, and the tenant itself (tasks §8; T10.2;
//! identity-registry IR-020 to IR-024). Expected: each tenant's
//! `trust_admin` reads its own rows, and another tenant's path or object
//! answers exactly as a tenant or object that does not exist, writing
//! nothing.
//!
//! The stage is [`super::a49_workload_wire`]'s ([`stage`]), with the
//! keysets of [`super::a49_wire`] ([`seed_keysets`]: `ks_l1` and `ks_l2`,
//! each with the version `kv_l1` or `kv_l2`). As there, the router is
//! driven with an already-verified peer, not over mTLS.
//!
//! - **Positive** (`a49_pos_each_trust_admin_reads_its_own_objects`): each
//!   list holds rows of the caller's tenant only, the rows read singly
//!   among them; each single read and the tenant read answer the caller's
//!   tenant's object.
//! - **Another tenant's path is the 403 of a tenant that does not exist**
//!   (`a49_neg_a_read_on_the_other_tenants_path_is_the_403_of_a_tenant_that_does_not_exist`):
//!   every list and single read, naming the other tenant's rows, the
//!   caller's own or missing ones.
//! - **Another tenant's object on the caller's own path is the 404 of a
//!   missing one**
//!   (`a49_neg_another_tenants_object_read_on_own_path_is_the_404_of_a_missing_one`).
//! - **Every tenant read route of the router's tables is probed**
//!   (`a49_neg_every_tenant_read_route_shows_nothing_of_the_other_tenant`):
//!   the probes are built from
//!   [`super::a22_tls_claims::READ_ROUTES`], so a new route under a tenant's
//!   path is probed with no edit here, and one with a new path parameter
//!   fails until [`route_uri`] names a row for it. Each route answers the
//!   read on the caller's own path with success (the control; which rows
//!   come back is the positive case's to assert), answers the other
//!   tenant's path as a tenant that does not exist, and, where it names an
//!   object, the other tenant's object on the own path as a missing one. A
//!   new table of the service is seen once `READ_ROUTES` lists it.

use std::collections::BTreeSet;

use serde_json::Value;

use super::a22_tls_claims::READ_ROUTES;
use super::a49_wire::{Fixture, TRUST_A, TRUST_B, seed_keysets};
use super::a49_workload_wire::{Letter, RIGHTFUL, stage, tenant};
use super::ledger::{assert_unchanged, ledger};
use super::wire_fixture::{assert_wire_error, wire_error};

/// The listed kinds: the path segment and the ID prefix of its rows.
const KINDS: [(&str, &str); 5] = [
    ("principals", "wld_"),
    ("services", "svc_"),
    ("bindings", "bnd_"),
    ("grants", "grt_"),
    ("keysets", "ks_"),
];

/// The single reads below a tenant's path, naming the rows of `l` (`z`:
/// rows that do not exist). The last is a keyset version.
fn singles(l: Letter) -> [String; 6] {
    [
        format!("principals/wld_{l}_p"),
        format!("services/svc_{l}_x"),
        format!("bindings/bnd_{l}_x"),
        format!("grants/grt_{l}_x"),
        format!("keysets/ks_{l}1"),
        format!("keysets/ks_{l}1/versions/kv_{l}1"),
    ]
}

fn uri(tenant: &str, rest: &str) -> String {
    format!("/admin/v1/tenants/{tenant}/{rest}")
}

/// The stage with each tenant's keysets.
async fn reads_stage() -> Fixture {
    let fixture = stage().await;
    seed_keysets(&fixture.pool).await;
    fixture
}

/// The one array of rows of a list's answer.
fn rows<'a>(page: &'a Value, what: &str) -> &'a [Value] {
    page.as_object()
        .unwrap()
        .values()
        .find_map(Value::as_array)
        .unwrap_or_else(|| panic!("{what}: no rows member"))
}

#[tokio::test]
async fn a49_pos_each_trust_admin_reads_its_own_objects() {
    let fixture = reads_stage().await;
    let before = ledger(&fixture.pool).await;
    for (who, seed, l) in RIGHTFUL {
        let own = tenant(l);
        for (kind, _) in KINDS {
            let list = uri(own, &format!("{kind}?limit=500"));
            let what = format!("{who} GET {list}");
            let page = fixture.assert_ok(&fixture.get(seed, &list).await, &what);
            assert!(page["next"].is_null(), "{what}: not the whole list");
            let rows = rows(&page, &what);
            assert!(!rows.is_empty(), "{what}: no rows");
            let mut listed = BTreeSet::new();
            for row in rows {
                assert_eq!(row["tenant_id"], own, "{what}: {row}");
                assert!(
                    listed.insert(row["id"].as_str().expect("an ID")),
                    "{what}: {row} twice"
                );
            }
            // Every row a single read below names is listed; the version's
            // keyset is the keyset.
            for single in singles(l) {
                if let Some((list, id)) = single.split_once('/')
                    && list == kind
                    && !id.contains('/')
                {
                    assert!(listed.contains(id), "{what}: {id} is not listed");
                }
            }
        }
        for single in singles(l) {
            let read = uri(own, &single);
            let what = format!("{who} GET {read}");
            let object = fixture.assert_ok(&fixture.get(seed, &read).await, &what);
            assert_eq!(object["tenant_id"], own, "{what}");
            assert_eq!(object["id"], single.rsplit_once('/').unwrap().1, "{what}");
        }
        let read = format!("/admin/v1/tenants/{own}");
        let object = fixture.assert_ok(&fixture.get(seed, &read).await, &read);
        assert_eq!(object["id"], own, "{who} GET {read}");
    }
    let after = ledger(&fixture.pool).await;
    assert_unchanged("the reads of a tenant's own objects", &before, &after);
    fixture.drop().await;
}

#[tokio::test]
async fn a49_neg_a_read_on_the_other_tenants_path_is_the_403_of_a_tenant_that_does_not_exist() {
    let fixture = reads_stage().await;
    let forbidden = wire_error("forbidden");
    let before = ledger(&fixture.pool).await;
    let callers: [(&str, u8, Letter, Letter); 2] = [
        ("ten_a's trust_admin", TRUST_A, "a", "b"),
        ("ten_b's trust_admin", TRUST_B, "b", "a"),
    ];
    for (who, seed, own, other) in callers {
        // What follows the tenant: nothing (the tenant read), each list,
        // bare and after one of the other tenant's IDs, and each single.
        let mut rests = vec![String::new()];
        for (kind, prefix) in KINDS {
            rests.push(format!("/{kind}"));
            rests.push(format!("/{kind}?limit=1&after={prefix}{other}"));
        }
        for members in [other, own, "z"] {
            rests.extend(singles(members).map(|single| format!("/{single}")));
        }
        let missing = "/admin/v1/tenants/ten_zzz";
        for rest in &rests {
            let reference = fixture.get(seed, &format!("{missing}{rest}")).await;
            assert_wire_error(
                &reference,
                &forbidden,
                &format!("{who} GET {missing}{rest}"),
            );
            for path in [tenant(other), "TEN_A", "TEN_B", "ten_b%20"] {
                let read = format!("/admin/v1/tenants/{path}{rest}");
                let answer = fixture.get(seed, &read).await;
                assert_eq!(
                    answer, reference,
                    "{who} GET {read}: not a missing tenant's"
                );
            }
        }
    }
    let after = ledger(&fixture.pool).await;
    assert_unchanged("the reads on another tenant's path", &before, &after);
    fixture.drop().await;
}

#[tokio::test]
async fn a49_neg_another_tenants_object_read_on_own_path_is_the_404_of_a_missing_one() {
    let fixture = reads_stage().await;
    let not_found = wire_error("not_found");
    let before = ledger(&fixture.pool).await;
    let callers: [(&str, u8, Letter, Letter); 2] = [
        ("ten_a's trust_admin", TRUST_A, "a", "b"),
        ("ten_b's trust_admin", TRUST_B, "b", "a"),
    ];
    for (who, seed, own, other) in callers {
        let path = tenant(own);
        let mut others = singles(other).to_vec();
        let mut missing = singles("z").to_vec();
        // A version under the other parent: the other tenant's version of
        // the caller's keyset, and the caller's version of the other's.
        for (probe, absent) in [
            (
                format!("keysets/ks_{own}1/versions/kv_{other}1"),
                format!("keysets/ks_{own}1/versions/kv_z1"),
            ),
            (
                format!("keysets/ks_{other}1/versions/kv_{own}1"),
                format!("keysets/ks_z1/versions/kv_{own}1"),
            ),
        ] {
            others.push(probe);
            missing.push(absent);
        }
        for (probe, absent) in others.iter().zip(&missing) {
            let reference = fixture.get(seed, &uri(path, absent)).await;
            assert_wire_error(&reference, &not_found, &format!("{who} GET {absent}"));
            let answer = fixture.get(seed, &uri(path, probe)).await;
            assert_eq!(answer, reference, "{who} GET {probe}: not a missing one's");
        }
    }
    let after = ledger(&fixture.pool).await;
    assert_unchanged("another tenant's object read on own path", &before, &after);
    fixture.drop().await;
}

/// `route` on the path of tenant `path`, naming the rows of `l`.
fn route_uri(route: &str, path: &str, l: Letter) -> String {
    let uri = [
        ("{tenant}", path.to_owned()),
        ("{operation}", format!("op_{l}1")),
        ("{keyset}", format!("ks_{l}1")),
        ("{version}", format!("kv_{l}1")),
        ("{source}", format!("tsrc_{l}1")),
        ("{principal}", format!("wld_{l}_p")),
        ("{service}", format!("svc_{l}_x")),
        ("{binding}", format!("bnd_{l}_x")),
        ("{grant}", format!("grt_{l}_x")),
    ]
    .iter()
    .fold(route.to_owned(), |uri, (name, id)| uri.replace(name, id));
    assert!(!uri.contains('{'), "{route}: no row for a path parameter");
    uri
}

#[tokio::test]
async fn a49_neg_every_tenant_read_route_shows_nothing_of_the_other_tenant() {
    let fixture = reads_stage().await;
    let routes: Vec<&str> = READ_ROUTES
        .iter()
        .flat_map(|table| table.iter())
        .copied()
        .filter(|route| route.starts_with("/admin/v1/tenants/{tenant}"))
        .collect();
    assert!(routes.len() >= 18, "{routes:?}");
    let forbidden = wire_error("forbidden");
    let not_found = wire_error("not_found");
    let before = ledger(&fixture.pool).await;
    let callers: [(&str, u8, Letter, Letter); 2] = [
        ("ten_a's trust_admin", TRUST_A, "a", "b"),
        ("ten_b's trust_admin", TRUST_B, "b", "a"),
    ];
    for (who, seed, own, other) in callers {
        for route in &routes {
            let read = route_uri(route, tenant(own), own);
            fixture.assert_ok(
                &fixture.get(seed, &read).await,
                &format!("{who} GET {read}"),
            );

            let reference = route_uri(route, "ten_zzz", other);
            let missing = fixture.get(seed, &reference).await;
            assert_wire_error(&missing, &forbidden, &format!("{who} GET {reference}"));
            let read = route_uri(route, tenant(other), other);
            let answer = fixture.get(seed, &read).await;
            assert_eq!(answer, missing, "{who} GET {read}: not a missing tenant's");

            if route.matches('{').count() > 1 {
                let absent = route_uri(route, tenant(own), "z");
                let missing = fixture.get(seed, &absent).await;
                assert_wire_error(&missing, &not_found, &format!("{who} GET {absent}"));
                let read = route_uri(route, tenant(own), other);
                let answer = fixture.get(seed, &read).await;
                assert_eq!(answer, missing, "{who} GET {read}: not a missing one's");
            }
        }
    }
    let after = ledger(&fixture.pool).await;
    assert_unchanged("the tenant read routes' probes", &before, &after);
    fixture.drop().await;
}
