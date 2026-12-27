//! A49's identifiers over the served write routes, on the stage and request
//! builder of [`super::a49_workload_wire`] (tasks §8 row A49: identical
//! operator labels in two tenants give distinct generated IDs; T10.2; IDs
//! are generated, never the caller's).
//!
//! **Evidence for A49's `implemented` M1a stage, as [`super::a49_wire`] is.**
//!
//! - **Positive** (`a49_pos_identical_labels_over_the_routes_get_distinct_generated_ids`):
//!   each tenant's `trust_admin` creates a principal, a service, a binding
//!   and a grant under the same names on its own path: each is applied in
//!   its own tenant under its name, and all eight IDs differ, none of them
//!   the name.
//! - **Negative** (`a49_neg_a_create_that_names_its_own_id_is_refused`):
//!   each of those creates with an `id` member added, a new one or the
//!   other tenant's object's, is 400 `invalid_request` and writes nothing;
//!   the same body without it is applied.

use std::collections::HashSet;

use axum::http::Method;
use serde_json::{Value, json};
use skyoauth_service::admin_http::{BINDINGS, GRANTS, PRINCIPALS, SERVICES};

use super::a49_workload_wire::{Of, RIGHTFUL, stage, tenant, tenant_write};
use super::ledger::{assert_unchanged, ledger};
use super::wire_fixture::{assert_wire_error, wire_error};

/// The workload creates: each takes a label and gets a generated ID.
const CREATES: [&str; 4] = [PRINCIPALS, SERVICES, BINDINGS, GRANTS];
/// The label both tenants use.
const LABEL: &str = "same";

#[tokio::test]
async fn a49_pos_identical_labels_over_the_routes_get_distinct_generated_ids() {
    let fixture = stage().await;
    let mut ids = HashSet::new();
    for (who, seed, l) in RIGHTFUL {
        for route in CREATES {
            let write = tenant_write(&Method::POST, route, tenant(l), Of::all(l), LABEL);
            let object = fixture.apply(who, seed, route, &write).await;
            assert_eq!(object["tenant_id"], tenant(l), "{who} {route}: {object}");
            assert_eq!(object["name"], format!("a49-{LABEL}"), "{who} {route}");
            let id = object["id"].as_str().unwrap().to_owned();
            assert!(!id.contains(LABEL), "{who} {route}: {id}");
            assert!(ids.insert(id), "{who} {route}: an ID given twice");
        }
    }
    assert_eq!(ids.len(), RIGHTFUL.len() * CREATES.len());
    fixture.drop().await;
}

#[tokio::test]
async fn a49_neg_a_create_that_names_its_own_id_is_refused() {
    let fixture = stage().await;
    let invalid = wire_error("invalid_request");
    let [(_, seed_a, a), (who_b, seed_b, b)] = RIGHTFUL;
    for route in CREATES {
        // The other tenant's object of the same kind.
        let write = tenant_write(&Method::POST, route, tenant(b), Of::all(b), "theirs");
        let theirs = fixture.apply(who_b, seed_b, route, &write).await["id"].clone();
        let write = tenant_write(&Method::POST, route, tenant(a), Of::all(a), "own");
        let before = ledger(&fixture.pool).await;
        for id in [json!("a49-chosen"), theirs] {
            let mut body: Value = serde_json::from_str(&write.2).unwrap();
            body["id"] = id;
            let named = (write.0.clone(), write.1.clone(), body.to_string());
            let answer = fixture.write(seed_a, &named).await;
            assert_wire_error(&answer, &invalid, &format!("{route} {}", named.2));
        }
        assert_unchanged(route, &before, &ledger(&fixture.pool).await);
        fixture.apply("the control", seed_a, route, &write).await;
    }
    fixture.drop().await;
}
