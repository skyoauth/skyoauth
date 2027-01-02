//! A04, stage M2 "exchange through the overlap, and keys outside their
//! window", at `POST /oauth/token` of the built server (`token_fixture`):
//! proofs of the old and the new key of one keyset both exchange while their
//! versions overlap, the old one's with an end in the future, and a key before or past its version's window gets
//! `invalid_grant`.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use skyoauth_service::persistence::registry::{self, Status};

use super::{
    selection_fixture::{DIRECTIONS, Side},
    token_fixture::{Exchange, JOB_A, KEY, Request, create_version, proof_by, selector},
};

const NEW: (u8, &str) = (8, "k2");
const EXPIRED: (u8, &str) = (9, "k3");
const NOT_YET: (u8, &str) = (10, "k4");

/// A whole second `offset` seconds from now.
fn at(offset: i64) -> SystemTime {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    UNIX_EPOCH + Duration::from_secs(now.as_secs().checked_add_signed(offset).unwrap())
}

/// Replaces the seeded version, which has no end, by one of the same key
/// that ends in an hour.
async fn end_the_old_version(exchange: &Exchange, side: Side) {
    let (pool, tenant, id) = (&exchange.pool, side.tenant, side.id("ksv_1"));
    let seeded = registry::get_trust_keyset_version(pool, tenant, &id)
        .await
        .unwrap();
    registry::test_support::update_trust_keyset_version(
        pool,
        tenant,
        &id,
        seeded.revision,
        Status::Disabled,
    )
    .await
    .unwrap();
    let window = (Some(at(-3600)), Some(at(3600)));
    create_version(pool, side, "ksv_old", KEY, window).await;
}

#[tokio::test]
async fn a04_pos_old_and_new_keys_exchange_in_the_overlap() {
    let exchange = Exchange::start().await;
    for (side, _) in DIRECTIONS {
        end_the_old_version(&exchange, side).await;
        // Before the new version exists, its key verifies nothing.
        let new = Request::direct(&proof_by(NEW, JOB_A), side, "grt_direct");
        let reply = exchange.post(&new).await;
        reply.assert_refused("invalid_grant", "before the upload");
        let window = (Some(at(-60)), None);
        create_version(&exchange.pool, side, "ksv_2", NEW, window).await;
        for key in [KEY, NEW, KEY] {
            let request = Request::direct(&proof_by(key, JOB_A), side, "grt_direct");
            let claims = exchange.post(&request).await.claims(key.1);
            let record = exchange.record(&claims).await;
            assert_eq!(record.grant_id, selector(side, "grt_direct"));
            assert_eq!(record.selected_binding_id, side.id("bnd_a"));
        }
    }
    assert_eq!(exchange.issued().await, 6);
    exchange.finish().await;
}

#[tokio::test]
async fn a04_neg_a_key_outside_its_window_is_invalid_grant() {
    let exchange = Exchange::start().await;
    for (side, _) in DIRECTIONS {
        for (base, key, window) in [
            ("ksv_old", EXPIRED, (Some(at(-7200)), Some(at(-60)))),
            ("ksv_next", NOT_YET, (Some(at(3600)), None)),
        ] {
            create_version(&exchange.pool, side, base, key, window).await;
            let request = Request::direct(&proof_by(key, JOB_A), side, "grt_direct");
            let reply = exchange.post(&request).await;
            reply.assert_refused("invalid_grant", &format!("{}: {base}", side.tenant));
        }
    }
    assert_eq!(exchange.issued().await, 0);
    // The same keyset's current version still serves.
    for (side, _) in DIRECTIONS {
        let request = Request::direct(&proof_by(KEY, JOB_A), side, "grt_direct");
        exchange.post(&request).await.claims("the current key");
    }
    exchange.finish().await;
}
