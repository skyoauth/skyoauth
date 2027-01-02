//! `fetched_keys::FetchedKeys` against the egress allowlist of a real
//! PostgreSQL server, read under the runtime role.
//!
//! The test needs `SKYOAUTH_IT_DATABASE_URL` with `CREATEROLE` (see
//! `common/mod.rs`); it creates and drops its own database.
//!
//! No test name here may match the scenario pattern
//! `(^|::)a[0-9]{2}(_[0-9]{2})?_(pos|neg)_`, so `scenarios-pg` never selects them.

mod common;

use common::TestDb;
use skyoauth_service::{
    egress::{Egress, PrivateNetworks},
    fetched_keys::{FetchedKeys, KeySource, KeysError},
    persistence::{
        self,
        registry::{
            EgressPurpose, NewEgressAllowlistEntry, Status,
            test_support::{create_egress_allowlist_entry, update_egress_allowlist_entry},
        },
    },
};
use tokio_rustls::rustls::RootCertStore;

/// A destination of a permitted address where nothing listens, so that a
/// request that is made finds no answer.
const URL: &str = "https://127.0.0.1:1/.well-known/openid-configuration";

/// A request is made only for an enabled `oidc_discovery` entry of the exact
/// URL.
#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn a_request_is_made_only_for_an_enabled_entry() {
    let mut db = TestDb::create().await;
    let owner = db.pool().await;
    persistence::migrate(&owner).await.unwrap();
    let runtime = db.runtime_pool().await;
    let keys = |url: &str| {
        let egress = Egress::new(
            RootCertStore::empty(),
            PrivateNetworks::parse("127.0.0.0/8").unwrap(),
        );
        // A cache of its own, which remembers no earlier answer.
        let keys = FetchedKeys::new(runtime.clone(), egress, 1);
        let source = KeySource {
            id: "src_a".into(),
            revision: 1,
            exact_issuer: "https://127.0.0.1:1".into(),
            discovery_url: url.into(),
        };
        async move { keys.keys(&source, "a").await.map(|_| ()) }
    };
    let entry = |id: &str, purpose, url: &str| NewEgressAllowlistEntry {
        id: id.into(),
        purpose,
        exact_destination: url.into(),
        status: Status::Enabled,
    };

    assert_eq!(keys(URL).await, Err(KeysError::Refused));
    let other_purpose = entry("egr_1", EgressPurpose::Jwks, URL);
    create_egress_allowlist_entry(&owner, &other_purpose)
        .await
        .unwrap();
    assert_eq!(keys(URL).await, Err(KeysError::Refused));

    let named = entry("egr_2", EgressPurpose::OidcDiscovery, URL);
    create_egress_allowlist_entry(&owner, &named).await.unwrap();
    // Allowed, and not answered.
    assert_eq!(keys(URL).await, Err(KeysError::Unavailable));
    assert_eq!(keys(&format!("{URL}/")).await, Err(KeysError::Refused));

    update_egress_allowlist_entry(&owner, "egr_2", 1, Status::Disabled)
        .await
        .unwrap();
    assert_eq!(keys(URL).await, Err(KeysError::Refused));
    db.drop([owner, runtime]).await;
}
