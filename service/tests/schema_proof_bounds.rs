//! The `0018_proof_bounds_shape` migration against a real PostgreSQL server
//! (identity-registry IR-153): it fails while a stored `trust_source` holds a
//! `proof_bounds` of another shape, and changes nothing otherwise.
//!
//! These tests need `SKYOAUTH_IT_DATABASE_URL` (see `common/mod.rs`).
//!
//! No test name here may match the scenario pattern
//! `(^|::)a[0-9]{2}(_[0-9]{2})?_(pos|neg)_`, so `scenarios-pg` never selects them.

mod common;

use common::TestDb;
use skyoauth_service::persistence::{self, MIGRATOR};
use sqlx::AssertSqlSafe;

const SEED: &str = r#"
    INSERT INTO tenant VALUES ('ten_a', 'a', 'ns_a', 'enabled');
    INSERT INTO trust_keyset (id, tenant_id, name, status)
        VALUES ('ks_a', 'ten_a', 'ks_a', 'enabled');
    INSERT INTO trust_source (id, tenant_id, name, kind, exact_issuer, jwks_keyset_id,
        audiences, algorithms, proof_bounds, assertion_profile, replay_mode, status)
        VALUES ('src_a', 'ten_a', 'src_a', 'uploaded_jwks', 'https://issuer.example',
        'ks_a', '["a"]', '["ES256"]', '{}', 'reusable_jwt', 'reusable', 'enabled');
"#;

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_upgrade_fails_on_stored_bounds_of_another_shape() {
    let db = TestDb::create().await;
    let pool = db.pool().await;
    // Every migration before 0018.
    MIGRATOR.run_to(17, &pool).await.unwrap();
    sqlx::raw_sql(SEED).execute(&pool).await.unwrap();
    let set = async |bounds: &str| {
        sqlx::query(AssertSqlSafe(
            "UPDATE trust_source SET proof_bounds = $1::text::jsonb, revision = revision + 1",
        ))
        .bind(bounds)
        .execute(&pool)
        .await
        .unwrap();
    };
    for bounds in [
        r#"{"max_ttl_s": 600}"#,
        r#"{"max_lifetime_seconds": 600, "skew": 1}"#,
        r#"{"max_lifetime_seconds": 0}"#,
        r#"{"max_lifetime_seconds": -1}"#,
        r#"{"max_lifetime_seconds": 86401}"#,
        r#"{"max_lifetime_seconds": 600.0}"#,
        r#"{"max_lifetime_seconds": 1e400}"#,
        r#"{"max_lifetime_seconds": "600"}"#,
        r#"{"max_lifetime_seconds": null}"#,
    ] {
        set(bounds).await;
        let error = persistence::migrate(&pool).await.unwrap_err();
        assert!(
            format!("{error:?}").contains("proof_bounds of an unsupported shape"),
            "{bounds}: {error:?}"
        );
    }
    set(r#"{"max_lifetime_seconds": 86400}"#).await;
    persistence::migrate(&pool).await.unwrap();
    db.drop([pool]).await;
}
