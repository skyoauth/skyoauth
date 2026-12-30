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
use skyoauth_service::persistence::{self, MIGRATOR, PgPool};

const SEED: &str = r#"
    INSERT INTO tenant VALUES ('ten_a', 'a', 'ns_a', 'enabled');
    INSERT INTO trust_keyset (id, tenant_id, name, status)
        VALUES ('ks_a', 'ten_a', 'ks_a', 'enabled');
    INSERT INTO trust_source (id, tenant_id, name, kind, exact_issuer, jwks_keyset_id,
        audiences, algorithms, proof_bounds, assertion_profile, replay_mode, status)
        VALUES ('src_a', 'ten_a', 'src_a', 'uploaded_jwks', 'https://issuer.example',
        'ks_a', '["a"]', '["ES256"]', '{}', 'reusable_jwt', 'reusable', 'enabled');
    INSERT INTO egress_allowlist_entry
        VALUES ('egr_tr', 'token_review', 'https://k3s.example:6443/', 'enabled');
    INSERT INTO trust_source VALUES ('src_k', 'ten_a', 'src_k', 'kubernetes_token_review',
        'https://kubernetes.default.svc', NULL, NULL, 'cluster_k', 'https://k3s.example:6443/',
        'ca', 'fp', 'rv', 1, '["a"]', NULL, '{}', 'projected_service_account', NULL,
        'reusable', 'enabled');
"#;

/// Every stored source, as its whole row's text.
async fn rows(pool: &PgPool) -> Vec<String> {
    sqlx::query_scalar("SELECT to_jsonb(t)::text FROM trust_source t ORDER BY id")
        .fetch_all(pool)
        .await
        .unwrap()
}

#[tokio::test]
#[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
async fn the_upgrade_fails_on_stored_bounds_of_another_shape() {
    let db = TestDb::create().await;
    let pool = db.pool().await;
    // Every migration before 0018.
    MIGRATOR.run_to(17, &pool).await.unwrap();
    sqlx::raw_sql(SEED).execute(&pool).await.unwrap();
    let set = async |id: &str, bounds: &str| {
        sqlx::query(
            "UPDATE trust_source SET proof_bounds = $2::text::jsonb, revision = revision + 1 \
             WHERE id = $1",
        )
        .bind(id)
        .bind(bounds)
        .execute(&pool)
        .await
        .unwrap();
    };
    // The migration fails, naming `id`, and changes no row.
    let fails = async |id: &str, bounds: &str| {
        set(id, bounds).await;
        let before = rows(&pool).await;
        let error = persistence::migrate(&pool).await.unwrap_err();
        // As `skyoauth-service migrate` prints it: `Display`.
        let text = error.to_string();
        assert!(
            text.contains("proof_bounds of an unsupported shape")
                && text.contains(&format!(r#"sources by ID: ["{id}"]"#)),
            "{id} {bounds}: {text}"
        );
        assert_eq!(rows(&pool).await, before, "{id} {bounds}");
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
        fails("src_a", bounds).await;
    }
    set("src_a", r#"{"max_lifetime_seconds": 86400}"#).await;
    // A TokenReview source takes the empty object alone.
    fails("src_k", r#"{"max_lifetime_seconds": 600}"#).await;
    set("src_k", "{}").await;
    let before = rows(&pool).await;
    persistence::migrate(&pool).await.unwrap();
    assert_eq!(rows(&pool).await, before);
    db.drop([pool]).await;
}
