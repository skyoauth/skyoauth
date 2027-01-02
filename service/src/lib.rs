#![forbid(unsafe_code)]

use axum::{Json, Router, routing::get};
use serde::Serialize;

pub mod admin;
pub mod admin_http;
pub mod algorithm_enforcement;
pub mod algorithm_policy;
pub mod algorithm_registry;
pub mod audit_sink;
// Crate-private: the reader of the files configuration variables name.
mod config_file;
pub mod egress;
pub mod fetched_keys;
pub mod finalize;
// Crate-private: the lowercase hex encoder the transports share.
mod hex;
// Crate-private: the body read and response write bounds and the log
// throttle both HTTP listeners share.
mod http_bounds;
pub mod identity;
pub mod ids;
pub mod jwk;
// Crate-private: the public listener's JWKS route.
mod jwks;
pub mod jws;
// Unix-domain sockets: see the module docs, "Security".
#[cfg(unix)]
pub mod local_transport;
pub mod metadata;
// The request and answer shapes of `POST /oauth/token`.
pub mod oauth_token;
pub mod operation;
pub mod persistence;
pub mod policy;
pub mod public_http;
// Crate-private: the per-proof limit of `finalize`.
mod reexchange_limit;
pub mod replay_keys;
pub mod runtime;
pub mod signer;
pub mod token_route;
pub mod trust;
pub mod verifier;

/// Response body of `GET /healthz`.
#[derive(Debug, Serialize)]
pub struct Health {
    pub status: &'static str,
    pub version: &'static str,
}

async fn healthz() -> Json<Health> {
    Json(Health {
        status: "ok",
        version: env!("CARGO_PKG_VERSION"),
    })
}

/// The path of the health probe, which the public listener still answers
/// over its connection cap ([`public_http`]).
pub(crate) const HEALTH_PATH: &str = "/healthz";

/// The connections of the JWKS's own pool, beside those
/// `SKYOAUTH_DATABASE_MAX_CONNECTIONS` allows.
pub const JWKS_POOL_SIZE: u32 = 2;

/// Builds the HTTP router for the service: the health probe, which reads
/// nothing, and the JWKS, which reads the issuer keys of `jwks_pool` at each
/// request (the private `jwks` module's docs).
pub fn app(jwks_pool: persistence::PgPool) -> Router {
    Router::new()
        .route(HEALTH_PATH, get(healthz))
        .route(jwks::PATH, get(jwks::serve))
        .with_state(jwks::JwksState::new(jwks_pool))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    /// A pool that opens no connection until a query asks for one.
    fn idle_pool() -> persistence::PgPool {
        sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://nobody@127.0.0.1:1/none")
            .unwrap()
    }

    #[tokio::test]
    async fn healthz_reports_ok() {
        let response = app(idle_pool())
            .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["status"], "ok");
        assert_eq!(json["version"], env!("CARGO_PKG_VERSION"));
    }

    #[tokio::test]
    async fn unknown_route_is_not_found() {
        let response = app(idle_pool())
            .oneshot(Request::get("/nope").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }
}
