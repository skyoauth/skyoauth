//! `GET /.well-known/oauth-authorization-server`, the authorization server
//! metadata of [RFC 8414](https://datatracker.ietf.org/doc/html/rfc8414)
//! (ADR-001 item 4; `docs/contracts/public-api.md`, section 2.1). Only a
//! token-issuing replica serves it. It lists what is implemented: token
//! exchange, with no client authentication.
//!
//! The endpoints are the issuer URL followed by their paths, so an issuer URL
//! with a path needs a proxy in front that takes the path off. RFC 8414
//! (section 3.1) has a client ask for such an issuer's metadata at the
//! well-known path followed by the issuer's, which is served too.
//!
//! `response_types_supported` is empty, against RFC 8414 (section 2), which
//! requires it and omits empty claims: no response type is implemented (the
//! M2 decision record, "For the lead").

use axum::{
    Json, Router,
    http::{StatusCode, Uri, header::CACHE_CONTROL},
    response::IntoResponse,
    routing::get,
};
use serde_json::{Value, json};

use crate::{jwks, oauth_token::GRANT_TYPE_TOKEN_EXCHANGE, token_route};

/// The well-known path, before the issuer URL's own.
pub const PATH: &str = "/.well-known/oauth-authorization-server";

/// The document of `issuer`.
fn document(issuer: &str) -> Value {
    let base = issuer.trim_end_matches('/');
    json!({
        "issuer": issuer,
        "token_endpoint": format!("{base}{}", token_route::PATH),
        "jwks_uri": format!("{base}{}", jwks::PATH),
        "grant_types_supported": [GRANT_TYPE_TOKEN_EXCHANGE],
        "response_types_supported": [],
        "token_endpoint_auth_methods_supported": ["none"],
        "skyoauth_token_profiles_supported": ["wif"],
        "skyoauth_profile_versions_supported": [1],
    })
}

/// The router of the metadata of `issuer`, an URL that
/// [`token_route::issuer_url`] took.
pub fn router(issuer: &str) -> Router {
    let document = document(issuer);
    let cached = [(CACHE_CONTROL, "public, max-age=300")];
    let answer = move || {
        let document = document.clone();
        async move { (cached, Json(document)) }
    };
    // The issuer's own path is compared, not routed: it may hold characters
    // that a route pattern reads.
    let path = issuer
        .parse::<Uri>()
        .map(|url| url.path().trim_end_matches('/').to_owned())
        .unwrap_or_default();
    let of_the_issuer = format!("{PATH}{path}");
    let other = answer.clone();
    Router::new().route(PATH, get(answer)).route(
        &format!("{PATH}/{{*issuer_path}}"),
        get(move |url: Uri| async move {
            if url.path() == of_the_issuer {
                other().await.into_response()
            } else {
                StatusCode::NOT_FOUND.into_response()
            }
        }),
    )
}

#[cfg(test)]
mod tests {
    use axum::{
        body::{Body, to_bytes},
        http::Request,
        response::Response,
    };
    use tower::ServiceExt as _;

    use super::*;

    async fn answer(issuer: &str, path: &str) -> Response {
        router(issuer)
            .oneshot(Request::get(path).body(Body::empty()).unwrap())
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn the_document_lists_what_is_implemented() {
        let response = answer("https://id.example", PATH).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[CACHE_CONTROL], "public, max-age=300");
        let body = to_bytes(response.into_body(), 4096).await.unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap(),
            json!({
                "issuer": "https://id.example",
                "token_endpoint": "https://id.example/oauth/token",
                "jwks_uri": "https://id.example/.well-known/jwks.json",
                "grant_types_supported": ["urn:ietf:params:oauth:grant-type:token-exchange"],
                "response_types_supported": [],
                "token_endpoint_auth_methods_supported": ["none"],
                "skyoauth_token_profiles_supported": ["wif"],
                "skyoauth_profile_versions_supported": [1],
            })
        );
    }

    #[test]
    fn the_issuer_is_verbatim_and_its_endpoints_have_one_slash() {
        let document = document("https://id.example/a/");
        assert_eq!(document["issuer"], "https://id.example/a/");
        assert_eq!(
            document["token_endpoint"],
            "https://id.example/a/oauth/token"
        );
    }

    #[tokio::test]
    async fn an_issuer_path_follows_the_well_known_one() {
        for (issuer, path, status) in [
            ("https://id.example/", PATH, StatusCode::OK),
            ("https://id.example/a/b/", PATH, StatusCode::OK),
            (
                "https://id.example/a/b/",
                "/.well-known/oauth-authorization-server/a/b",
                StatusCode::OK,
            ),
            (
                "https://id.example/a:*b",
                "/.well-known/oauth-authorization-server/a:*b",
                StatusCode::OK,
            ),
            (
                "https://id.example/a",
                "/.well-known/oauth-authorization-server/b",
                StatusCode::NOT_FOUND,
            ),
            (
                "https://id.example",
                "/.well-known/oauth-authorization-server/a",
                StatusCode::NOT_FOUND,
            ),
        ] {
            let response = answer(issuer, path).await;
            assert_eq!(response.status(), status, "{issuer} {path}");
        }
    }
}
