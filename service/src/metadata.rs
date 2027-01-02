//! `GET /.well-known/oauth-authorization-server`, the authorization server
//! metadata of [RFC 8414](https://datatracker.ietf.org/doc/html/rfc8414)
//! (ADR-001 item 4; `docs/contracts/public-api.md`, section 2.1). Only a
//! token-issuing replica serves it. It lists what is implemented: token
//! exchange and the private service-delegation grant, with no client
//! authentication.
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
    handler::Handler,
    http::{
        HeaderValue, Method, StatusCode, Uri,
        header::{ALLOW, CACHE_CONTROL},
    },
    response::{IntoResponse, Response},
    routing::any,
};
use serde_json::{Value, json};

use crate::{
    jwks,
    oauth_token::{GRANT_TYPE_SERVICE_DELEGATION, GRANT_TYPE_TOKEN_EXCHANGE},
    token_route,
};

/// The well-known path, before the issuer URL's own.
pub const PATH: &str = "/.well-known/oauth-authorization-server";

/// The document of `issuer`.
fn document(issuer: &str) -> Value {
    let base = issuer.trim_end_matches('/');
    json!({
        "issuer": issuer,
        "token_endpoint": format!("{base}{}", token_route::PATH),
        "jwks_uri": format!("{base}{}", jwks::PATH),
        "grant_types_supported": [GRANT_TYPE_TOKEN_EXCHANGE, GRANT_TYPE_SERVICE_DELEGATION],
        "response_types_supported": [],
        "token_endpoint_auth_methods_supported": ["none"],
        "skyoauth_token_profiles_supported": ["wif"],
        "skyoauth_profile_versions_supported": [1],
    })
}

/// `handler` at [`PATH`] and at every path below it, for any method.
fn at_every_path<H: Handler<T, ()>, T: 'static>(handler: H) -> Router {
    Router::new()
        .route(PATH, any(handler.clone()))
        .route(&format!("{PATH}/"), any(handler.clone()))
        .route(&format!("{PATH}/{{*issuer_path}}"), any(handler))
}

/// `path` with the digits of its percent escapes in upper case, which a
/// client may write either way (RFC 3986, section 6.2.2.1).
fn escapes_uppercased(path: &str) -> String {
    let mut digits = 0;
    path.chars()
        .map(|c| {
            if c == '%' {
                digits = 2;
            } else if digits > 0 {
                digits -= 1;
                return c.to_ascii_uppercase();
            }
            c
        })
        .collect()
}

/// The router of the metadata of `issuer`, an URL that
/// [`token_route::issuer_url`] took.
pub fn router(issuer: &str) -> Router {
    let document = document(issuer);
    // The issuer's own path is compared, not routed: it may hold characters
    // that a route pattern reads.
    let path = issuer
        .parse::<Uri>()
        .map(|url| url.path().trim_end_matches('/').to_owned())
        .unwrap_or_default();
    let of_the_issuer = escapes_uppercased(&format!("{PATH}{path}"));
    at_every_path(move |method: Method, url: Uri| async move {
        if url.path() != PATH && escapes_uppercased(url.path()) != of_the_issuer {
            not_stored(StatusCode::NOT_FOUND)
        } else if method == Method::GET || method == Method::HEAD {
            let cached = [(CACHE_CONTROL, "public, max-age=300")];
            (cached, Json(document)).into_response()
        } else {
            let mut refused = not_stored(StatusCode::METHOD_NOT_ALLOWED);
            let allowed = HeaderValue::from_static("GET, HEAD");
            refused.headers_mut().insert(ALLOW, allowed);
            refused
        }
    })
}

/// The router of [`PATH`] and below on a replica that issues no token: 404.
pub fn unserved() -> Router {
    at_every_path(|| async { not_stored(StatusCode::NOT_FOUND) })
}

/// `status`, not to be stored (ERR-051).
fn not_stored(status: StatusCode) -> Response {
    (status, [(CACHE_CONTROL, "no-store")]).into_response()
}

#[cfg(test)]
mod tests {
    use axum::{
        body::{Body, to_bytes},
        http::Request,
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
                "grant_types_supported": [
                    "urn:ietf:params:oauth:grant-type:token-exchange",
                    "urn:skyoauth:params:oauth:grant-type:service-delegation",
                ],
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
            // The digits of an escape in either case, and nothing else.
            (
                "https://id.example/caf%c3%a9",
                "/.well-known/oauth-authorization-server/caf%C3%A9",
                StatusCode::OK,
            ),
            (
                "https://id.example/caf%c3%a9",
                "/.well-known/oauth-authorization-server/caf%c3%a9",
                StatusCode::OK,
            ),
            (
                "https://id.example/caf%c3%a9",
                "/.well-known/oauth-authorization-server/CAF%c3%a9",
                StatusCode::NOT_FOUND,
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

    #[tokio::test]
    async fn what_is_not_the_document_is_not_stored() {
        let issued = router("https://id.example/a");
        let below = format!("{PATH}/b");
        let slash = format!("{PATH}/");
        let own = format!("{PATH}/a");
        for (routes, method, path, status) in [
            (&issued, Method::POST, PATH, 405),
            (&issued, Method::DELETE, own.as_str(), 405),
            (&issued, Method::GET, below.as_str(), 404),
            (&issued, Method::POST, below.as_str(), 404),
            (&issued, Method::GET, slash.as_str(), 404),
            (&unserved(), Method::GET, PATH, 404),
            (&unserved(), Method::POST, own.as_str(), 404),
            (&unserved(), Method::GET, slash.as_str(), 404),
        ] {
            let request = Request::builder().method(method.clone()).uri(path);
            let response = routes
                .clone()
                .oneshot(request.body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status().as_u16(), status, "{method} {path}");
            assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
            let allow = (status == 405).then_some("GET, HEAD");
            let allowed = response.headers().get(ALLOW);
            assert_eq!(allowed.map(|value| value.to_str().unwrap()), allow);
        }
    }
}
