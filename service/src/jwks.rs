//! `GET /.well-known/jwks.json` on the public listener (M2 WP5, part 5c;
//! tasks T20.1 and T20.2; public-api section 2, API-042 and API-043; TP-061):
//! the public halves of the access-token signer's keys, and of no other key.
//! The metadata document of RFC 8414 is not served: it comes with the token
//! endpoint, which it must name.
//!
//! # What is published
//!
//! The `issuer_key_version` rows that are `enabled` and neither retired nor
//! past `valid_until` by 420 s or more, by the database's clock
//! (`registry::list_published_issuer_keys`): standby keys, so that verifiers
//! hold a key before it signs; the active key; and a retired key for the
//! longest access token lifetime plus the largest clock skew after its
//! retirement (TP-061). A disabled key is never published (API-043). The
//! keys are by `kid`, byte-wise, each `{"kty":"EC","crv","x","y","kid",
//! "alg","use":"sig"}`; with none, the set is empty.
//!
//! # No cache here
//!
//! Every request reads the committed rows, so a disabled key is gone from the
//! next answer (API-043). An answer may be cached for 300 s (API-042,
//! `Cache-Control: public, max-age=300`), the bound the 420 s wait between
//! publication and the first promotion counts on: no cache in front of the
//! service may keep it longer.
//!
//! # Refusals
//!
//! 503 with `Cache-Control: no-store`, never an older or a partial answer:
//! when the rows cannot be read in time, when one of them is not a key this
//! module can write (alert `jwks.key_unreadable`), and, with
//! `Retry-After: 1`, when as many reads run already as the state allows. The
//! route is unauthenticated and shares the pool with the admin listener, the
//! local socket and the audit sink, so it reads at most [`MAX_READS`] at
//! once, and on a small pool fewer: all connections but [`RESERVED`], one at
//! least. A read runs in a task of its own that holds its place, so a client
//! that goes away does not free the place while the database still works on
//! the read. Rate limiting is the gateway's. A failure is logged at most
//! once in 10 s, for each of the two kinds.

use std::{
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use axum::{
    Json,
    extract::State,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::Serialize;
use tokio::{sync::Semaphore, time::Instant};

use crate::admin::issuer_key::issuer_key_coordinates;
use crate::http_bounds::Throttled;
use crate::jwk::{Algorithm, base64url};
use crate::persistence::{
    PgPool,
    registry::{self, IssuerKeyVersion},
};

/// The route's path.
pub(crate) const PATH: &str = "/.well-known/jwks.json";

/// The most reads of the keys at once.
const MAX_READS: u32 = 4;

/// The pool's connections the reads leave to the rest of the server.
const RESERVED: u32 = 3;

/// The reads at once on a pool of `connections`.
fn reads_for(connections: u32) -> usize {
    MAX_READS.min(connections.saturating_sub(RESERVED).max(1)) as usize
}

/// The bound of each statement and lock wait of the read; the whole of it,
/// the wait for a connection included, has twice this.
const READ_BOUND: Duration = Duration::from_secs(5);

/// The route's state.
#[derive(Clone)]
pub(crate) struct JwksState {
    pool: PgPool,
    reads: Arc<Semaphore>,
    failed_reads: Arc<Mutex<Throttled>>,
    unreadable_keys: Arc<Mutex<Throttled>>,
}

impl JwksState {
    pub(crate) fn new(pool: PgPool) -> Self {
        let reads = reads_for(pool.options().get_max_connections());
        Self {
            pool,
            reads: Arc::new(Semaphore::new(reads)),
            failed_reads: Arc::default(),
            unreadable_keys: Arc::default(),
        }
    }
}

/// [`Throttled::note`] of an occurrence now: the occurrences without a line,
/// when this one is to be logged.
fn note(failures: &Mutex<Throttled>) -> Option<u64> {
    failures
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .note(Instant::now())
}

#[derive(Serialize)]
struct JwkSet {
    keys: Vec<Jwk>,
}

#[derive(Serialize)]
struct Jwk {
    kty: &'static str,
    crv: &'static str,
    x: String,
    y: String,
    kid: String,
    alg: &'static str,
    r#use: &'static str,
}

/// The JWK of `key`; `None` when its algorithm is not the issuer's or its
/// stored bytes are not a key of that algorithm.
fn jwk(key: IssuerKeyVersion) -> Option<Jwk> {
    let algorithm = Algorithm::from_name(&key.algorithm)?;
    let crv = match algorithm {
        Algorithm::Es256 => "P-256",
        Algorithm::Es384 => "P-384",
        _ => return None,
    };
    let coordinates = issuer_key_coordinates(algorithm, &key.public_key)?;
    let (x, y) = coordinates.split_at(coordinates.len() / 2);
    Some(Jwk {
        kty: "EC",
        crv,
        x: base64url::encode(x),
        y: base64url::encode(y),
        kid: key.kid,
        alg: algorithm.name(),
        r#use: "sig",
    })
}

/// A 503 no cache may keep, never an older answer.
fn unavailable() -> Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        [(header::CACHE_CONTROL, "no-store")],
    )
        .into_response()
}

/// `GET /.well-known/jwks.json`: see the module docs.
pub(crate) async fn serve(State(state): State<JwksState>) -> Response {
    let Ok(reading) = Arc::clone(&state.reads).try_acquire_owned() else {
        let mut response = unavailable();
        response
            .headers_mut()
            .insert(header::RETRY_AFTER, header::HeaderValue::from_static("1"));
        return response;
    };
    // A task of its own: the request may be dropped (a client that goes
    // away), and the place is held until the read has ended.
    let pool = state.pool.clone();
    let read = tokio::spawn(async move {
        let _reading = reading;
        let read = registry::list_published_issuer_keys(&pool, READ_BOUND);
        tokio::time::timeout(READ_BOUND * 2, read).await
    });
    let failure = match read.await {
        Ok(Ok(Ok(rows))) => Ok(rows),
        Ok(Ok(Err(err))) => Err(err.to_string()),
        Ok(Err(_)) => Err("not read in time".to_owned()),
        Err(err) => Err(err.to_string()),
    };
    let rows = match failure {
        Ok(rows) => rows,
        Err(err) => {
            if let Some(unlogged) = note(&state.failed_reads) {
                tracing::warn!(
                    unlogged,
                    "the issuer keys could not be read for the JWKS: {err}"
                );
            }
            return unavailable();
        }
    };
    let mut keys = Vec::with_capacity(rows.len());
    for row in rows {
        let kid = row.kid.clone();
        // A set short of a key would refuse the tokens it signed: none is.
        let Some(key) = jwk(row) else {
            if let Some(unlogged) = note(&state.unreadable_keys) {
                tracing::error!(
                    alert = "jwks.key_unreadable",
                    kid,
                    unlogged,
                    "a published issuer key is not an ES256 or ES384 public key; \
                     the JWKS is not served"
                );
            }
            return unavailable();
        };
        keys.push(key);
    }
    (
        [(header::CACHE_CONTROL, "public, max-age=300")],
        Json(JwkSet { keys }),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use std::time::UNIX_EPOCH;

    use axum::{body::Body, http::Request};
    use sqlx::postgres::PgPoolOptions;
    use tower::ServiceExt;

    use super::*;
    use crate::persistence::registry::{SigningState, Status};

    /// A pool that never connects: port 1 of the loopback refuses.
    fn unreachable_pool() -> PgPool {
        PgPoolOptions::new()
            .acquire_timeout(Duration::from_secs(1))
            .connect_lazy("postgres://nobody@127.0.0.1:1/none")
            .unwrap()
    }

    async fn get(state: JwksState) -> Response {
        axum::Router::new()
            .route(PATH, axum::routing::get(serve))
            .with_state(state)
            .oneshot(Request::get(PATH).body(Body::empty()).unwrap())
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn an_unreadable_store_is_503_and_not_cached() {
        let response = get(JwksState::new(unreachable_pool())).await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        assert!(!response.headers().contains_key(header::RETRY_AFTER));
    }

    #[tokio::test]
    async fn a_read_over_the_bound_is_refused_at_once() {
        let state = JwksState::new(unreachable_pool());
        let all = u32::try_from(state.reads.available_permits()).unwrap();
        let held = state.reads.clone().acquire_many_owned(all).await.unwrap();
        let response = get(state).await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(response.headers()[header::RETRY_AFTER], "1");
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        drop(held);
    }

    #[test]
    fn a_small_pool_reads_less_at_once() {
        for (connections, reads) in [(1, 1), (3, 1), (4, 1), (5, 2), (7, 4), (100, 4)] {
            assert_eq!(reads_for(connections), reads, "{connections}");
        }
    }

    #[test]
    fn a_row_that_is_no_issuer_key_has_no_jwk() {
        for algorithm in ["ES256", "EdDSA", "RS256", "es256", ""] {
            let row = IssuerKeyVersion {
                kid: "issuer-1".into(),
                algorithm: algorithm.into(),
                public_key: vec![1, 2, 3],
                signing_key_reference: "key.pem".into(),
                published_at: UNIX_EPOCH,
                activate_after: UNIX_EPOCH,
                signing_state: SigningState::Standby,
                valid_until: None,
                status: Status::Enabled,
                revision: 1,
            };
            assert!(jwk(row).is_none(), "{algorithm}");
        }
    }
}
