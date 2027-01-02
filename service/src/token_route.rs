//! `POST /oauth/token`, the reusable workload exchange on the public
//! listener (M2 WP6; `docs/contracts/public-api.md`, section 2.1). Only a
//! token-issuing replica, one with a signing key directory, serves it.
//!
//! One request: its body is read, under the listener's bounds; then a permit
//! is taken, so a client that sends slowly holds none; the request is parsed
//! ([`crate::oauth_token`]); the proof is verified at the selected source
//! ([`SourceVerifier`], which takes `uploaded_jwks` sources only); and
//! [`finalize`] decides, records and signs.
//!
//! As many exchanges run at once as the exchange pool has connections; one
//! past that is 503 at once. The permit is held until the transaction's own
//! task ends, also when the caller leaves.
//!
//! A transaction that had inserted its record is not retried. One whose
//! authority read failed as a retry is retried once.

use std::{ffi::OsString, sync::Arc};

use aws_lc_rs::digest::{SHA256, digest};
use axum::{
    Router,
    body::to_bytes,
    extract::{Request, State},
    http::{HeaderMap, Uri, uri::Scheme},
    response::{IntoResponse, Response},
    routing::post,
};
use skyoauth_core::{finish::FinishRefusal, opaque::Opaque};
use sqlx::PgPool;
use tokio::sync::Semaphore;

use crate::{
    finalize::{Exchange, FinalizeError, Issuance, Issued, finalize},
    ids::{IdGenerator, IdKind, RandomIds},
    jws::ClockSkew,
    oauth_token::{MAX_BODY_BYTES, RetryAfter, TokenError, TokenResponse, parse_exchange_request},
    verifier::{SourceVerifier, VerifyError},
};

/// The route's path.
pub const PATH: &str = "/oauth/token";

/// The setting of the instance's issuer URL.
pub const ISSUER_URL_VAR: &str = "SKYOAUTH_ISSUER_URL";

/// The issuer URL of the value of [`ISSUER_URL_VAR`], used verbatim as the
/// tokens' `iss`: an `https` URL with a host, without user information, a
/// query or a fragment.
///
/// # Errors
///
/// What is wrong with it, without the value.
pub fn issuer_url(value: Option<OsString>) -> Result<String, &'static str> {
    let url = value
        .filter(|url| !url.is_empty())
        .ok_or("is required with a signing key directory")?
        .into_string()
        .map_err(|_| "must be an https URL")?;
    if !url.bytes().all(|byte| (0x21..=0x7E).contains(&byte)) {
        return Err("must be an https URL");
    }
    if url.contains(['?', '#']) {
        return Err("must have no query or fragment");
    }
    let parsed: Uri = url.parse().map_err(|_| "must be an https URL")?;
    let host = parsed.host().unwrap_or_default();
    if !url.starts_with("https://") || parsed.scheme() != Some(&Scheme::HTTPS) || host.is_empty() {
        return Err("must be an https URL");
    }
    if parsed
        .authority()
        .is_some_and(|authority| authority.as_str().contains('@'))
    {
        return Err("must have no user information");
    }
    Ok(url)
}

struct TokenRoute {
    /// The exchange role's pool.
    pool: PgPool,
    /// `None` on a replica that loaded no key: it answers 503.
    issuance: Option<Arc<Issuance>>,
    permits: Arc<Semaphore>,
    verifier: SourceVerifier,
    ids: RandomIds,
}

/// The router of [`PATH`], exchanging on `pool`, the exchange role's, at
/// most `concurrent` at once.
pub fn router(pool: PgPool, concurrent: u32, issuance: Option<Arc<Issuance>>) -> Router {
    let route = TokenRoute {
        pool,
        issuance,
        permits: Arc::new(Semaphore::new(concurrent as usize)),
        verifier: SourceVerifier::new(),
        ids: RandomIds::new(),
    };
    Router::new()
        .route(PATH, post(exchange))
        .with_state(Arc::new(route))
}

async fn exchange(State(route): State<Arc<TokenRoute>>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    // A body that cannot be read is parsed as empty, which answers for the
    // query's `resource` and refuses the rest.
    let body = to_bytes(body, MAX_BODY_BYTES).await.unwrap_or_default();
    match route.answer(&parts.headers, parts.uri.query(), &body).await {
        Ok(response) => response.into_response(),
        Err(error) => error.into_response(),
    }
}

/// 503, to be tried again after a second.
const UNAVAILABLE: TokenError = TokenError::TemporarilyUnavailable(RetryAfter::MIN);

impl TokenRoute {
    async fn answer(
        &self,
        headers: &HeaderMap,
        query: Option<&str>,
        body: &[u8],
    ) -> Result<TokenResponse, TokenError> {
        let permit = Arc::clone(&self.permits)
            .try_acquire_owned()
            .map_err(|_| UNAVAILABLE)?;
        let permit = Arc::new(permit);
        let request = parse_exchange_request(headers, query, body)?;
        let issuance = self.issuance.as_ref().ok_or(UNAVAILABLE)?;
        let skew = ClockSkew::DEFAULT;
        let verified = self
            .verifier
            .verify(
                &self.pool,
                request.trust_source(),
                request.proof(),
                (issuance.clock)(),
                skew,
            )
            .await
            .map_err(|err| unverified(&err))?;
        let proof_signing_input_sha256 = signing_input_sha256(request.proof());
        let mut retried = false;
        loop {
            let exchange = Exchange {
                request: request.to_core(),
                evidence: verified.to_core().map_err(|_| TokenError::InvalidGrant)?,
                jti: Opaque::new(self.new_id(IdKind::AccessToken)?.into_bytes()),
                snapshot_id: self.new_id(IdKind::PolicyRevision)?,
                skew: i64::try_from(skew.seconds()).map_err(|_| UNAVAILABLE)?,
                proof_signing_input_sha256,
            };
            let finalized = finalize(
                self.pool.clone(),
                Arc::clone(issuance),
                exchange,
                Arc::clone(&permit),
            )
            .await;
            match finalized {
                Ok(issued) => return answered(issued),
                Err(FinalizeError::Authority(err)) if err.is_retry() && !retried => {
                    retried = true;
                }
                Err(err) => return Err(refused(&err)),
            }
        }
    }

    fn new_id(&self, kind: IdKind) -> Result<String, TokenError> {
        self.ids.new_id(kind).map_err(|err| {
            tracing::error!("no ID for an exchange: {err}");
            UNAVAILABLE
        })
    }
}

/// The SHA-256 of a verified proof's signing input, everything before its
/// signature ([`Exchange::proof_signing_input_sha256`]).
fn signing_input_sha256(proof: &str) -> [u8; 32] {
    let input = proof.rsplit_once('.').map_or(proof, |(input, _)| input);
    let mut sha256 = [0; 32];
    sha256.copy_from_slice(digest(&SHA256, input.as_bytes()).as_ref());
    sha256
}

fn answered(issued: Issued) -> Result<TokenResponse, TokenError> {
    u32::try_from(issued.expires_in)
        .ok()
        .and_then(|expires_in| {
            TokenResponse::new(issued.token.into_string(), expires_in, &issued.scopes).ok()
        })
        .ok_or_else(|| {
            tracing::error!("a signed token makes no well-formed response");
            UNAVAILABLE
        })
}

/// The answer for a proof that was not verified.
fn unverified(err: &VerifyError) -> TokenError {
    match err {
        VerifyError::Store(_) => {
            tracing::warn!("no token: {err}");
            UNAVAILABLE
        }
        VerifyError::StoredData => {
            tracing::warn!("no token: {err}");
            TokenError::InvalidGrant
        }
        _ => {
            tracing::debug!("no token: {err}");
            TokenError::InvalidGrant
        }
    }
}

/// The answer for an exchange that [`finalize`] gave no token.
fn refused(err: &FinalizeError) -> TokenError {
    let answer = match err {
        FinalizeError::Refused(refusal) => TokenError::for_refusal(refusal).unwrap_or(UNAVAILABLE),
        FinalizeError::Finish(FinishRefusal::Target) => TokenError::InvalidTarget,
        FinalizeError::Finish(_) | FinalizeError::SingleUse | FinalizeError::RunUnidentified => {
            TokenError::InvalidGrant
        }
        FinalizeError::RateLimited { retry_after } => {
            TokenError::RateLimited(RetryAfter::clamped(*retry_after))
        }
        _ => UNAVAILABLE,
    };
    match err {
        // A permitted exchange that cannot be signed is a fault here.
        FinalizeError::Unsignable(_) | FinalizeError::Encode(_) => {
            tracing::error!("no token: {err}");
        }
        _ if answer == UNAVAILABLE => tracing::warn!("no token: {err}"),
        _ => tracing::debug!("no token: {err}"),
    }
    answer
}

#[cfg(test)]
mod tests {
    use super::{issuer_url, signing_input_sha256};

    /// Two forms of one proof's signature are one proof to the limit.
    #[test]
    fn a_proof_is_counted_without_its_signature() {
        let one = signing_input_sha256("eyJhIjoxfQ.eyJiIjoyfQ.c2lnMQ");
        assert_eq!(one, signing_input_sha256("eyJhIjoxfQ.eyJiIjoyfQ.c2lnMg"));
        assert_ne!(one, signing_input_sha256("eyJhIjoxfQ.eyJiIjozfQ.c2lnMQ"));
    }

    #[test]
    fn an_issuer_url_is_https_without_query_or_fragment() {
        for url in [
            "https://auth.example",
            "https://auth.example:8443/tenant/",
            "https://[::1]/",
        ] {
            assert_eq!(issuer_url(Some(url.into())).as_deref(), Ok(url));
        }
        for url in [
            "",
            "auth.example",
            "http://auth.example",
            "HTTPS://auth.example",
            "https://",
            "https://:443",
            "https://user@auth.example",
            "https://auth.example?",
            "https://auth.example/?a=1",
            "https://auth.example/#",
            "https://auth.example/ a",
            "https://auth.example\n",
        ] {
            assert!(issuer_url(Some(url.into())).is_err(), "{url:?}");
        }
        assert!(issuer_url(None).is_err());
    }
}
