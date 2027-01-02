//! `POST /oauth/token`, the reusable workload exchange on the public
//! listener (M2 WP6; `docs/contracts/public-api.md`, section 2.1). Only a
//! token-issuing replica, one with a signing key directory, serves it.
//!
//! One request: its body is read, under the listener's bounds; then a permit
//! is taken, so a client that sends slowly holds none; the request is parsed
//! ([`crate::oauth_token`]); the proof is verified at the selected source
//! ([`SourceVerifier`], which takes `uploaded_jwks` and `oidc_discovery`
//! sources, the latter's keys fetched); and
//! [`finalize`](crate::finalize::finalize) decides, records and signs.
//!
//! As many exchanges run at once as the exchange pool has connections; one
//! past that is 503 at once. The verification of the proof and the
//! transaction each run in a task of their own that holds the permit until it
//! ends, also when the caller leaves. A quarter of the permits, one at least,
//! may wait for the fetch of one source's keys.
//!
//! A transaction that had inserted its record is not retried. One whose
//! authority read failed as a retry is retried once.

use std::{
    ffi::OsString,
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, SystemTime},
};

use aws_lc_rs::digest::{SHA256, digest};
use axum::{
    Router,
    body::to_bytes,
    extract::{Request, State},
    http::{
        HeaderMap, StatusCode, Uri,
        header::{ALLOW, CACHE_CONTROL},
        uri::Scheme,
    },
    response::{IntoResponse, Response},
    routing::{any, post},
};
use skyoauth_core::{finish::FinishRefusal, opaque::Opaque};
use sqlx::PgPool;
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore, oneshot},
    time::{Instant, timeout_at},
};

use crate::{
    egress::Egress,
    fetched_keys::FetchedKeys,
    finalize::{Exchange, FinalizeError, Issuance, Issued, finalize_until},
    http_bounds::Throttled,
    ids::{IdGenerator, IdKind, RandomIds},
    jws::ClockSkew,
    oauth_token::{
        ExchangeRequest, MAX_BODY_BYTES, RetryAfter, TokenError, TokenResponse,
        parse_exchange_request,
    },
    persistence::registry::IssuanceRecordError,
    verifier::{SourceEvidence, SourceVerifier, VerifyError},
};

/// The route's path.
pub const PATH: &str = "/oauth/token";

/// The setting of the instance's issuer URL.
pub const ISSUER_URL_VAR: &str = "SKYOAUTH_ISSUER_URL";

/// The longest issuer URL.
const MAX_ISSUER_URL_BYTES: usize = 1024;

/// The issuer URL of the value of [`ISSUER_URL_VAR`], used verbatim as the
/// tokens' `iss`: an `https` URL of at most 1024 bytes with a host, a port
/// from 1 to 65535 if it names one, the characters of a URI (RFC 3986) and
/// complete percent escapes, without user information, a query or a
/// fragment, and with no `[` or `]` in its path.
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
    if url.len() > MAX_ISSUER_URL_BYTES {
        return Err("must be at most 1024 bytes");
    }
    if url.contains(['?', '#']) {
        return Err("must have no query or fragment");
    }
    let of_a_uri =
        |byte: u8| byte.is_ascii_alphanumeric() || b"-._~:/[]@!$&'()*+,;=%".contains(&byte);
    let escapes_complete = url.split('%').skip(1).all(|after| {
        after.len() >= 2 && after.bytes().take(2).all(|byte| byte.is_ascii_hexdigit())
    });
    if !url.bytes().all(of_a_uri) || !escapes_complete {
        return Err("must be an https URL");
    }
    let parsed: Uri = url.parse().map_err(|_| "must be an https URL")?;
    let host = parsed.host().unwrap_or_default();
    let normalized = url::Url::parse(&url).map_err(|_| "must be an https URL")?;
    if !url.starts_with("https://") || parsed.scheme() != Some(&Scheme::HTTPS) || host.is_empty() {
        return Err("must be an https URL");
    }
    // Only a host takes them (RFC 3986), and a client would escape them here.
    if parsed.path().contains(['[', ']']) {
        return Err("must have no [ or ] in its path");
    }
    // A client removes `.` and `..` segments, escaped ones too, and would ask
    // for another path than this one.
    if normalized.path() != parsed.path() {
        return Err("must have no . or .. path segment");
    }
    let authority = parsed
        .authority()
        .map_or("", |authority| authority.as_str());
    if authority.contains('@') {
        return Err("must have no user information");
    }
    // `Uri` takes any text after the host's colon, and `Url` takes none and 0.
    let port = authority.strip_prefix(host).unwrap_or(authority);
    let numbered = |digits: &str| {
        digits.bytes().all(|byte| byte.is_ascii_digit())
            && digits.parse::<u16>().is_ok_and(|port| port > 0)
    };
    if !port.is_empty() && !port.strip_prefix(':').is_some_and(numbered) {
        return Err("must have a port from 1 to 65535");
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
    /// For the log lines of exchanges past the bound, and of records not
    /// written for want of a sink or for its backlog.
    full: Mutex<Throttled>,
    unrecorded: Mutex<Throttled>,
}

/// The router of [`PATH`], exchanging on `pool`, the exchange role's, as
/// many at once as it has connections, with issuers' keys fetched with
/// `egress`.
pub fn router(pool: PgPool, issuance: Option<Arc<Issuance>>, egress: Egress) -> Router {
    let concurrent = pool.options().get_max_connections() as usize;
    let fetched = FetchedKeys::new(pool.clone(), egress, (concurrent / 4).max(1));
    let route = TokenRoute {
        pool,
        issuance,
        permits: Arc::new(Semaphore::new(concurrent)),
        verifier: SourceVerifier::new().with_fetched_keys(fetched),
        ids: RandomIds::new(),
        full: Mutex::default(),
        unrecorded: Mutex::default(),
    };
    Router::new()
        .route(PATH, post(exchange).fallback(not_post))
        .with_state(Arc::new(route))
}

/// The router of [`PATH`] on a replica that issues no token: 404, not to be
/// stored either (ERR-051).
pub fn unserved() -> Router {
    let not_served = || async { (StatusCode::NOT_FOUND, [(CACHE_CONTROL, "no-store")]) };
    Router::new().route(PATH, any(not_served))
}

/// 405 for another method, not to be stored either (ERR-051).
async fn not_post() -> impl IntoResponse {
    (
        StatusCode::METHOD_NOT_ALLOWED,
        [(ALLOW, "POST"), (CACHE_CONTROL, "no-store")],
    )
}

/// [`Throttled::note`] of an occurrence now.
fn note(occurrences: &Mutex<Throttled>) -> Option<u64> {
    occurrences
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .note(Instant::now())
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

/// The longest an exchange waits for its verification and to begin its
/// transaction, their connections included. With the body's 10 s, and the
/// transaction's own deadline after it, it stays inside the public listener's
/// 30 s for a handler, so the answer is the route's own.
const EXCHANGE_BUDGET: Duration = Duration::from_secs(15);

/// 503, to be tried again after a second.
const UNAVAILABLE: TokenError = TokenError::TemporarilyUnavailable(RetryAfter::MIN);

impl TokenRoute {
    async fn answer(
        self: &Arc<Self>,
        headers: &HeaderMap,
        query: Option<&str>,
        body: &[u8],
    ) -> Result<TokenResponse, TokenError> {
        let permit = Arc::clone(&self.permits).try_acquire_owned().map_err(|_| {
            if let Some(unlogged) = note(&self.full) {
                tracing::warn!(unlogged, "no token: as many exchanges run as may at once");
            }
            UNAVAILABLE
        })?;
        let permit = Arc::new(permit);
        let request = parse_exchange_request(headers, query, body)?;
        let issuance = self.issuance.as_ref().ok_or(UNAVAILABLE)?;
        self.issue(&request, issuance, &permit).await
    }

    /// Verifies the request's proof at its source, in a task of its own with
    /// the permit: a caller that leaves does not cut the read off, which
    /// would free the permit while the server still works on it. The wait
    /// for a connection does end.
    async fn verified(
        self: &Arc<Self>,
        request: &ExchangeRequest,
        now: SystemTime,
        permit: &Arc<OwnedSemaphorePermit>,
    ) -> Result<SourceEvidence, TokenError> {
        let (mut reply, answer) = oneshot::channel();
        let route = Arc::clone(self);
        let source = request.trust_source().to_owned();
        let proof = request.proof().to_owned();
        let permit = Arc::clone(permit);
        tokio::spawn(async move {
            let acquire = async {
                tokio::select! {
                    biased;
                    () = reply.closed() => Err(sqlx::Error::PoolClosed),
                    connection = route.pool.acquire() => connection,
                }
            };
            let verified = route
                .verifier
                .verify_acquired(acquire, &source, &proof, now, ClockSkew::DEFAULT)
                .await;
            drop(permit);
            // A caller that left gets nothing.
            let _ = reply.send(verified);
        });
        answer
            .await
            .map_err(|_| {
                tracing::error!("no token: the verification was stopped");
                UNAVAILABLE
            })?
            .map_err(|err| unverified(&err))
    }

    /// Verifies the request's proof and finalizes the exchange.
    async fn issue(
        self: &Arc<Self>,
        request: &ExchangeRequest,
        issuance: &Arc<Issuance>,
        permit: &Arc<OwnedSemaphorePermit>,
    ) -> Result<TokenResponse, TokenError> {
        let skew = ClockSkew::DEFAULT;
        // Only what comes before the transaction is cut off at the budget:
        // dropped later, the request would lose a token already recorded.
        let begin_by = Instant::now() + EXCHANGE_BUDGET;
        let verified = timeout_at(begin_by, self.verified(request, (issuance.clock)(), permit))
            .await
            .map_err(|_| {
                tracing::warn!("no token: the proof was not verified in time");
                UNAVAILABLE
            })??;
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
            let finalized = finalize_until(
                Some(begin_by),
                self.pool.clone(),
                Arc::clone(issuance),
                exchange,
                Arc::clone(permit),
            )
            .await;
            match finalized {
                Ok(issued) => return answered(issued),
                Err(FinalizeError::Authority(err)) if err.is_retry() && !retried => {
                    retried = true;
                }
                // No sink, or its backlog is full: every exchange is refused
                // until an operator acts, so one line names which.
                Err(FinalizeError::Record(
                    err @ (IssuanceRecordError::NoSink | IssuanceRecordError::Backlog(_)),
                )) => {
                    if let Some(unlogged) = note(&self.unrecorded) {
                        tracing::error!(unlogged, "no token: {err}");
                    }
                    return Err(UNAVAILABLE);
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
        VerifyError::Store(_) | VerifyError::Deadline => {
            tracing::warn!("no token: {err}");
            UNAVAILABLE
        }
        // The fetch logs its failures, once per source and interval.
        VerifyError::KeysUnavailable => {
            tracing::debug!("no token: {err}");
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
        // The token's own lifetime passed while it waited, not the proof's
        // or the grant's, which are refused before it.
        FinalizeError::Finish(FinishRefusal::Expired) => UNAVAILABLE,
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
    use skyoauth_core::{exchange::GrantRefusal, finish::FinishRefusal};

    use super::{
        FinalizeError, IssuanceRecordError, TokenError, UNAVAILABLE, VerifyError, issuer_url,
        refused, signing_input_sha256, unverified,
    };

    /// A fault of the server's is never the proof's: `invalid_grant` would
    /// tell the client to discard a good one.
    #[test]
    fn each_failure_has_its_answer() {
        let store = || sqlx::Error::PoolTimedOut;
        for err in [
            FinalizeError::KeyUnavailable,
            FinalizeError::Record(IssuanceRecordError::NoSink),
            FinalizeError::Store(store()),
            FinalizeError::Commit(store()),
            FinalizeError::Deadline,
            FinalizeError::Stopped,
            FinalizeError::Expired,
        ] {
            assert_eq!(refused(&err), UNAVAILABLE, "{err}");
        }
        assert_eq!(unverified(&VerifyError::from(store())), UNAVAILABLE);
        assert_eq!(unverified(&VerifyError::KeysUnavailable), UNAVAILABLE);
        assert_eq!(
            unverified(&VerifyError::KeysRefused),
            TokenError::InvalidGrant
        );
        for (err, answer) in [
            (
                FinalizeError::Finish(FinishRefusal::Target),
                TokenError::InvalidTarget,
            ),
            (FinalizeError::SingleUse, TokenError::InvalidGrant),
            (FinalizeError::RunUnidentified, TokenError::InvalidGrant),
            (FinalizeError::Finish(FinishRefusal::Expired), UNAVAILABLE),
            (
                FinalizeError::Finish(FinishRefusal::Grant(GrantRefusal::Expired)),
                TokenError::InvalidGrant,
            ),
        ] {
            assert_eq!(refused(&err), answer, "{err}");
        }
    }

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
            "https://[::1]:65535",
            "https://auth.example/a%20b",
            "https://auth.example/a.b/..c/d",
            "https://auth.example/caf%c3%a9",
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
            "https://auth.example:abc",
            "https://auth.example:65536",
            "https://auth.example:",
            "https://auth.example:0",
            "https://auth.example:+1",
            "https://[::1]:",
            "https://auth.example/a%2",
            "https://auth.example/%zz",
            "https://auth.example/<a>",
            "https://auth.example/\"",
            "https://auth.example\\a",
            "https://user@auth.example",
            "https://auth.example?",
            "https://auth.example/?a=1",
            "https://auth.example/#",
            "https://auth.example/ a",
            "https://auth.example/a/../b",
            "https://auth.example/a/%2e%2e/b",
            "https://auth.example/a/.",
            "https://auth.example\n",
            "https://auth.example/a.b/..c/[d]",
            "https://auth.example/]",
        ] {
            assert!(issuer_url(Some(url.into())).is_err(), "{url:?}");
        }
        let long = format!("https://auth.example/{}", "a".repeat(1004));
        assert!(issuer_url(Some(long.into())).is_err());
        assert!(issuer_url(None).is_err());
    }
}
