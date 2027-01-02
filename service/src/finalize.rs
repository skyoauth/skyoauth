//! The finalize transaction of a workload exchange (M2 WP6; the decision
//! record, "Authority locks"; `docs/proposals/issuance-log.md`, "Issuance"):
//! [`finalize`] decides, records and signs one access token on the exchange
//! role's pool, and gives the token out only after a confirmed commit.
//! The token route ([`crate::token_route`]) calls it.
//!
//! It finishes reusable exchanges only: a single-use proof is consumed and
//! finished by a later part (WP9).
//!
//! # The order
//!
//! In one `READ COMMITTED` transaction:
//!
//! 1. the authority read, which takes the instance and tenant keys shared
//!    ([`read_authority`]);
//! 2. the core's decision on it ([`decide_exchange`]);
//! 3. the row of the loaded key: it must still be the active, enabled key,
//!    in its validity ([`FinalizeError::KeyUnavailable`] otherwise, with an
//!    alert). A write of a key holds the instance key exclusive, which
//!    migration `0025` enforces, so the row does not change before the
//!    commit;
//!    then, for a GitHub binding, the run its claims name
//!    ([`FinalizeError::RunUnidentified`] without one), and the re-exchange
//!    limit of the proof ([`FinalizeError::RateLimited`]);
//! 4. the policy snapshot ([`resolve_policy_revision`]);
//! 5. the issuance record ([`record_issuance`]), with the digest of the
//!    signing input the token will have;
//! 6. the signing audiences ([`read_wif_audiences`]);
//! 7. the key's row again, for a validity that ended during the waits above;
//!    then, after all these waits, the final clock, the core's finalizer and
//!    the signature, which the signer makes only of the recorded digest;
//! 8. the commit, unless the deadline has passed.
//!
//! # Bounds and outcomes
//!
//! The client gives the transaction [`FINALIZE_DEADLINE`], from its `BEGIN`
//! to its `COMMIT`; the authority read bounds each statement and pause on
//! the server. A token whose commit was not confirmed, by an error or by the
//! deadline, is dropped: the record may exist, which over-reports. So is one
//! confirmed after the deadline. The work
//! runs in its own task, so a caller that stops waiting does not cancel it
//! between the insert and the commit; one that left before the `BEGIN` gets
//! no transaction ([`FinalizeError::Abandoned`]).

use std::{
    fmt,
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use skyoauth_core::{
    binding::Claim,
    exchange::{
        Authority, BindingProfile, Decision, Dependencies, ExchangeRequest, Proof, Refusal,
        ReplayFacts, VerifiedEvidence, decide_exchange,
    },
    finish::{FinishRefusal, finish_reusable},
    issuance::{SigningAlgorithm, SigningRules, Unsignable, check_signable},
    opaque::{Jti, Microseconds, Opaque, ScopeToken},
};
use sqlx::{Connection, PgConnection, PgPool};
use tokio::{
    sync::oneshot,
    time::{Instant, timeout_at},
};

use crate::{
    http_bounds::Throttled,
    jwk::Algorithm,
    persistence::{
        self,
        registry::{
            AuthorityError, AuthorityKeys, FINALIZE_DEADLINE, GithubRun, IssuanceBound,
            IssuanceRecordError, MAX_ENVELOPE_INTEGER, NewIssuanceRecord, PolicyRevisionError,
            UploadedKey, issuer_key_may_sign, read_authority, read_wif_audiences, record_issuance,
            resolve_policy_revision,
        },
    },
    reexchange_limit::ReexchangeLimit,
    signer::{EncodeError, SignError, SignedToken, SigningKey},
};

/// What a token-issuing replica signs with, the same for every exchange, and
/// what it counts across them.
pub struct Issuance {
    /// The loaded active key.
    pub key: SigningKey,
    /// The instance's issuer URL, the tokens' `iss`.
    pub issuer: String,
    /// The backlog bound on undelivered issuance records.
    pub bound: IssuanceBound,
    /// The application's clock.
    pub clock: Box<dyn Fn() -> SystemTime + Send + Sync>,
    reexchanges: ReexchangeLimit,
    cannot_sign: Mutex<Throttled>,
}

impl Issuance {
    /// An issuance with nothing counted yet.
    #[must_use]
    pub fn new(
        key: SigningKey,
        issuer: String,
        bound: IssuanceBound,
        clock: Box<dyn Fn() -> SystemTime + Send + Sync>,
    ) -> Self {
        Self {
            key,
            issuer,
            bound,
            clock,
            reexchanges: ReexchangeLimit::default(),
            cannot_sign: Mutex::default(),
        }
    }
}

/// One exchange, its proof already verified.
pub struct Exchange {
    /// The request.
    pub request: ExchangeRequest,
    /// The evidence verified at the request's source.
    pub evidence: VerifiedEvidence,
    /// The token's `jti`, new.
    pub jti: Jti,
    /// The ID of the policy snapshot's row if one is inserted, new.
    pub snapshot_id: String,
    /// The clock skew, in seconds.
    pub skew: i64,
    /// The SHA-256 of the presented proof's JWS signing input, its
    /// `header.payload` as sent, which its re-exchanges are counted by. Not
    /// of the whole proof: a signature has more than one accepted form
    /// (ECDSA's high and low `s`), which would give its holder two counts.
    pub proof_signing_input_sha256: [u8; 32],
}

/// Why no token was given out. Neither `Display` nor `Debug` names a value
/// of the request or of a row.
pub enum FinalizeError {
    /// The decision refused the exchange.
    Refused(Refusal),
    /// The proof is single-use, which no finalizer here finishes yet.
    SingleUse,
    /// The loaded key is no longer the one that may sign.
    KeyUnavailable,
    /// The finalizer refused at the final clock.
    Finish(FinishRefusal),
    /// The permitted claims break a signing rule.
    Unsignable(Unsignable),
    /// The claims cannot be encoded.
    Encode(EncodeError),
    /// No signature was made.
    Sign(SignError),
    /// The authority could not be read.
    Authority(AuthorityError),
    /// The policy snapshot could not be resolved.
    Snapshot(PolicyRevisionError),
    /// No record was written.
    Record(IssuanceRecordError),
    /// A statement of the transaction's own failed.
    Store(sqlx::Error),
    /// The commit failed or its outcome is unknown.
    Commit(sqlx::Error),
    /// The client's deadline passed; the outcome may be unknown.
    Deadline,
    /// The task that ran the transaction was stopped.
    Stopped,
    /// The caller stopped waiting before a transaction began.
    Abandoned,
    /// No transaction was begun in the time its caller had for one.
    Late,
    /// The proof was exchanged too often; one is admitted again after
    /// `retry_after`.
    RateLimited { retry_after: Duration },
    /// A GitHub exchange whose claims name no run.
    RunUnidentified,
    /// The token expired while its record was committed, which it was.
    Expired,
}

impl FinalizeError {
    /// A short name, with no value of the request or of a row.
    fn kind(&self) -> &'static str {
        match self {
            Self::Refused(_) => "the decision refused the exchange",
            Self::SingleUse => "a single-use proof cannot be finished yet",
            Self::KeyUnavailable => "the loaded signing key may not sign",
            Self::Finish(_) => "the finalizer refused the exchange",
            Self::Unsignable(_) => "the permitted claims break a signing rule",
            Self::Encode(_) => "the claims cannot be encoded",
            Self::Sign(_) => "no signature was made",
            Self::Authority(_) => "the authority could not be read",
            Self::Snapshot(_) => "the policy snapshot could not be resolved",
            Self::Record(_) => "no issuance record was written",
            Self::Store(_) => "a statement of the finalize transaction failed",
            Self::Commit(_) => "the commit was not confirmed",
            Self::Deadline => "the finalize transaction passed its deadline",
            Self::Stopped => "the finalize transaction was stopped",
            Self::Abandoned => "the caller left before a transaction began",
            Self::Late => "no transaction was begun in time",
            Self::RateLimited { .. } => "the proof was exchanged too often",
            Self::RunUnidentified => "the claims of a GitHub exchange name no run",
            Self::Expired => "the token expired before it could be given",
        }
    }
}

impl fmt::Display for FinalizeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.kind())
    }
}

impl fmt::Debug for FinalizeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("FinalizeError").field(&self.kind()).finish()
    }
}

impl std::error::Error for FinalizeError {}

impl From<sqlx::Error> for FinalizeError {
    fn from(err: sqlx::Error) -> Self {
        Self::Store(err)
    }
}

/// A signed access token and what an answer says of it.
pub struct Issued {
    /// The token.
    pub token: SignedToken,
    /// `exp` less the later of `iat` and the clock's second after the
    /// commit, at least 1 (RFC 6749, section 5.1: counted from the answer).
    pub expires_in: i64,
    /// Its scopes, as signed.
    pub scopes: Vec<ScopeToken>,
}

impl fmt::Debug for Issued {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Issued").finish_non_exhaustive()
    }
}

/// Finalizes `exchange` on `pool`, the exchange role's, and returns its
/// signed token once the transaction that recorded it has committed (see the
/// module docs).
///
/// `held` is dropped when the work ends, which is after this future when its
/// caller stops waiting: a caller bounding its concurrent exchanges passes
/// its permit.
///
/// # Errors
///
/// [`FinalizeError`]. No token is given out with any of them.
pub async fn finalize<H: Send + 'static>(
    pool: PgPool,
    issuance: Arc<Issuance>,
    exchange: Exchange,
    held: H,
) -> Result<Issued, FinalizeError> {
    finalize_until(None, pool, issuance, exchange, held).await
}

/// [`finalize`], with no transaction begun after `begin_by`
/// ([`FinalizeError::Late`]). One begun before it runs to its own deadline,
/// so a caller that bounds its wait does not drop a token already recorded.
pub(crate) async fn finalize_until<H: Send + 'static>(
    begin_by: Option<Instant>,
    pool: PgPool,
    issuance: Arc<Issuance>,
    exchange: Exchange,
    held: H,
) -> Result<Issued, FinalizeError> {
    let (reply, answer) = oneshot::channel();
    tokio::spawn(async move {
        let mut reply = reply;
        let result = bounded(&pool, &issuance, exchange, begin_by, &mut reply).await;
        drop(held);
        // A caller that left gets nothing.
        let _ = reply.send(result);
    });
    answer.await.unwrap_or(Err(FinalizeError::Stopped))
}

/// The transaction on one connection of `pool`, under the client's deadline.
/// A connection cut off by it is closed: it may be in the middle of a
/// statement. None begins once `reply` shows the caller left or `begin_by`
/// has passed, which also ends the wait for a connection.
async fn bounded(
    pool: &PgPool,
    issuance: &Issuance,
    exchange: Exchange,
    begin_by: Option<Instant>,
    reply: &mut oneshot::Sender<Result<Issued, FinalizeError>>,
) -> Result<Issued, FinalizeError> {
    let acquire = async {
        match begin_by {
            Some(by) => timeout_at(by, pool.acquire()).await.ok(),
            None => Some(pool.acquire().await),
        }
    };
    let mut connection = tokio::select! {
        biased;
        () = reply.closed() => return Err(FinalizeError::Abandoned),
        connection = acquire => connection.ok_or(FinalizeError::Late)??,
    };
    // The caller may have left, or `begin_by` passed, while the connection
    // was taken; one not used is given back like one that was.
    let unused = if reply.is_closed() {
        Some(FinalizeError::Abandoned)
    } else if begin_by.is_some_and(|by| Instant::now() >= by) {
        Some(FinalizeError::Late)
    } else {
        None
    };
    if let Some(error) = unused {
        persistence::release(connection);
        return Err(error);
    }
    let deadline = Instant::now() + FINALIZE_DEADLINE;
    let finished = before(
        deadline,
        transact(&mut connection, issuance, exchange, deadline),
    )
    .await;
    match finished {
        Some(result) => {
            // The answer does not wait for the pool's test of the connection.
            persistence::release(connection);
            result
        }
        None => {
            connection.close_on_drop();
            Err(FinalizeError::Deadline)
        }
    }
}

/// What `work` gave, if it finished before `deadline`. The clock is read
/// again once it has: `timeout_at` polls the work before its timer, so a late
/// finish, a late commit reply among them, can win over the deadline.
async fn before<T>(deadline: Instant, work: impl Future<Output = T>) -> Option<T> {
    timeout_at(deadline, work)
        .await
        .ok()
        .filter(|_| Instant::now() < deadline)
}

/// The transaction (see the module docs, "The order"). On an error it is
/// rolled back, by its drop.
async fn transact(
    connection: &mut PgConnection,
    issuance: &Issuance,
    exchange: Exchange,
    deadline: Instant,
) -> Result<Issued, FinalizeError> {
    let mut transaction = connection
        .begin_with("BEGIN ISOLATION LEVEL READ COMMITTED")
        .await?;
    let keys = authority_keys(&exchange)?;
    let authority = read_authority(&mut transaction, &keys)
        .await
        .map_err(FinalizeError::Authority)?;
    let candidate = match decide_exchange(
        &exchange.request,
        &exchange.evidence,
        &authority,
        now(issuance)?,
        exchange.jti,
        &ReplayFacts {
            skew: exchange.skew,
        },
    ) {
        Decision::Refused(refusal) => return Err(FinalizeError::Refused(refusal)),
        Decision::NeedsConsumption(_) => return Err(FinalizeError::SingleUse),
        Decision::Reusable(candidate) => candidate,
    };

    let key = &issuance.key;
    check_key(&mut transaction, issuance).await?;
    let github_run = github_run(
        &authority,
        candidate.dependencies(),
        &exchange.evidence.claims,
    )?;
    // After the last refusal of the exchange's claims, so such a refusal is
    // not counted and stays its own answer, and before anything is written
    // (ERR-013). A later failure still counts. The authority read is above,
    // so a caller that retries its retryable failure is counted once.
    issuance
        .reexchanges
        .admit(exchange.proof_signing_input_sha256, Instant::now)
        .map_err(|retry_after| FinalizeError::RateLimited { retry_after })?;
    let proposed = candidate.proposed();
    let snapshot = resolve_policy_revision(
        &mut transaction,
        &exchange.snapshot_id,
        &authority,
        candidate.dependencies(),
        &proposed.scope,
        &proposed.constraints,
    )
    .await
    .map_err(FinalizeError::Snapshot)?;

    let issuer = Opaque::new(issuance.issuer.clone().into_bytes());
    let digest = key
        .preview_sha256(proposed, &issuer, &snapshot.id)
        .map_err(FinalizeError::Encode)?;
    record_issuance(
        &mut transaction,
        &NewIssuanceRecord {
            proposed,
            snapshot: &snapshot.id,
            kid: key.kid(),
            signing_input_sha256: &digest,
            github_run,
        },
        issuance.bound,
    )
    .await
    .map_err(FinalizeError::Record)?;
    let algorithm = || match key.algorithm() {
        Algorithm::Es256 => Some(SigningAlgorithm::Es256),
        Algorithm::Es384 => Some(SigningAlgorithm::Es384),
        _ => None,
    };
    // Read on their own, not taken from the permit or its one resource server.
    let audiences = read_wif_audiences(&mut transaction)
        .await?
        .into_iter()
        .map(|audience| Opaque::new(audience.into_bytes()))
        .collect();
    // Again, after the last read: the key's validity may have ended while the
    // snapshot, the record or the audiences waited.
    check_key(&mut transaction, issuance).await?;
    let rules = SigningRules {
        issuer,
        audiences,
        algorithm: algorithm().ok_or(FinalizeError::KeyUnavailable)?,
    };
    let permit = finish_reusable(
        candidate,
        &authority,
        &snapshot,
        now(issuance)?,
        &rules.issuer,
        &rules.algorithm,
    )
    .map_err(FinalizeError::Finish)?;
    let signable = check_signable(permit, &rules).map_err(FinalizeError::Unsignable)?;
    let claims = signable.claims();
    let (issued_at, expires_at) = (claims.iat.0, claims.exp.0);
    let scopes = claims
        .scope
        .iter()
        .map(|scope| Opaque::new(scope.bytes.clone()))
        .collect();
    let token = key
        .encode(signable)
        .map_err(FinalizeError::Encode)?
        .sign(&digest)
        .map_err(FinalizeError::Sign)?;
    // No record is committed for a token that is already too late to give.
    if Instant::now() >= deadline {
        return Err(FinalizeError::Deadline);
    }
    transaction.commit().await.map_err(FinalizeError::Commit)?;
    // Read anew: the waits above are part of the lifetime already. In whole
    // seconds, as the core counts `exp`, so a grant of one second still
    // gives its token in the second it was decided.
    let second = now(issuance)?.0.div_euclid(1_000_000);
    let expires_in = expires_at.saturating_sub(second.max(issued_at));
    if expires_in < 1 {
        return Err(FinalizeError::Expired);
    }
    Ok(Issued {
        token,
        expires_in,
        scopes,
    })
}

/// The loaded key is still the one that may sign, at this statement's time.
/// The alert of one that is not is logged at most once in 10 s, with the
/// number of exchanges since the last line.
async fn check_key(
    connection: &mut PgConnection,
    issuance: &Issuance,
) -> Result<(), FinalizeError> {
    let kid = issuance.key.kid();
    if issuer_key_may_sign(connection, kid).await? {
        return Ok(());
    }
    let unlogged = issuance
        .cannot_sign
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .note(Instant::now());
    if let Some(unlogged) = unlogged {
        tracing::error!(
            alert = "issuer_key.cannot_sign",
            kid,
            unlogged,
            "the loaded signing key is not the active, enabled key in its validity"
        );
    }
    Err(FinalizeError::KeyUnavailable)
}

/// The run of an exchange whose selected binding is a GitHub one, from the
/// verified claims `run_id` and `run_attempt`; `None` for another.
fn github_run(
    authority: &Authority,
    dependencies: &Dependencies,
    claims: &[Claim],
) -> Result<Option<GithubRun>, FinalizeError> {
    let github = authority.bindings.iter().any(|row| {
        row.binding.id.bytes == dependencies.binding.id.bytes
            && matches!(row.profile, BindingProfile::GithubProduction)
    });
    if !github {
        return Ok(None);
    }
    let number = |name: &str| {
        claims
            .iter()
            .find(|claim| claim.name.bytes == name.as_bytes())
            .and_then(|claim| run_number(&claim.value.bytes))
            .ok_or(FinalizeError::RunUnidentified)
    };
    Ok(Some(GithubRun {
        id: number("run_id")?,
        attempt: number("run_attempt")?,
    }))
}

/// A run ID or attempt: decimal digits naming 1 to `2^53 - 1`.
fn run_number(value: &[u8]) -> Option<i64> {
    if !value.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(value)
        .ok()?
        .parse()
        .ok()
        .filter(|number| (1..=MAX_ENVELOPE_INTEGER).contains(number))
}

/// What the request and the evidence name, for the authority read. A name
/// that is not UTF-8 names no row, and is refused as an unknown source is.
fn authority_keys(exchange: &Exchange) -> Result<AuthorityKeys<'_>, FinalizeError> {
    fn text(bytes: &[u8]) -> Result<&str, FinalizeError> {
        // No stored name holds a NUL, so the read finds nothing for one.
        Ok(std::str::from_utf8(bytes).unwrap_or("\0"))
    }
    let uploaded_key = match &exchange.evidence.proof {
        Proof::Token(token) => match &token.key_version {
            Some(version) => Some(UploadedKey {
                keyset_id: text(&version.keyset.bytes)?,
                version_id: text(&version.id.bytes)?,
            }),
            None => None,
        },
        Proof::Review(_) => None,
    };
    Ok(AuthorityKeys {
        source_id: text(&exchange.request.source.bytes)?,
        grant_id: text(&exchange.request.grant.bytes)?,
        audience: text(&exchange.request.audience.bytes)?,
        uploaded_key,
    })
}

/// The application's time. A clock before the Unix epoch is read as -1,
/// which the decision and the finalizer refuse.
fn now(issuance: &Issuance) -> Result<Microseconds, FinalizeError> {
    let micros = (issuance.clock)()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|since| i64::try_from(since.as_micros()).ok());
    Ok(Microseconds(micros.unwrap_or(-1)))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{Instant, before, run_number};

    #[test]
    fn a_run_number_is_decimal_from_one_to_the_largest_envelope_integer() {
        assert_eq!(run_number(b"1"), Some(1));
        assert_eq!(run_number(b"9007199254740991"), Some(9_007_199_254_740_991));
        for not in ["", "0", "-1", "+1", " 1", "1.0", "9007199254740992", "x"] {
            assert_eq!(run_number(not.as_bytes()), None, "{not:?}");
        }
    }

    #[tokio::test]
    async fn work_that_finishes_after_the_deadline_is_discarded() {
        let deadline = Instant::now() + Duration::from_millis(20);
        // Blocks the thread, so the work is ready and the timer due at once.
        let late = async { std::thread::sleep(Duration::from_millis(40)) };
        assert_eq!(before(deadline, late).await, None);
        let soon = Instant::now() + Duration::from_secs(5);
        assert_eq!(before(soon, async { 1 }).await, Some(1));
    }
}
