//! The finalize transaction of a workload exchange (M2 WP6; the decision
//! record, "Authority locks"; `docs/proposals/issuance-log.md`, "Issuance"):
//! [`finalize`] decides, records and signs one access token on the exchange
//! role's pool, and gives the token out only after a confirmed commit.
//! Nothing calls it yet: the token route is a later change.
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
//!    alert). The registry's writers of a key hold the instance key
//!    exclusive, so such a write does not land before the commit; the
//!    database enforces that only from migration 0025;
//! 4. the policy snapshot ([`resolve_policy_revision`]);
//! 5. the issuance record ([`record_issuance`]), with the digest of the
//!    signing input the token will have;
//! 6. the key's row again, for a validity that ended during the waits above;
//! 7. the signing audiences ([`read_wif_audiences`]);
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
//! between the insert and the commit.

use std::{
    fmt,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use skyoauth_core::{
    exchange::{
        Decision, ExchangeRequest, Proof, Refusal, ReplayFacts, VerifiedEvidence, decide_exchange,
    },
    finish::{FinishRefusal, finish_reusable},
    issuance::{SigningAlgorithm, SigningRules, Unsignable, check_signable},
    opaque::{Jti, Microseconds, Opaque},
};
use sqlx::{Connection, PgConnection, PgPool};
use tokio::time::{Instant, timeout_at};

use crate::{
    jwk::Algorithm,
    persistence::registry::{
        AuthorityError, AuthorityKeys, FINALIZE_DEADLINE, GithubRun, IssuanceBound,
        IssuanceRecordError, NewIssuanceRecord, PolicyRevisionError, UploadedKey,
        issuer_key_may_sign, read_authority, read_wif_audiences, record_issuance,
        resolve_policy_revision,
    },
    signer::{EncodeError, SignError, SignedToken, SigningKey},
};

/// What a token-issuing replica signs with, the same for every exchange.
pub struct Issuance {
    /// The loaded active key.
    pub key: SigningKey,
    /// The instance's issuer URL, the tokens' `iss`.
    pub issuer: String,
    /// The backlog bound on undelivered issuance records.
    pub bound: IssuanceBound,
    /// The application's clock.
    pub clock: Box<dyn Fn() -> SystemTime + Send + Sync>,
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
    /// The GitHub run, for a GitHub exchange.
    pub github_run: Option<GithubRun>,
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

/// Finalizes `exchange` on `pool`, the exchange role's, and returns its
/// signed token once the transaction that recorded it has committed (see the
/// module docs).
///
/// # Errors
///
/// [`FinalizeError`]. No token is given out with any of them.
pub async fn finalize(
    pool: PgPool,
    issuance: Arc<Issuance>,
    exchange: Exchange,
) -> Result<SignedToken, FinalizeError> {
    tokio::spawn(async move { bounded(&pool, &issuance, exchange).await })
        .await
        .unwrap_or(Err(FinalizeError::Stopped))
}

/// The transaction on one connection of `pool`, under the client's deadline.
/// A connection cut off by it is closed: it may be in the middle of a
/// statement.
async fn bounded(
    pool: &PgPool,
    issuance: &Issuance,
    exchange: Exchange,
) -> Result<SignedToken, FinalizeError> {
    let mut connection = pool.acquire().await?;
    let deadline = Instant::now() + FINALIZE_DEADLINE;
    let finished = before(
        deadline,
        transact(&mut connection, issuance, exchange, deadline),
    )
    .await;
    finished.unwrap_or_else(|| {
        connection.close_on_drop();
        Err(FinalizeError::Deadline)
    })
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
) -> Result<SignedToken, FinalizeError> {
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
    check_key(&mut transaction, key).await?;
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
            github_run: exchange.github_run,
        },
        issuance.bound,
    )
    .await
    .map_err(FinalizeError::Record)?;
    // Again, at a later statement's time: the key's validity may have ended
    // while the snapshot or the record waited.
    check_key(&mut transaction, key).await?;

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
    Ok(token)
}

/// `key` is still the one that may sign, at this statement's time.
async fn check_key(connection: &mut PgConnection, key: &SigningKey) -> Result<(), FinalizeError> {
    if issuer_key_may_sign(connection, key.kid()).await? {
        return Ok(());
    }
    tracing::error!(
        alert = "issuer_key.cannot_sign",
        kid = key.kid(),
        "the loaded signing key is not the active, enabled key in its validity"
    );
    Err(FinalizeError::KeyUnavailable)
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

    use super::{Instant, before};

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
