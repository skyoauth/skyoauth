//! The public access-token signer's key rows, `issuer_key_version` (`0013`,
//! with the rules of `0019`). The writers are bare, as the other registry
//! writers are: they authorize no one, append no audit event and know no
//! life-cycle rule beyond the database's, so only the writes of
//! [`crate::admin::issuer_key`] call them.

use std::time::{Duration, SystemTime};

use sqlx::{Connection as _, FromRow, PgExecutor, PgPool, Row as _, postgres::PgRow};

use super::{
    Page, RegistryError, Status,
    mirror::{CloseUnlessKept, SET_TIMEOUTS},
    model::{
        Origin, SigningState, optional_since_epoch, required_timestamp, since_epoch, text,
        timestamp,
    },
    trust::COUNT_BEGIN,
    updated,
};

/// One `issuer_key_version` row.
///
/// `Debug` shows every column but the reference: no column holds a secret,
/// and the reference names a file of the deployment.
#[derive(Clone, PartialEq, Eq)]
pub struct IssuerKeyVersion {
    pub kid: String,
    /// The JWS name of the signature algorithm, as stored.
    pub algorithm: String,
    /// DER `SubjectPublicKeyInfo`.
    pub public_key: Vec<u8>,
    pub signing_key_reference: String,
    pub published_at: SystemTime,
    /// The key may be promoted from this time on.
    pub activate_after: SystemTime,
    pub signing_state: SigningState,
    /// The end of the key's validity, `None` for none.
    pub valid_until: Option<SystemTime>,
    pub status: Status,
    pub revision: i64,
}

impl std::fmt::Debug for IssuerKeyVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IssuerKeyVersion")
            .field("kid", &self.kid)
            .field("algorithm", &self.algorithm)
            .field("published_at", &self.published_at)
            .field("activate_after", &self.activate_after)
            .field("signing_state", &self.signing_state)
            .field("valid_until", &self.valid_until)
            .field("status", &self.status)
            .field("revision", &self.revision)
            .finish_non_exhaustive()
    }
}

impl FromRow<'_, PgRow> for IssuerKeyVersion {
    fn from_row(row: &PgRow) -> Result<Self, sqlx::Error> {
        const ORIGIN: Origin = Origin::with_id_column("issuer_key_version", "kid");
        Ok(Self {
            kid: row.try_get("kid")?,
            algorithm: row.try_get("algorithm")?,
            public_key: row.try_get("public_key")?,
            signing_key_reference: row.try_get("signing_key_reference")?,
            published_at: required_timestamp(row, ORIGIN, "published_at")?,
            activate_after: required_timestamp(row, ORIGIN, "activate_after")?,
            signing_state: text(row, "signing_state")?,
            valid_until: timestamp(row, ORIGIN, "valid_until")?,
            status: text(row, "status")?,
            revision: row.try_get("revision")?,
        })
    }
}

/// The input of [`create_issuer_key`]: a new row, which starts `standby`
/// and `enabled`.
pub(crate) struct NewIssuerKey<'a> {
    pub(crate) kid: &'a str,
    pub(crate) algorithm: &'a str,
    pub(crate) public_key: &'a [u8],
    pub(crate) signing_key_reference: &'a str,
    pub(crate) published_at: SystemTime,
    pub(crate) activate_after: SystemTime,
    pub(crate) valid_until: Option<SystemTime>,
}

macro_rules! columns {
    () => {
        concat!(
            "kid, algorithm, public_key, signing_key_reference, ",
            super::micros!("published_at"),
            ", ",
            super::micros!("activate_after"),
            ", signing_state, ",
            super::micros!("valid_until"),
            ", status, revision"
        )
    };
}

/// Inserts `new` as an enabled standby key at revision 1.
pub(crate) async fn create_issuer_key<'e>(
    executor: impl PgExecutor<'e>,
    new: &NewIssuerKey<'_>,
) -> Result<IssuerKeyVersion, RegistryError> {
    let valid_until = optional_since_epoch(new.valid_until)?;
    Ok(sqlx::query_as(concat!(
        "INSERT INTO issuer_key_version (kid, algorithm, public_key, signing_key_reference, \
         published_at, activate_after, signing_state, valid_until, status, revision) \
         VALUES ($1, $2, $3, $4, timestamptz 'epoch' + $5::interval, \
         timestamptz 'epoch' + $6::interval, 'standby', \
         timestamptz 'epoch' + $7::interval, 'enabled', 1) RETURNING ",
        columns!()
    ))
    .bind(new.kid)
    .bind(new.algorithm)
    .bind(new.public_key)
    .bind(new.signing_key_reference)
    .bind(since_epoch(new.published_at)?)
    .bind(since_epoch(new.activate_after)?)
    .bind(valid_until)
    .fetch_one(executor)
    .await?)
}

/// Reads a key by `kid`.
pub async fn get_issuer_key<'e>(
    executor: impl PgExecutor<'e>,
    kid: &str,
) -> Result<IssuerKeyVersion, RegistryError> {
    sqlx::query_as(concat!(
        "SELECT ",
        columns!(),
        " FROM issuer_key_version WHERE kid = $1"
    ))
    .bind(kid)
    .fetch_optional(executor)
    .await?
    .ok_or(RegistryError::NotFound)
}

/// `$1` the `kid`. The columns the exchange role may read.
const MAY_SIGN: &str = "SELECT signing_state = 'active' AND status = 'enabled' \
         AND (valid_until IS NULL OR valid_until > statement_timestamp()) \
     FROM issuer_key_version WHERE kid = $1";

/// Whether the key `kid` may sign now: the active, enabled key, in its
/// validity by the database's clock. A `kid` with no row may not. The
/// finalize transaction asks it under the instance's authority key, which
/// every write of a key takes, so the answer holds until it ends.
///
/// # Errors
///
/// A failed statement.
pub(crate) async fn issuer_key_may_sign<'e>(
    executor: impl PgExecutor<'e>,
    kid: &str,
) -> Result<bool, sqlx::Error> {
    let may: Option<bool> = sqlx::query_scalar(MAY_SIGN)
        .bind(kid)
        .fetch_optional(executor)
        .await?;
    Ok(may == Some(true))
}

/// Lists keys by `kid`, byte-wise.
pub async fn list_issuer_keys<'e>(
    executor: impl PgExecutor<'e>,
    page: Page<'_>,
) -> Result<Vec<IssuerKeyVersion>, RegistryError> {
    Ok(sqlx::query_as(concat!(
        "SELECT ",
        columns!(),
        " FROM issuer_key_version WHERE $1::text IS NULL OR kid > $1 COLLATE \"C\" \
         ORDER BY kid COLLATE \"C\" LIMIT $2"
    ))
    .bind(page.after_id())
    .bind(i64::from(page.limit()))
    .fetch_all(executor)
    .await?)
}

/// The `active` key, enabled or disabled; `None` when none is (at most one
/// is: `0019`).
pub async fn get_active_issuer_key<'e>(
    executor: impl PgExecutor<'e>,
) -> Result<Option<IssuerKeyVersion>, RegistryError> {
    Ok(sqlx::query_as(concat!(
        "SELECT ",
        columns!(),
        " FROM issuer_key_version WHERE signing_state = 'active'"
    ))
    .fetch_optional(executor)
    .await?)
}

/// [`get_active_issuer_key`] for the start of a token-issuing replica.
/// Bounded, cancel-safe and read only as [`any_published_issuer_key`].
///
/// # Errors
///
/// [`RegistryError`] of the read, a timeout among them.
pub async fn read_active_issuer_key(
    pool: &PgPool,
    bound: Duration,
) -> Result<Option<IssuerKeyVersion>, RegistryError> {
    let mut guard = CloseUnlessKept::acquire(pool).await?;
    let mut transaction = guard.connection().begin_with(COUNT_BEGIN).await?;
    sqlx::query(SET_TIMEOUTS)
        .bind(format!("{}ms", bound.as_millis().max(1)))
        .execute(&mut *transaction)
        .await?;
    let key = get_active_issuer_key(&mut *transaction).await?;
    transaction.commit().await?;
    guard.keep();
    Ok(key)
}

/// The rows the JWKS publishes, by the database's clock: enabled, and
/// neither retired (`0020`'s `retired_at`) nor past `valid_until` by 420
/// seconds or more, the longest access token lifetime (300 s) and the clock
/// skew's ceiling (120 s) (TP-061; lead decision, 2026-12-30, for
/// `valid_until`). Standby and active keys are both published; a disabled
/// key never is (API-043).
macro_rules! published {
    () => {
        "status = 'enabled' \
         AND (retired_at IS NULL OR retired_at > now() - interval '420 seconds') \
         AND (valid_until IS NULL OR valid_until > now() - interval '420 seconds')"
    };
}

/// The published keys, by `kid`: those of one statement's snapshot, so
/// committed rows only. Bounded, cancel-safe and read only as
/// [`any_published_issuer_key`].
///
/// # Errors
///
/// [`RegistryError`] of the read, a timeout among them.
pub(crate) async fn list_published_issuer_keys(
    pool: &PgPool,
    bound: Duration,
) -> Result<Vec<IssuerKeyVersion>, RegistryError> {
    let mut guard = CloseUnlessKept::acquire(pool).await?;
    let mut transaction = guard.connection().begin_with(COUNT_BEGIN).await?;
    sqlx::query(SET_TIMEOUTS)
        .bind(format!("{}ms", bound.as_millis().max(1)))
        .execute(&mut *transaction)
        .await?;
    let keys = sqlx::query_as(concat!(
        "SELECT ",
        columns!(),
        " FROM issuer_key_version WHERE ",
        published!(),
        " ORDER BY kid COLLATE \"C\""
    ))
    .fetch_all(&mut *transaction)
    .await?;
    transaction.commit().await?;
    // The JWKS is public: a lost reply must not hold its pool's place.
    guard.release();
    Ok(keys)
}

/// Whether a key is published (the JWKS's rule), for the start's warning.
///
/// Bounded, cancel-safe and read only as
/// [`security_admin_lockout`](super::security_admin_lockout): one connection
/// of `pool`, a `READ ONLY` transaction with `lock_timeout` and
/// `statement_timeout` at `bound`, a connection dropped mid-statement closed
/// rather than returned.
///
/// # Errors
///
/// [`RegistryError`] of the read, a timeout among them.
pub async fn any_published_issuer_key(
    pool: &PgPool,
    bound: Duration,
) -> Result<bool, RegistryError> {
    let mut guard = CloseUnlessKept::acquire(pool).await?;
    let mut transaction = guard.connection().begin_with(COUNT_BEGIN).await?;
    sqlx::query(SET_TIMEOUTS)
        .bind(format!("{}ms", bound.as_millis().max(1)))
        .execute(&mut *transaction)
        .await?;
    let published: bool = sqlx::query_scalar(concat!(
        "SELECT EXISTS (SELECT FROM issuer_key_version WHERE ",
        published!(),
        ")"
    ))
    .fetch_one(&mut *transaction)
    .await?;
    transaction.commit().await?;
    guard.keep();
    Ok(published)
}

/// Every key that is not retired, by `kid`, locked `FOR NO KEY UPDATE` in
/// that order: what a write that changes which key is active takes, so that
/// two of them run one after the other. An issuance locks no key row: the
/// writes of [`crate::admin::issuer_key`] hold the instance's authority key
/// first, which waits for the exchanges in progress.
pub(crate) async fn lock_unretired_issuer_keys<'e>(
    executor: impl PgExecutor<'e>,
) -> Result<Vec<IssuerKeyVersion>, RegistryError> {
    Ok(sqlx::query_as(concat!(
        "SELECT ",
        columns!(),
        " FROM issuer_key_version WHERE signing_state <> 'retired' \
         ORDER BY kid COLLATE \"C\" FOR NO KEY UPDATE"
    ))
    .fetch_all(executor)
    .await?)
}

/// Sets the signing state or the status, those given, of the key `kid` at
/// `expected_revision`, and advances its revision by one. A missing key is
/// [`RegistryError::NotFound`], another revision
/// [`RegistryError::StaleRevision`].
pub(crate) async fn update_issuer_key<'e>(
    executor: impl PgExecutor<'e>,
    kid: &str,
    expected_revision: i64,
    signing_state: Option<SigningState>,
    status: Option<Status>,
) -> Result<IssuerKeyVersion, RegistryError> {
    let row = sqlx::query(concat!(
        "WITH updated AS (UPDATE issuer_key_version SET \
         signing_state = coalesce($3, signing_state), status = coalesce($4, status), \
         revision = revision + 1 WHERE kid = $1 AND revision = $2 RETURNING ",
        columns!(),
        ") SELECT updated.*, updated.kid AS id, \
         EXISTS (SELECT FROM issuer_key_version WHERE kid = $1) AS found \
         FROM (SELECT) AS one LEFT JOIN updated ON true"
    ))
    .bind(kid)
    .bind(expected_revision)
    .bind(signing_state.map(SigningState::as_str))
    .bind(status.map(Status::as_str))
    .fetch_one(executor)
    .await?;
    updated(&row)
}
