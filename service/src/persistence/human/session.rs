//! The browser sessions of `0015`.

use sqlx::{FromRow, PgExecutor, Row};

use super::{
    KeyedDigest, NewSession, Session,
    model::{lifetime_interval, missing_reference},
};
use crate::persistence::registry::{RegistryError, micros};

macro_rules! session_columns {
    () => {
        concat!(
            "internal_ref, id_hash, hash_key_version, tenant_id, application_origin_id, \
             principal_id, human_authentication_id, provider_id, upstream_sub, upstream_sid, ",
            micros!("created_at"),
            ", ",
            micros!("last_seen_at"),
            ", idle_timeout_seconds, ",
            micros!("idle_expires_at"),
            ", ",
            micros!("absolute_expires_at"),
            ", ",
            micros!("revoked_at"),
            ", csrf_verifier"
        )
    };
}

// The session's authentication is live, by the conditions of
// `get_live_human_authentication`; correlated to the `session` row.
macro_rules! live_authentication {
    () => {
        "EXISTS (SELECT FROM human_authentication a \
         JOIN human_provider p ON p.tenant_id = a.tenant_id AND p.id = a.provider_id \
         JOIN tenant_login_state s ON s.tenant_id = a.tenant_id AND s.active_provider_id = p.id \
         WHERE a.tenant_id = session.tenant_id AND a.id = session.human_authentication_id \
         AND a.revoked_at IS NULL AND a.expires_at > statement_timestamp() \
         AND p.auth_epoch = a.provider_auth_epoch \
         AND s.auth_generation = a.tenant_auth_generation)"
    };
}

/// Records a session, created and last seen now by the database's clock.
/// Its absolute deadline is `absolute_lifetime` after now (at most 7 days,
/// `session_absolute_lifetime_check`) and its idle deadline
/// `idle_timeout_seconds` after now (1 to 86 400), never after the absolute
/// one. The origin must be an application origin of the tenant
/// (`session_origin_id_fkey`).
///
/// The session's authentication must be a human authentication of the
/// tenant, of `principal_id` and `provider_id`; one that is not is
/// [`RegistryError::Invariant`] naming
/// `session_human_authentication_id_fkey`. The row is inserted only if that
/// authentication is live, by the conditions of
/// [`get_live_human_authentication`](super::get_live_human_authentication):
/// otherwise it is [`RegistryError::StaleRevision`] and nothing is written.
/// The statement takes no lock, so a revocation or transition committing
/// alongside it can still leave a session of a dead authentication, which
/// [`get_live_session`] refuses. An internal reference or a hash already
/// stored is [`RegistryError::AlreadyExists`]; a lifetime too long for an
/// interval is [`RegistryError::Other`] before any statement runs. A session
/// is created only for a security-enabled origin (OQ-API-1, API-134), which
/// is the caller's to check. No authorization and no audit event.
#[cfg_attr(
    not(feature = "test-support"),
    expect(dead_code, reason = "no handler yet: tests only, through test_support")
)]
pub(crate) async fn create_session<'e>(
    executor: impl PgExecutor<'e>,
    new: &NewSession,
) -> Result<Session, RegistryError> {
    let absolute_lifetime = lifetime_interval(new.absolute_lifetime)?;
    let row = sqlx::query(concat!(
        "WITH authentication AS (SELECT a.* FROM human_authentication a \
         WHERE a.tenant_id = $4 AND a.id = $7 AND a.principal_id = $6 AND a.provider_id = $8), \
         created AS (INSERT INTO session \
         (internal_ref, id_hash, hash_key_version, tenant_id, application_origin_id, \
         principal_id, human_authentication_id, provider_id, upstream_sub, upstream_sid, \
         created_at, last_seen_at, idle_timeout_seconds, idle_expires_at, absolute_expires_at, \
         csrf_verifier) \
         SELECT $1, $2, $3, a.tenant_id, $5, a.principal_id, a.id, a.provider_id, $9, $10, \
         statement_timestamp(), statement_timestamp(), $11, \
         least(statement_timestamp() + $11 * interval '1 second', statement_timestamp() + $12), \
         statement_timestamp() + $12, $13 \
         FROM authentication a \
         JOIN human_provider p ON p.tenant_id = a.tenant_id AND p.id = a.provider_id \
         JOIN tenant_login_state s ON s.tenant_id = a.tenant_id AND s.active_provider_id = p.id \
         WHERE a.revoked_at IS NULL AND a.expires_at > statement_timestamp() \
         AND p.auth_epoch = a.provider_auth_epoch \
         AND s.auth_generation = a.tenant_auth_generation \
         RETURNING ",
        session_columns!(),
        ") SELECT created.*, EXISTS (SELECT FROM authentication) AS found \
         FROM (SELECT) AS one LEFT JOIN created ON true"
    ))
    .bind(&new.internal_ref)
    .bind(&new.id_hash.bytes)
    .bind(&new.id_hash.version)
    .bind(&new.tenant_id)
    .bind(&new.application_origin_id)
    .bind(&new.principal_id)
    .bind(&new.human_authentication_id)
    .bind(&new.provider_id)
    .bind(&new.upstream_sub)
    .bind(&new.upstream_sid)
    .bind(new.idle_timeout_seconds)
    .bind(absolute_lifetime)
    .bind(&new.csrf_verifier.0)
    .fetch_one(executor)
    .await?;
    if row.try_get::<Option<&str>, _>("internal_ref")?.is_some() {
        Ok(Session::from_row(&row)?)
    } else if row.try_get("found")? {
        Err(RegistryError::StaleRevision)
    } else {
        Err(missing_reference("session_human_authentication_id_fkey"))
    }
}

/// Reads a session of `tenant_id` by its internal reference as stored,
/// revoked, expired or stale alike: for administration, audit and the
/// backend's view, never for a live decision, which [`get_live_session`]
/// makes. One of another tenant is [`RegistryError::NotFound`].
pub async fn get_session<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    internal_ref: &str,
) -> Result<Session, RegistryError> {
    sqlx::query_as(concat!(
        "SELECT ",
        session_columns!(),
        " FROM session WHERE tenant_id = $1 AND internal_ref = $2"
    ))
    .bind(tenant_id)
    .bind(internal_ref)
    .fetch_optional(executor)
    .await?
    .ok_or(RegistryError::NotFound)
}

/// Reads the session of a session ticket on its origin only if it is live,
/// by the database's clock and in one statement: of `tenant_id` and
/// `application_origin_id`, matching `id_hash` and its key version, not
/// revoked, before both its idle and its absolute deadline, and its human
/// authentication live by the conditions of
/// [`get_live_human_authentication`](super::get_live_human_authentication)
/// (not revoked, not expired, both epochs current; ADR-003 items 14 and
/// 15). `None` otherwise, whichever condition failed; the caller denies
/// then. Other live checks (the origin's security state, the tenant's, the
/// principal's and the provider's status) are the caller's.
pub async fn get_live_session<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    application_origin_id: &str,
    id_hash: &KeyedDigest,
) -> Result<Option<Session>, RegistryError> {
    Ok(sqlx::query_as(concat!(
        "SELECT ",
        session_columns!(),
        " FROM session WHERE tenant_id = $1 AND application_origin_id = $2 \
         AND id_hash = $3 AND hash_key_version = $4 \
         AND revoked_at IS NULL AND idle_expires_at > statement_timestamp() \
         AND absolute_expires_at > statement_timestamp() AND ",
        live_authentication!()
    ))
    .bind(tenant_id)
    .bind(application_origin_id)
    .bind(&id_hash.bytes)
    .bind(&id_hash.version)
    .fetch_optional(executor)
    .await?)
}

/// Touches a live session of `tenant_id`: one conditional `UPDATE` by the
/// database's clock, which checks both deadlines at the time the row is
/// locked and sets `last_seen_at` to now (never back) and the
/// idle deadline to the idle timeout after it, capped at the absolute
/// deadline, which never moves (design section 5.1; T31.2). Only a session
/// that is not revoked, before both deadlines and with a live
/// authentication, by the conditions of [`get_live_session`], is touched;
/// `None` for any other, missing or of another tenant. It does not check the
/// origin, so a `Some` is not a live decision: [`get_live_session`] is.
/// `0015` refuses a touch of a revoked or expired session (`session_touch`),
/// so a delayed write cannot revive one. No authorization and no audit
/// event.
#[cfg_attr(
    not(feature = "test-support"),
    expect(dead_code, reason = "no handler yet: tests only, through test_support")
)]
pub(crate) async fn touch_session<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    internal_ref: &str,
) -> Result<Option<Session>, RegistryError> {
    // The deadlines are compared after the row is locked, with the time of
    // that moment: a touch that waited for the lock must not use the time
    // it started at.
    Ok(sqlx::query_as(concat!(
        "WITH locked AS MATERIALIZED (SELECT internal_ref AS locked_ref, \
         idle_expires_at AS locked_idle, absolute_expires_at AS locked_absolute \
         FROM session WHERE tenant_id = $1 AND internal_ref = $2 FOR UPDATE) \
         UPDATE session \
         SET last_seen_at = greatest(last_seen_at, statement_timestamp()), \
         idle_expires_at = least(greatest(last_seen_at, statement_timestamp()) \
         + idle_timeout_seconds * interval '1 second', absolute_expires_at) \
         FROM locked \
         WHERE internal_ref = locked_ref AND revoked_at IS NULL \
         AND locked_idle > clock_timestamp() \
         AND locked_absolute > clock_timestamp() AND ",
        live_authentication!(),
        " RETURNING ",
        session_columns!()
    ))
    .bind(tenant_id)
    .bind(internal_ref)
    .fetch_optional(executor)
    .await?)
}

/// Revokes a session of `tenant_id` at the database's clock and returns it:
/// logout of one session (design section 5.1 step 7). Revoking a revoked
/// one keeps and returns its first `revoked_at` (`0015` sets it once). One
/// of another tenant is [`RegistryError::NotFound`]. No authorization and
/// no audit event.
#[cfg_attr(
    not(feature = "test-support"),
    expect(dead_code, reason = "no handler yet: tests only, through test_support")
)]
pub(crate) async fn revoke_session<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    internal_ref: &str,
) -> Result<Session, RegistryError> {
    sqlx::query_as(concat!(
        "UPDATE session SET revoked_at = coalesce(revoked_at, statement_timestamp()) \
         WHERE tenant_id = $1 AND internal_ref = $2 RETURNING ",
        session_columns!()
    ))
    .bind(tenant_id)
    .bind(internal_ref)
    .fetch_optional(executor)
    .await?
    .ok_or(RegistryError::NotFound)
}

/// Revokes, at the database's clock, every unrevoked session of `tenant_id`
/// whose provider is `provider_id` and upstream subject `upstream_sub`, and
/// with `Some(upstream_sid)` only those of that upstream session: the
/// selectors of a verified upstream logout (design section 5.1 step 7;
/// T30.6). Returns the sessions it revoked, by internal reference; an
/// already revoked session keeps its time and is not returned. Which
/// selector a given logout uses, and whether a logout without a `sid` ends
/// every session of the subject, is the caller's (OQ-ADR003-2). No
/// authorization and no audit event.
#[cfg_attr(
    not(feature = "test-support"),
    expect(dead_code, reason = "no handler yet: tests only, through test_support")
)]
pub(crate) async fn revoke_sessions_by_upstream_subject<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    provider_id: &str,
    upstream_sub: &str,
    upstream_sid: Option<&str>,
) -> Result<Vec<Session>, RegistryError> {
    let mut sessions: Vec<Session> = sqlx::query_as(concat!(
        "UPDATE session SET revoked_at = statement_timestamp() \
         WHERE tenant_id = $1 AND provider_id = $2 AND upstream_sub = $3 \
         AND ($4::text IS NULL OR upstream_sid = $4) AND revoked_at IS NULL RETURNING ",
        session_columns!()
    ))
    .bind(tenant_id)
    .bind(provider_id)
    .bind(upstream_sub)
    .bind(upstream_sid)
    .fetch_all(executor)
    .await?;
    sessions.sort_unstable_by(|a, b| a.internal_ref.cmp(&b.internal_ref));
    Ok(sessions)
}
