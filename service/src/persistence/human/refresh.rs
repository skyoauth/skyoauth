//! The native refresh state of `0016`: refresh families and their rotating
//! credentials.

use std::time::Duration;

use sqlx::{FromRow, PgExecutor, Row, types::Json};

use super::{
    CliRefreshCredential, CliRefreshFamily, CliRefreshRotation, KeyedDigest, NewCliRefreshFamily,
    model::{lifetime_interval, missing_reference},
};
use crate::persistence::registry::{RegistryError, micros};

macro_rules! family_columns {
    () => {
        concat!(
            "id, tenant_id, oauth_client_id, principal_id, human_authentication_id, \
             resource_server_id, approved_scopes, ",
            micros!("created_at"),
            ", ",
            micros!("absolute_expires_at"),
            ", idle_timeout_seconds, ",
            micros!("idle_expires_at"),
            ", current_generation, ",
            micros!("revoked_at")
        )
    };
}

macro_rules! credential_columns {
    () => {
        concat!(
            "id, token_hash, hash_key_version, tenant_id, family_id, generation, parent_id, \
             scopes, ",
            micros!("issued_at"),
            ", ",
            micros!("expires_at"),
            ", ",
            micros!("consumed_at"),
            ", retry_request_id_hash, retry_payload_hash, ",
            micros!("retry_until"),
            ", retry_successor_generation, retry_policy_revision, encrypted_retry_response, \
             retry_encryption_key_ref"
        )
    };
}

// The family's authentication is live at `$now`, by the conditions of
// `get_live_human_authentication`: not revoked, not expired, its provider
// the tenant's active provider and both epochs current. `$family` names the
// family row.
macro_rules! live_authentication {
    ($family:literal, $now:literal) => {
        concat!(
            "EXISTS (SELECT FROM human_authentication a \
             JOIN human_provider p ON p.tenant_id = a.tenant_id AND p.id = a.provider_id \
             JOIN tenant_login_state s ON s.tenant_id = a.tenant_id \
             AND s.active_provider_id = p.id WHERE a.tenant_id = ",
            $family,
            ".tenant_id AND a.id = ",
            $family,
            ".human_authentication_id AND a.revoked_at IS NULL AND a.expires_at > ",
            $now,
            " AND p.auth_epoch = a.provider_auth_epoch \
             AND s.auth_generation = a.tenant_auth_generation)"
        )
    };
}

/// Records a refresh family and its first credential at the code exchange
/// (design section 5.2.2; T40.5), in the transaction that consumed the code.
/// The limits are those approved at the browser (LT-010; ADR-004 item 12):
/// the client must have a policy for the audience
/// (`cli_refresh_family_policy_fkey`) still at
/// `human_access_policy_revision`, the consumed code's, or it is
/// [`RegistryError::StaleRevision`]. The statement locks the policy row
/// (`FOR SHARE`), so a tightening either is seen here or waits for this
/// family and then narrows it. Both rows are created now by the database's
/// clock: the family ends after the shorter of `absolute_lifetime` and the
/// policy's limit (12 hours if it has none) and, while idle, after the
/// shorter of `idle_timeout_seconds` and the policy's (1 hour), never after
/// the absolute deadline; the first credential, at generation 1 with the
/// approved scopes, expires at that idle deadline. The assignment must be
/// enabled (`cli_refresh_family_assignment_active`); a second family of one
/// authentication, client and audience is
/// [`RegistryError::AlreadyExists`]
/// (`cli_refresh_family_authentication_client_audience_key`), as is an ID or
/// a token hash already stored.
///
/// The authentication must be a human authentication of the tenant, of
/// `principal_id`; one that is not is [`RegistryError::Invariant`] naming
/// `cli_refresh_family_authentication_fkey`. The rows are inserted only if
/// that authentication is live, by the conditions of
/// [`get_live_human_authentication`](super::get_live_human_authentication):
/// otherwise it is [`RegistryError::StaleRevision`] and nothing is written.
/// The authentication is not locked, so a revocation or transition committing
/// alongside can still leave a family of a dead authentication, which
/// [`get_live_cli_refresh_family`] and a rotation refuse. No authorization
/// and no audit event.
#[cfg_attr(
    not(feature = "test-support"),
    expect(dead_code, reason = "no handler yet: tests only, through test_support")
)]
pub(crate) async fn create_cli_refresh_family<'e>(
    executor: impl PgExecutor<'e>,
    new: &NewCliRefreshFamily,
) -> Result<CliRefreshFamily, RegistryError> {
    let absolute_lifetime = lifetime_interval(new.absolute_lifetime)?;
    let row = sqlx::query(concat!(
        "WITH authentication AS (SELECT a.* FROM human_authentication a \
         WHERE a.tenant_id = $2 AND a.id = $5 AND a.principal_id = $4), \
         policy AS MATERIALIZED (SELECT revision, \
         coalesce(refresh_absolute_limit_seconds, 43200) * interval '1 second' AS absolute_limit, \
         coalesce(refresh_idle_timeout_seconds, 3600) AS idle_limit \
         FROM human_access_policy \
         WHERE tenant_id = $2 AND oauth_client_id = $3 AND resource_server_id = $6 FOR SHARE), \
         limits AS (SELECT least($8, absolute_limit) AS absolute, \
         least($9, idle_limit) AS idle FROM policy WHERE revision = $13), \
         created AS (INSERT INTO cli_refresh_family \
         (id, tenant_id, oauth_client_id, principal_id, human_authentication_id, \
         resource_server_id, approved_scopes, created_at, absolute_expires_at, \
         idle_timeout_seconds, idle_expires_at, current_generation) \
         SELECT $1, a.tenant_id, $3, a.principal_id, a.id, $6, $7, statement_timestamp(), \
         statement_timestamp() + l.absolute, l.idle, \
         statement_timestamp() + least(l.idle * interval '1 second', l.absolute), 1 \
         FROM authentication a CROSS JOIN limits l \
         JOIN human_provider p ON p.tenant_id = a.tenant_id AND p.id = a.provider_id \
         JOIN tenant_login_state s ON s.tenant_id = a.tenant_id AND s.active_provider_id = p.id \
         WHERE a.revoked_at IS NULL AND a.expires_at > statement_timestamp() \
         AND p.auth_epoch = a.provider_auth_epoch \
         AND s.auth_generation = a.tenant_auth_generation RETURNING *), \
         credential AS (INSERT INTO cli_refresh_credential \
         (id, token_hash, hash_key_version, tenant_id, family_id, generation, scopes, issued_at, \
         expires_at) \
         SELECT $10, $11, $12, c.tenant_id, c.id, 1, c.approved_scopes, c.created_at, \
         c.idle_expires_at FROM created c RETURNING id) \
         SELECT ",
        family_columns!(),
        ", EXISTS (SELECT FROM authentication) AS found, \
         EXISTS (SELECT FROM policy) AS has_policy \
         FROM (SELECT) AS one LEFT JOIN created ON true"
    ))
    .bind(&new.id)
    .bind(&new.tenant_id)
    .bind(&new.oauth_client_id)
    .bind(&new.principal_id)
    .bind(&new.human_authentication_id)
    .bind(&new.resource_server_id)
    .bind(Json(&new.approved_scopes))
    .bind(absolute_lifetime)
    .bind(new.idle_timeout_seconds)
    .bind(&new.credential_id)
    .bind(&new.token_hash.bytes)
    .bind(&new.token_hash.version)
    .bind(new.human_access_policy_revision)
    .fetch_one(executor)
    .await?;
    if row.try_get::<Option<&str>, _>("id")?.is_some() {
        Ok(CliRefreshFamily::from_row(&row)?)
    } else if !row.try_get::<bool, _>("found")? {
        Err(missing_reference("cli_refresh_family_authentication_fkey"))
    } else if !row.try_get::<bool, _>("has_policy")? {
        Err(missing_reference("cli_refresh_family_policy_fkey"))
    } else {
        Err(RegistryError::StaleRevision)
    }
}

/// Reads a refresh family of `tenant_id` by ID as stored, revoked, expired
/// or stale alike: never for a live decision, which
/// [`get_live_cli_refresh_family`] makes. One of another tenant is
/// [`RegistryError::NotFound`].
pub async fn get_cli_refresh_family<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    id: &str,
) -> Result<CliRefreshFamily, RegistryError> {
    sqlx::query_as(concat!(
        "SELECT ",
        family_columns!(),
        " FROM cli_refresh_family WHERE tenant_id = $1 AND id = $2"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(executor)
    .await?
    .ok_or(RegistryError::NotFound)
}

/// Resolves the one refresh family of a native authentication, client and
/// audience for a live check (design section 5.2.2: from the signed
/// authentication reference, the actual client and the audience), only if
/// it is live, by the database's clock and in one statement: not revoked,
/// before its idle deadline (and so before its absolute one, which the idle
/// deadline never passes, `cli_refresh_family_idle_deadline_check`), and
/// its authentication live by the conditions of
/// [`get_live_human_authentication`](super::get_live_human_authentication).
/// `None` otherwise, whichever condition failed, and for no family; the
/// caller denies then. The client's, the policy's, the principal's and the
/// provider's status are the caller's to check.
pub async fn get_live_cli_refresh_family<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    human_authentication_id: &str,
    oauth_client_id: &str,
    resource_server_id: &str,
) -> Result<Option<CliRefreshFamily>, RegistryError> {
    Ok(sqlx::query_as(concat!(
        "SELECT ",
        family_columns!(),
        " FROM cli_refresh_family WHERE tenant_id = $1 AND human_authentication_id = $2 \
         AND oauth_client_id = $3 AND resource_server_id = $4 \
         AND revoked_at IS NULL AND idle_expires_at > statement_timestamp() AND ",
        live_authentication!("cli_refresh_family", "statement_timestamp()")
    ))
    .bind(tenant_id)
    .bind(human_authentication_id)
    .bind(oauth_client_id)
    .bind(resource_server_id)
    .fetch_optional(executor)
    .await?)
}

/// Reads a refresh credential of `tenant_id` by its token hash and key
/// version as stored, consumed or not, with its retry receipt: for the
/// caller's replay decision and for audit, never for a live decision. One
/// of another tenant is [`RegistryError::NotFound`].
pub async fn get_cli_refresh_credential<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    token_hash: &KeyedDigest,
) -> Result<CliRefreshCredential, RegistryError> {
    sqlx::query_as(concat!(
        "SELECT ",
        credential_columns!(),
        " FROM cli_refresh_credential \
         WHERE tenant_id = $1 AND token_hash = $2 AND hash_key_version = $3"
    ))
    .bind(tenant_id)
    .bind(&token_hash.bytes)
    .bind(&token_hash.version)
    .fetch_optional(executor)
    .await?
    .ok_or(RegistryError::NotFound)
}

/// Rotates a refresh credential (design section 5.2.2): consumes the
/// presented one and inserts its one successor at the next generation, in
/// one statement. The statement locks the credential and its family and
/// judges every deadline by the time it holds both locks, not by the time
/// it started: a rotation that waited for another one is judged after it.
/// This is why it does not use the statement's time, as a one-time consume
/// does.
///
/// The presented credential, `rotation.token_hash` of
/// `rotation.tenant_id`, must be unconsumed, the family's current
/// generation and unexpired; its family not revoked and before its idle
/// deadline (and so its absolute one), of the client `oauth_client_id` the
/// presented `client_id` resolved to, with `rotation.scopes` within its
/// approved scopes; and its authentication live (not revoked, not expired,
/// its provider the tenant's active provider, both epochs current). Then
/// the credential is consumed, the family moves to the next generation and
/// its idle deadline to the idle timeout after now, never past the absolute
/// deadline, which never moves (LT-011), and the successor
/// `rotation.successor_id` with `rotation.successor_token_hash` is issued
/// with `rotation.scopes`, expiring at that idle deadline; the successor is
/// returned. With `rotation.retry`, the consumed credential also records
/// the retry receipt, a 30-second window from now, and the envelope; its
/// hashes must be under the presented token's key version, or it is
/// [`RegistryError::Other`] before any statement runs. Without it, every
/// retry field stays null (plain rotation).
///
/// `None` otherwise, whichever condition failed, and nothing is written; a
/// consumed credential presented again gets `None` here (the caller then
/// decides on replay, from [`get_cli_refresh_credential`] and
/// [`get_live_refresh_retry`], and revokes the family with
/// `revoke_cli_refresh_family`). Of two racing rotations of one credential
/// the second waits for the first and then gets `None`, under `READ
/// COMMITTED`, PostgreSQL's default; in a caller transaction at `REPEATABLE
/// READ` or `SERIALIZABLE` it may instead fail with `40001`,
/// [`RegistryError::Retry`], which is a deny too until the whole transaction
/// is retried. A successor ID or token hash already stored is
/// [`RegistryError::AlreadyExists`]. The client's, the policy's, the
/// audience assignment's and the principal's current state are the
/// caller's to check. No authorization and no audit event.
#[cfg_attr(
    not(feature = "test-support"),
    expect(dead_code, reason = "no handler yet: tests only, through test_support")
)]
pub(crate) async fn rotate_cli_refresh_credential<'e>(
    executor: impl PgExecutor<'e>,
    rotation: &CliRefreshRotation,
) -> Result<Option<CliRefreshCredential>, RegistryError> {
    let version = &rotation.token_hash.version;
    let retry = rotation.retry.as_ref();
    if retry.is_some_and(|r| {
        r.request_id_hash.version != *version || r.payload_hash.version != *version
    }) {
        return Err(sqlx::Error::Encode(
            "a retry receipt's hashes are under its credential's key version".into(),
        )
        .into());
    }
    Ok(sqlx::query_as(concat!(
        "WITH locked AS MATERIALIZED (SELECT f.id AS fam, f.current_generation AS fam_gen, \
         f.revoked_at AS fam_revoked, f.idle_expires_at AS fam_idle, \
         f.absolute_expires_at AS fam_absolute, f.idle_timeout_seconds AS fam_idle_timeout, \
         f.oauth_client_id AS fam_client, f.approved_scopes AS fam_scopes, \
         f.tenant_id, f.human_authentication_id, \
         c.id AS cred, c.generation AS cred_gen, c.consumed_at AS cred_consumed, \
         c.expires_at AS cred_expires \
         FROM cli_refresh_credential c \
         JOIN cli_refresh_family f ON f.tenant_id = c.tenant_id AND f.id = c.family_id \
         WHERE c.tenant_id = $1 AND c.token_hash = $2 AND c.hash_key_version = $3 \
         FOR UPDATE OF c, f), \
         clock AS MATERIALIZED (SELECT locked.*, clock_timestamp() AS now FROM locked), \
         gate AS MATERIALIZED (SELECT k.*, least(k.now + k.fam_idle_timeout * interval '1 second', \
         k.fam_absolute) AS next_idle FROM clock k \
         WHERE k.cred_consumed IS NULL AND k.cred_gen = k.fam_gen AND k.fam_revoked IS NULL \
         AND k.cred_expires > k.now AND k.fam_idle > k.now \
         AND k.fam_client = $4 AND $5::jsonb <@ k.fam_scopes AND ",
        live_authentication!("k", "k.now"),
        "), advanced AS (UPDATE cli_refresh_family f \
         SET current_generation = g.fam_gen + 1, idle_expires_at = g.next_idle \
         FROM gate g WHERE f.id = g.fam RETURNING f.id), \
         consumed AS (UPDATE cli_refresh_credential c SET consumed_at = g.now, \
         retry_request_id_hash = $9, retry_payload_hash = $10, \
         retry_until = CASE WHEN $9::bytea IS NULL THEN NULL \
         ELSE g.now + interval '30 seconds' END, \
         retry_successor_generation = CASE WHEN $9::bytea IS NULL THEN NULL \
         ELSE g.fam_gen + 1 END, \
         retry_policy_revision = $11, encrypted_retry_response = $12, \
         retry_encryption_key_ref = $13 \
         FROM gate g WHERE c.id = g.cred RETURNING c.id), \
         successor AS (INSERT INTO cli_refresh_credential \
         (id, token_hash, hash_key_version, tenant_id, family_id, generation, parent_id, scopes, \
         issued_at, expires_at) \
         SELECT $6, $7, $8, g.tenant_id, g.fam, g.fam_gen + 1, g.cred, $5, g.now, g.next_idle \
         FROM gate g RETURNING *) \
         SELECT ",
        credential_columns!(),
        " FROM successor"
    ))
    .bind(&rotation.tenant_id)
    .bind(&rotation.token_hash.bytes)
    .bind(version)
    .bind(&rotation.oauth_client_id)
    .bind(Json(&rotation.scopes))
    .bind(&rotation.successor_id)
    .bind(&rotation.successor_token_hash.bytes)
    .bind(&rotation.successor_token_hash.version)
    .bind(retry.map(|r| &r.request_id_hash.bytes))
    .bind(retry.map(|r| &r.payload_hash.bytes))
    .bind(retry.map(|r| r.policy_revision))
    .bind(retry.map(|r| &r.envelope.encrypted_response.0))
    .bind(retry.map(|r| &r.envelope.encryption_key_ref))
    .fetch_optional(executor)
    .await?)
}

/// Reads the consumed credential of an exact retry, with its envelope,
/// only if the retry may return the same response now (design section
/// 5.2.2), by the database's clock and in one statement: the credential of
/// `tenant_id` matching `token_hash` must carry a receipt for
/// `request_id_hash` and `payload_hash` (under the token's key version, or
/// it is [`RegistryError::Other`] before any statement runs), before its
/// retry deadline, with its envelope not purged; its successor still the
/// family's current generation (so unconsumed: a rotation consumes and
/// advances together); the family not revoked and before its idle deadline;
/// the client's policy for the audience still at the receipt's issued
/// revision; and the family's authentication live. Nothing is written, and
/// no deadline moves (LT-011). `None` otherwise, whichever condition failed:
/// the caller then treats the attempt as replay or `invalid_grant` by
/// design section 5.2.2. Whether the cached access token is unexpired is the
/// caller's, from the envelope.
pub async fn get_live_refresh_retry<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    token_hash: &KeyedDigest,
    request_id_hash: &KeyedDigest,
    payload_hash: &KeyedDigest,
) -> Result<Option<CliRefreshCredential>, RegistryError> {
    if request_id_hash.version != token_hash.version || payload_hash.version != token_hash.version {
        return Err(sqlx::Error::Encode(
            "a retry receipt's hashes are under its credential's key version".into(),
        )
        .into());
    }
    Ok(sqlx::query_as(concat!(
        "SELECT ",
        credential_columns!(),
        " FROM cli_refresh_credential c WHERE c.tenant_id = $1 \
         AND c.token_hash = $2 AND c.hash_key_version = $3 \
         AND c.retry_request_id_hash = $4 AND c.retry_payload_hash = $5 \
         AND c.retry_until > statement_timestamp() AND c.encrypted_retry_response IS NOT NULL \
         AND EXISTS (SELECT FROM cli_refresh_family f \
         JOIN human_access_policy hp ON hp.tenant_id = f.tenant_id \
         AND hp.oauth_client_id = f.oauth_client_id \
         AND hp.resource_server_id = f.resource_server_id \
         WHERE f.tenant_id = c.tenant_id AND f.id = c.family_id \
         AND f.current_generation = c.retry_successor_generation \
         AND f.revoked_at IS NULL AND f.idle_expires_at > statement_timestamp() \
         AND hp.revision = c.retry_policy_revision AND ",
        live_authentication!("f", "statement_timestamp()"),
        ")"
    ))
    .bind(tenant_id)
    .bind(&token_hash.bytes)
    .bind(&token_hash.version)
    .bind(&request_id_hash.bytes)
    .bind(&payload_hash.bytes)
    .fetch_optional(executor)
    .await?)
}

/// Revokes a refresh family of `tenant_id` at the database's clock and
/// returns it: on replay of a consumed credential (design section 5.2.2),
/// at `/oauth/revoke`, or when a tightening revokes it. A revoked family
/// is never rotated or extended again (`cli_refresh_family_transition`).
/// Revoking a revoked one keeps and returns its first `revoked_at` (`0016`
/// sets it once). One of another tenant is [`RegistryError::NotFound`]. No
/// authorization and no audit event.
#[cfg_attr(
    not(feature = "test-support"),
    expect(dead_code, reason = "no handler yet: tests only, through test_support")
)]
pub(crate) async fn revoke_cli_refresh_family<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    id: &str,
) -> Result<CliRefreshFamily, RegistryError> {
    sqlx::query_as(concat!(
        "UPDATE cli_refresh_family SET revoked_at = coalesce(revoked_at, statement_timestamp()) \
         WHERE tenant_id = $1 AND id = $2 RETURNING ",
        family_columns!()
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(executor)
    .await?
    .ok_or(RegistryError::NotFound)
}

/// Narrows the limits of every unrevoked refresh family of `tenant_id`, its
/// client `oauth_client_id` and its audience `resource_server_id`, when a
/// policy change tightens them (LT-005; design section 5.2.2): the absolute
/// deadline becomes at most `absolute_limit` after the family's creation,
/// the idle timeout at most `idle_timeout_seconds`, and the idle deadline
/// at most both the new absolute deadline and the new idle timeout after
/// the last rotation, the newest credential's issue (LT-001: the earliest
/// bound; a rotation committing alongside is not seen, which narrows more,
/// never less). Nothing is
/// ever extended: a limit looser than the family's leaves it as it is, and
/// `0016` refuses a raise (`cli_refresh_family_transition`). Returns the
/// families it wrote, by ID; a family narrowed into the past is expired. A
/// limit of zero is refused by the schema's checks; whether to narrow or
/// to revoke is the caller's. No authorization and no audit event.
#[cfg_attr(
    not(feature = "test-support"),
    expect(dead_code, reason = "no handler yet: tests only, through test_support")
)]
pub(crate) async fn narrow_cli_refresh_families<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    oauth_client_id: &str,
    resource_server_id: &str,
    absolute_limit: Duration,
    idle_timeout_seconds: i32,
) -> Result<Vec<CliRefreshFamily>, RegistryError> {
    let absolute_limit = lifetime_interval(absolute_limit)?;
    let mut families: Vec<CliRefreshFamily> = sqlx::query_as(concat!(
        "UPDATE cli_refresh_family \
         SET absolute_expires_at = least(absolute_expires_at, created_at + $4), \
         idle_timeout_seconds = least(idle_timeout_seconds, $5), \
         idle_expires_at = least(idle_expires_at, created_at + $4, \
         coalesce((SELECT max(c.issued_at) FROM cli_refresh_credential c \
         WHERE c.tenant_id = cli_refresh_family.tenant_id \
         AND c.family_id = cli_refresh_family.id), created_at) \
         + least(idle_timeout_seconds, $5) * interval '1 second') \
         WHERE tenant_id = $1 AND oauth_client_id = $2 AND resource_server_id = $3 \
         AND revoked_at IS NULL RETURNING ",
        family_columns!()
    ))
    .bind(tenant_id)
    .bind(oauth_client_id)
    .bind(resource_server_id)
    .bind(absolute_limit)
    .bind(idle_timeout_seconds)
    .fetch_all(executor)
    .await?;
    families.sort_unstable_by(|a, b| a.id.cmp(&b.id));
    Ok(families)
}

/// Purges, by the database's clock, the response envelopes of the refresh
/// credentials of `tenant_id` whose retry deadline has passed (design
/// section 5.2.2: "purge the envelope at expiry"), keeping their receipts,
/// so an attempt after the window is still recognized as a retry and
/// handled as replay. Returns how many it purged. No authorization and no
/// audit event.
#[cfg_attr(
    not(feature = "test-support"),
    expect(dead_code, reason = "no handler yet: tests only, through test_support")
)]
pub(crate) async fn purge_expired_refresh_retry_envelopes<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
) -> Result<u64, RegistryError> {
    Ok(sqlx::query(
        "UPDATE cli_refresh_credential \
         SET encrypted_retry_response = NULL, retry_encryption_key_ref = NULL \
         WHERE tenant_id = $1 AND encrypted_retry_response IS NOT NULL \
         AND retry_until <= statement_timestamp()",
    )
    .bind(tenant_id)
    .execute(executor)
    .await?
    .rows_affected())
}
