//! The native authorization state of `0016`: native authorization requests
//! and their one-time codes.

use sqlx::{PgExecutor, types::Json};

use super::{
    KeyedDigest, NewOAuthAuthorizationCode, NewOAuthAuthorizationRequest, OAuthAuthorizationCode,
    OAuthAuthorizationRequest, OpaqueBytes, model::lifetime_interval,
};
use crate::persistence::registry::{RegistryError, micros};

macro_rules! request_columns {
    () => {
        concat!(
            "id, id_hash, hash_key_version, tenant_id, oauth_client_id, browser_flow_hash, \
             principal_id, human_authentication_id, provider_id, provider_auth_epoch, \
             tenant_auth_generation, redirect_uri, pkce_challenge, resource_server_id, scopes, \
             protected_client_state, client_state_key_ref, request_digest, csrf_verifier, \
             confirmation_status, ",
            micros!("created_at"),
            ", ",
            micros!("approved_at"),
            ", ",
            micros!("expires_at"),
            ", ",
            micros!("consumed_at")
        )
    };
}

// `row_ref` names the row in an unreadable-timestamp error: the hex of its
// hash, never a secret.
macro_rules! code_columns {
    () => {
        concat!(
            "encode(code_hash, 'hex') AS row_ref, code_hash, hash_key_version, tenant_id, \
             request_id, oauth_client_id, principal_id, human_authentication_id, redirect_uri, \
             pkce_challenge, resource_server_id, scopes, human_access_policy_id, \
             human_access_policy_revision, ",
            micros!("issued_at"),
            ", ",
            micros!("expires_at"),
            ", ",
            micros!("consumed_at")
        )
    };
}

// The live conditions of an authenticated native request, by the database's
// clock: of its tenant ($1), matching the request handle's hash ($2, $3)
// and naming the native binding of the browser's cookie ($4, $5) under the
// row's key version; authenticated, not consumed and not expired; that
// binding not consumed and not expired; its provider the tenant's active
// provider at the request's `auth_epoch` and `auth_generation`; and its
// authentication at those epochs, not revoked and not expired.
macro_rules! live_request {
    () => {
        "tenant_id = $1 AND id_hash = $2 AND hash_key_version = $3 \
         AND browser_flow_hash = $4 AND hash_key_version = $5 \
         AND confirmation_status = 'authenticated' \
         AND consumed_at IS NULL AND expires_at > statement_timestamp() \
         AND EXISTS (SELECT FROM browser_flow_binding b \
         WHERE b.tenant_id = oauth_authorization_request.tenant_id \
         AND b.id_hash = oauth_authorization_request.browser_flow_hash \
         AND b.hash_key_version = oauth_authorization_request.hash_key_version \
         AND b.consumed_at IS NULL AND b.expires_at > statement_timestamp()) \
         AND EXISTS (SELECT FROM human_provider p \
         JOIN tenant_login_state s ON s.tenant_id = p.tenant_id \
         WHERE p.tenant_id = oauth_authorization_request.tenant_id \
         AND p.id = oauth_authorization_request.provider_id \
         AND s.active_provider_id = p.id \
         AND p.auth_epoch = oauth_authorization_request.provider_auth_epoch \
         AND s.auth_generation = oauth_authorization_request.tenant_auth_generation) \
         AND EXISTS (SELECT FROM human_authentication a \
         WHERE a.tenant_id = oauth_authorization_request.tenant_id \
         AND a.id = oauth_authorization_request.human_authentication_id \
         AND a.provider_auth_epoch = oauth_authorization_request.provider_auth_epoch \
         AND a.tenant_auth_generation = oauth_authorization_request.tenant_auth_generation \
         AND a.revoked_at IS NULL AND a.expires_at > statement_timestamp())"
    };
}

// Consumes, as of the statement, the binding a request named when it was
// consumed (`$ended` its CTE). A binding already consumed keeps its time.
macro_rules! retire_binding {
    ($ended:literal, $hash:literal) => {
        concat!(
            "UPDATE browser_flow_binding b \
             SET consumed_at = coalesce(b.consumed_at, statement_timestamp()) FROM ",
            $ended,
            " r WHERE b.tenant_id = r.tenant_id AND b.id_hash = r.",
            $hash,
            " AND b.hash_key_version = r.hash_key_version RETURNING b.id_hash"
        )
    };
}

/// Records a native authorization request at `/oauth/authorize`,
/// [`ConfirmationStatus::Pending`](super::ConfirmationStatus::Pending) with
/// no human, created now by the database's clock and expiring `lifetime`
/// later, which must be positive and at most 15 minutes
/// (`oauth_authorization_request_lifetime_check`). Its binding must be a
/// native binding of the tenant under the row's key version
/// (`oauth_authorization_request_browser_flow_fkey`), held by no other
/// request (`oauth_authorization_request_browser_flow_key`); its client a
/// client of the tenant; its provider a provider of the tenant; its
/// audience assigned to the tenant and enabled
/// (`oauth_authorization_request_assignment_active`); the redirect an IP
/// loopback URI with a port, the challenge an S256 challenge. The two hashes
/// must share one key version, or it is [`RegistryError::Other`] before any
/// statement runs. That the audience, scopes and redirect are the client's
/// is the caller's; whether the binding is live and the epochs current is
/// checked when the request is used, not here. A handle hash already stored
/// under the same key version, or an ID already stored, is
/// [`RegistryError::AlreadyExists`]. No authorization and no audit event.
#[cfg_attr(
    not(feature = "test-support"),
    expect(dead_code, reason = "no handler yet: tests only, through test_support")
)]
pub(crate) async fn create_authorization_request<'e>(
    executor: impl PgExecutor<'e>,
    new: &NewOAuthAuthorizationRequest,
) -> Result<OAuthAuthorizationRequest, RegistryError> {
    let version = &new.id_hash.version;
    if new.browser_flow_hash.version != *version {
        return Err(sqlx::Error::Encode(
            "the hashes of a native request share one key version".into(),
        )
        .into());
    }
    let lifetime = lifetime_interval(new.lifetime)?;
    Ok(sqlx::query_as(concat!(
        "INSERT INTO oauth_authorization_request \
         (id, id_hash, hash_key_version, tenant_id, oauth_client_id, browser_flow_hash, \
         provider_id, provider_auth_epoch, tenant_auth_generation, redirect_uri, pkce_challenge, \
         pkce_method, resource_server_id, scopes, protected_client_state, client_state_key_ref, \
         request_digest, csrf_verifier, created_at, expires_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, 'S256', $12, $13, $14, $15, $16, \
         $17, statement_timestamp(), statement_timestamp() + $18) RETURNING ",
        request_columns!()
    ))
    .bind(&new.id)
    .bind(&new.id_hash.bytes)
    .bind(version)
    .bind(&new.tenant_id)
    .bind(&new.oauth_client_id)
    .bind(&new.browser_flow_hash.bytes)
    .bind(&new.provider_id)
    .bind(new.provider_auth_epoch)
    .bind(new.tenant_auth_generation)
    .bind(&new.redirect_uri)
    .bind(&new.pkce_challenge)
    .bind(&new.resource_server_id)
    .bind(Json(&new.scopes))
    .bind(&new.protected_client_state.0)
    .bind(&new.client_state_key_ref)
    .bind(&new.request_digest.0)
    .bind(&new.csrf_verifier.0)
    .bind(lifetime)
    .fetch_one(executor)
    .await?)
}

/// Reads a native authorization request of `tenant_id` by its internal ID
/// as stored, in any state: never for a live decision, which
/// [`get_live_authorization_request`] makes. One of another tenant is
/// [`RegistryError::NotFound`].
pub async fn get_authorization_request<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    id: &str,
) -> Result<OAuthAuthorizationRequest, RegistryError> {
    sqlx::query_as(concat!(
        "SELECT ",
        request_columns!(),
        " FROM oauth_authorization_request WHERE tenant_id = $1 AND id = $2"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(executor)
    .await?
    .ok_or(RegistryError::NotFound)
}

/// Reads a native authorization request for the confirmation page only if
/// the crate-private `approve_authorization_request` would approve it now,
/// by the same conditions but the request digest, without approving it: of
/// `tenant_id`, matching `id_hash` and naming the native binding
/// `browser_flow_hash` of the browser's cookie, under one key version;
/// authenticated, unconsumed and unexpired; its binding unconsumed and
/// unexpired; its provider the tenant's active provider at the request's
/// `auth_epoch` and `auth_generation`; its authentication not revoked and
/// not expired. `None` otherwise, whichever condition failed; the caller
/// denies then. The client's, the principal's and the provider's status
/// are the caller's to check.
pub async fn get_live_authorization_request<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    id_hash: &KeyedDigest,
    browser_flow_hash: &KeyedDigest,
) -> Result<Option<OAuthAuthorizationRequest>, RegistryError> {
    Ok(sqlx::query_as(concat!(
        "SELECT ",
        request_columns!(),
        " FROM oauth_authorization_request WHERE ",
        live_request!()
    ))
    .bind(tenant_id)
    .bind(&id_hash.bytes)
    .bind(&id_hash.version)
    .bind(&browser_flow_hash.bytes)
    .bind(&browser_flow_hash.version)
    .fetch_optional(executor)
    .await?)
}

/// Stores the verified human on a pending native request at the issuer
/// callback and rotates its flow binding (design section 5.2; T40.12),
/// after the caller consumed the callback's OIDC transaction with its
/// binding. In one statement, which locks the request and judges every
/// deadline by the time it holds the lock: the request of `tenant_id` and
/// `id` must be pending, unconsumed and unexpired; the authentication
/// `human_authentication_id` of `principal_id` must be of the request's
/// provider and at the request's `auth_epoch` and `auth_generation`, not
/// revoked and not expired; the provider still the tenant's active
/// provider at those epochs; and the replacement binding
/// `browser_flow_hash` a native binding of the tenant under the request's
/// key version, other than the current one, unconsumed, unexpired and
/// expiring no later than the request (LT-024: the rotation never extends
/// the request). Then the request records the human and the replacement
/// binding and becomes authenticated, and the binding it named before is
/// consumed if it was not.
///
/// `None` otherwise, whichever condition failed, and nothing is written. Of
/// two racing calls for one request one gets it and the other `None`.
/// `0016` refuses a rotation without the authentication and an
/// authentication of an expired request
/// (`oauth_authorization_request_transition`). No authorization and no
/// audit event.
#[cfg_attr(
    not(feature = "test-support"),
    expect(dead_code, reason = "no handler yet: tests only, through test_support")
)]
pub(crate) async fn authenticate_authorization_request<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    id: &str,
    principal_id: &str,
    human_authentication_id: &str,
    browser_flow_hash: &KeyedDigest,
) -> Result<Option<OAuthAuthorizationRequest>, RegistryError> {
    // The deadlines are compared after the row is locked, with the time of
    // that moment: a write that waited for the lock must not use the time
    // it started at.
    Ok(sqlx::query_as(concat!(
        "WITH locked AS MATERIALIZED (SELECT id AS locked_id, \
         confirmation_status AS locked_status, consumed_at AS locked_consumed, \
         expires_at AS locked_expires, browser_flow_hash AS locked_flow \
         FROM oauth_authorization_request WHERE tenant_id = $1 AND id = $2 FOR UPDATE), \
         clock AS MATERIALIZED (SELECT locked.*, clock_timestamp() AS now FROM locked), \
         authenticated AS (UPDATE oauth_authorization_request r \
         SET principal_id = $3, human_authentication_id = $4, browser_flow_hash = $5, \
         confirmation_status = 'authenticated' FROM clock k \
         WHERE r.id = k.locked_id AND k.locked_status = 'pending' \
         AND k.locked_consumed IS NULL AND k.locked_expires > k.now \
         AND r.hash_key_version = $6 AND k.locked_flow <> $5 \
         AND EXISTS (SELECT FROM human_authentication a \
         WHERE a.tenant_id = r.tenant_id AND a.id = $4 AND a.principal_id = $3 \
         AND a.provider_id = r.provider_id \
         AND a.provider_auth_epoch = r.provider_auth_epoch \
         AND a.tenant_auth_generation = r.tenant_auth_generation \
         AND a.revoked_at IS NULL AND a.expires_at > k.now) \
         AND EXISTS (SELECT FROM human_provider p \
         JOIN tenant_login_state s ON s.tenant_id = p.tenant_id \
         WHERE p.tenant_id = r.tenant_id AND p.id = r.provider_id \
         AND s.active_provider_id = p.id AND p.auth_epoch = r.provider_auth_epoch \
         AND s.auth_generation = r.tenant_auth_generation) \
         AND EXISTS (SELECT FROM browser_flow_binding b \
         WHERE b.tenant_id = r.tenant_id AND b.id_hash = $5 \
         AND b.hash_key_version = r.hash_key_version AND b.flow_kind = 'native' \
         AND b.consumed_at IS NULL AND b.expires_at > k.now AND b.expires_at <= r.expires_at) \
         RETURNING r.*, k.locked_flow), \
         retired AS (",
        retire_binding!("authenticated", "locked_flow"),
        ") SELECT ",
        request_columns!(),
        " FROM authenticated"
    ))
    .bind(tenant_id)
    .bind(id)
    .bind(principal_id)
    .bind(human_authentication_id)
    .bind(&browser_flow_hash.bytes)
    .bind(&browser_flow_hash.version)
    .fetch_optional(executor)
    .await?)
}

/// Approves a native request at the confirmation POST and issues its one
/// code (design section 5.2; ADR-004 items 3 and 5; T40.3). One
/// conditional `UPDATE` by the statement's time, as every one-time consume:
/// the request must be live by the conditions of
/// [`get_live_authorization_request`] and carry `request_digest`, and the
/// client must have a policy for the request's audience. Then the request
/// is approved and consumed, its binding consumed, and the code
/// `code.code_hash` issued now, expiring `code.lifetime` later (at most 5
/// minutes, `oauth_authorization_code_lifetime_check`), with the request's
/// client, redirect, challenge, audience, scopes and authentication and
/// that policy at its current revision, the one approved (which
/// `create_cli_refresh_family` requires); the code is returned. The CSRF token, the anti-framing and
/// the "matches my CLI" acknowledgement are the caller's to check before.
///
/// `None` otherwise, whichever condition failed; the caller denies then. Of
/// two racing calls one gets the code and the other `None`. If a new native
/// start consumes the binding while the approval runs, the request is
/// approved and consumed all the same but no code is issued and the call
/// returns `None` (fail closed). These hold under `READ COMMITTED`,
/// PostgreSQL's default; in a caller transaction at `REPEATABLE READ` or
/// `SERIALIZABLE` the loser may instead fail with `40001`,
/// [`RegistryError::Retry`], which is a deny too until the whole transaction
/// is retried. A call that waited for a lock past the request's expiry can
/// still pass the statement-time check; `0016` then refuses the approval
/// (`oauth_authorization_request_transition`), an error, which is a deny
/// too. No authorization and no audit event.
#[cfg_attr(
    not(feature = "test-support"),
    expect(dead_code, reason = "no handler yet: tests only, through test_support")
)]
pub(crate) async fn approve_authorization_request<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    id_hash: &KeyedDigest,
    browser_flow_hash: &KeyedDigest,
    request_digest: &OpaqueBytes,
    code: &NewOAuthAuthorizationCode,
) -> Result<Option<OAuthAuthorizationCode>, RegistryError> {
    let lifetime = lifetime_interval(code.lifetime)?;
    Ok(sqlx::query_as(concat!(
        "WITH approved AS (UPDATE oauth_authorization_request \
         SET confirmation_status = 'approved', approved_at = statement_timestamp(), \
         consumed_at = statement_timestamp() WHERE ",
        live_request!(),
        " AND request_digest = $6 \
         AND EXISTS (SELECT FROM human_access_policy p \
         WHERE p.tenant_id = oauth_authorization_request.tenant_id \
         AND p.oauth_client_id = oauth_authorization_request.oauth_client_id \
         AND p.resource_server_id = oauth_authorization_request.resource_server_id) \
         RETURNING *), \
         flow AS (UPDATE browser_flow_binding b SET consumed_at = statement_timestamp() \
         FROM approved r WHERE b.tenant_id = r.tenant_id AND b.id_hash = r.browser_flow_hash \
         AND b.hash_key_version = r.hash_key_version AND b.consumed_at IS NULL \
         RETURNING b.id_hash), \
         issued AS (INSERT INTO oauth_authorization_code \
         (code_hash, hash_key_version, tenant_id, request_id, oauth_client_id, principal_id, \
         human_authentication_id, redirect_uri, pkce_challenge, pkce_method, resource_server_id, \
         scopes, human_access_policy_id, human_access_policy_revision, issued_at, expires_at) \
         SELECT $7, $8, r.tenant_id, r.id, r.oauth_client_id, r.principal_id, \
         r.human_authentication_id, r.redirect_uri, r.pkce_challenge, r.pkce_method, \
         r.resource_server_id, r.scopes, p.id, p.revision, statement_timestamp(), \
         statement_timestamp() + $9 \
         FROM approved r JOIN human_access_policy p ON p.tenant_id = r.tenant_id \
         AND p.oauth_client_id = r.oauth_client_id AND p.resource_server_id = r.resource_server_id \
         WHERE EXISTS (SELECT FROM flow) RETURNING ",
        code_columns!(),
        ") SELECT * FROM issued"
    ))
    .bind(tenant_id)
    .bind(&id_hash.bytes)
    .bind(&id_hash.version)
    .bind(&browser_flow_hash.bytes)
    .bind(&browser_flow_hash.version)
    .bind(&request_digest.0)
    .bind(&code.code_hash.bytes)
    .bind(&code.code_hash.version)
    .bind(lifetime)
    .fetch_optional(executor)
    .await?)
}

/// Denies a native request and consumes it with its binding: at the
/// confirmation, or before it when the callback fails (design section 5.2;
/// LT-022: no code). One conditional `UPDATE` by the statement's time, as
/// every one-time consume: the request of `tenant_id` must match `id_hash`
/// and name `browser_flow_hash`, under one key version, and be unconsumed;
/// an expired one is denied too, which consumes it. Its binding is consumed
/// if it was not. `None` for a request that is missing, of another tenant,
/// of another binding or already consumed (approved, denied or superseded);
/// of two racing calls one gets the request. No authorization and no audit
/// event.
#[cfg_attr(
    not(feature = "test-support"),
    expect(dead_code, reason = "no handler yet: tests only, through test_support")
)]
pub(crate) async fn deny_authorization_request<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    id_hash: &KeyedDigest,
    browser_flow_hash: &KeyedDigest,
) -> Result<Option<OAuthAuthorizationRequest>, RegistryError> {
    Ok(sqlx::query_as(concat!(
        "WITH denied AS (UPDATE oauth_authorization_request \
         SET confirmation_status = 'denied', consumed_at = statement_timestamp() \
         WHERE tenant_id = $1 AND id_hash = $2 AND hash_key_version = $3 \
         AND browser_flow_hash = $4 AND hash_key_version = $5 AND consumed_at IS NULL \
         RETURNING *), \
         retired AS (",
        retire_binding!("denied", "browser_flow_hash"),
        ") SELECT ",
        request_columns!(),
        " FROM denied"
    ))
    .bind(tenant_id)
    .bind(&id_hash.bytes)
    .bind(&id_hash.version)
    .bind(&browser_flow_hash.bytes)
    .bind(&browser_flow_hash.version)
    .fetch_optional(executor)
    .await?)
}

/// Consumes the unconsumed native request of `tenant_id` bound to the
/// binding `browser_flow_hash`, keeping its status, and that binding if it
/// was not: when a new native start replaces the cookie slot (design
/// section 5.2: the superseded tab then shows an explicit error) or when a
/// request is found expired. One conditional `UPDATE` by the statement's
/// time, as every one-time consume. `None` when no unconsumed request holds
/// that binding; of two racing calls one gets the request. No authorization
/// and no audit event.
#[cfg_attr(
    not(feature = "test-support"),
    expect(dead_code, reason = "no handler yet: tests only, through test_support")
)]
pub(crate) async fn consume_authorization_request<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    browser_flow_hash: &KeyedDigest,
) -> Result<Option<OAuthAuthorizationRequest>, RegistryError> {
    Ok(sqlx::query_as(concat!(
        "WITH consumed AS (UPDATE oauth_authorization_request \
         SET consumed_at = statement_timestamp() \
         WHERE tenant_id = $1 AND browser_flow_hash = $2 AND hash_key_version = $3 \
         AND consumed_at IS NULL RETURNING *), \
         retired AS (",
        retire_binding!("consumed", "browser_flow_hash"),
        ") SELECT ",
        request_columns!(),
        " FROM consumed"
    ))
    .bind(tenant_id)
    .bind(&browser_flow_hash.bytes)
    .bind(&browser_flow_hash.version)
    .fetch_optional(executor)
    .await?)
}

/// Reads an authorization code of `tenant_id` by its hash and key version
/// as stored, consumed or expired alike: never for a live decision. One of
/// another tenant is [`RegistryError::NotFound`].
pub async fn get_authorization_code<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    code_hash: &KeyedDigest,
) -> Result<OAuthAuthorizationCode, RegistryError> {
    sqlx::query_as(concat!(
        "SELECT ",
        code_columns!(),
        " FROM oauth_authorization_code \
         WHERE tenant_id = $1 AND code_hash = $2 AND hash_key_version = $3"
    ))
    .bind(tenant_id)
    .bind(&code_hash.bytes)
    .bind(&code_hash.version)
    .fetch_optional(executor)
    .await?
    .ok_or(RegistryError::NotFound)
}

/// Redeems an authorization code at `/oauth/token` (design section 5.2;
/// T40.3): one conditional `UPDATE` by the statement's time, as every
/// one-time consume. The code must be of `tenant_id` and the client
/// `oauth_client_id` the presented `client_id` resolved to, match
/// `code_hash`, the exact `redirect_uri` and `pkce_challenge` (the S256
/// challenge the caller computed from the presented verifier), be
/// unconsumed and unexpired, and its authentication live by the conditions
/// of [`get_live_human_authentication`](super::get_live_human_authentication)
/// (not revoked, not expired, its provider the tenant's active provider,
/// both epochs current). Then it is consumed and returned; the caller
/// creates the refresh family in the same transaction.
///
/// `None` otherwise, whichever condition failed; the caller denies then. Of
/// two racing calls one gets the code and the other `None`, under `READ
/// COMMITTED`, PostgreSQL's default; in a caller transaction at `REPEATABLE
/// READ` or `SERIALIZABLE` the loser may instead fail with `40001`,
/// [`RegistryError::Retry`], which is a deny too until the whole transaction
/// is retried. No authorization and no audit event.
#[cfg_attr(
    not(feature = "test-support"),
    expect(dead_code, reason = "no handler yet: tests only, through test_support")
)]
pub(crate) async fn consume_authorization_code<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    oauth_client_id: &str,
    code_hash: &KeyedDigest,
    redirect_uri: &str,
    pkce_challenge: &str,
) -> Result<Option<OAuthAuthorizationCode>, RegistryError> {
    Ok(sqlx::query_as(concat!(
        "UPDATE oauth_authorization_code SET consumed_at = statement_timestamp() \
         WHERE tenant_id = $1 AND oauth_client_id = $2 \
         AND code_hash = $3 AND hash_key_version = $4 \
         AND redirect_uri = $5 AND pkce_challenge = $6 \
         AND consumed_at IS NULL AND expires_at > statement_timestamp() \
         AND EXISTS (SELECT FROM human_authentication a \
         JOIN human_provider p ON p.tenant_id = a.tenant_id AND p.id = a.provider_id \
         JOIN tenant_login_state s ON s.tenant_id = a.tenant_id AND s.active_provider_id = p.id \
         WHERE a.tenant_id = oauth_authorization_code.tenant_id \
         AND a.id = oauth_authorization_code.human_authentication_id \
         AND a.revoked_at IS NULL AND a.expires_at > statement_timestamp() \
         AND p.auth_epoch = a.provider_auth_epoch \
         AND s.auth_generation = a.tenant_auth_generation) RETURNING ",
        code_columns!()
    ))
    .bind(tenant_id)
    .bind(oauth_client_id)
    .bind(&code_hash.bytes)
    .bind(&code_hash.version)
    .bind(redirect_uri)
    .bind(pkce_challenge)
    .fetch_optional(executor)
    .await?)
}
