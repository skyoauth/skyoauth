//! The human-login writers that a normal build keeps crate-private, for
//! tests only.
//!
//! Each writes a `0014`, `0015` or `0016` row with no authorization, no
//! audit event and no rule beyond the database's checks, so it is
//! crate-private (`pub(crate)`)
//! and nothing in the crate calls it yet: the M3 handlers and the admin
//! writes that authorize and audit them are later work. Tests, which are
//! crates of their own, reach each through the wrapper of the same name
//! here, compiled only with the `test-support` feature, which only test
//! targets turn on.

use std::time::Duration;

use sqlx::PgExecutor;

use super::{
    ApplicationOrigin, BrowserFlowBinding, CliRefreshCredential, CliRefreshFamily,
    CliRefreshRotation, FlowKind, HumanAccessPolicy, HumanAuthentication, HumanProvider,
    KeyedDigest, NewApplicationOrigin, NewBrowserFlowBinding, NewCliRefreshFamily,
    NewHumanAccessPolicy, NewHumanAuthentication, NewHumanProvider, NewOAuthAuthorizationCode,
    NewOAuthAuthorizationRequest, NewOAuthClient, NewOidcTransaction, NewSession,
    OAuthAuthorizationCode, OAuthAuthorizationRequest, OAuthClient, OidcTransaction, OpaqueBytes,
    OriginSecurityTarget, Session, authentication, config, flow, native, refresh, session,
};
use crate::persistence::registry::{RegistryError, Status};

/// The crate-private `create_application_origin`: an origin, not enrolled,
/// unauthorized and unaudited. Tests only.
pub async fn create_application_origin<'e>(
    executor: impl PgExecutor<'e>,
    new: &NewApplicationOrigin,
) -> Result<ApplicationOrigin, RegistryError> {
    config::create_application_origin(executor, new).await
}

/// The crate-private `update_application_origin_security`: an origin's
/// security state at the expected security revision, unauthorized and
/// unaudited. Tests only.
pub async fn update_application_origin_security<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    id: &str,
    expected_security_revision: i64,
    target: OriginSecurityTarget,
) -> Result<ApplicationOrigin, RegistryError> {
    config::update_application_origin_security(
        executor,
        tenant_id,
        id,
        expected_security_revision,
        target,
    )
    .await
}

/// The crate-private `create_oauth_client`: a client with its audiences,
/// unauthorized and unaudited. Tests only.
pub async fn create_oauth_client<'e>(
    executor: impl PgExecutor<'e>,
    new: &NewOAuthClient,
) -> Result<OAuthClient, RegistryError> {
    config::create_oauth_client(executor, new).await
}

/// The crate-private `update_oauth_client_status`, unauthorized and
/// unaudited. Tests only.
pub async fn update_oauth_client_status<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    id: &str,
    expected_revision: i64,
    status: Status,
) -> Result<OAuthClient, RegistryError> {
    config::update_oauth_client_status(executor, tenant_id, id, expected_revision, status).await
}

/// The crate-private `create_human_access_policy`, unauthorized and
/// unaudited. Tests only.
pub async fn create_human_access_policy<'e>(
    executor: impl PgExecutor<'e>,
    new: &NewHumanAccessPolicy,
) -> Result<HumanAccessPolicy, RegistryError> {
    config::create_human_access_policy(executor, new).await
}

/// The crate-private `update_human_access_policy_status`, unauthorized and
/// unaudited. Tests only.
pub async fn update_human_access_policy_status<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    id: &str,
    expected_revision: i64,
    status: Status,
) -> Result<HumanAccessPolicy, RegistryError> {
    config::update_human_access_policy_status(executor, tenant_id, id, expected_revision, status)
        .await
}

/// The crate-private `create_human_provider`: an inactive provider,
/// unauthorized and unaudited. Tests only.
pub async fn create_human_provider<'e>(
    executor: impl PgExecutor<'e>,
    new: &NewHumanProvider,
) -> Result<HumanProvider, RegistryError> {
    config::create_human_provider(executor, new).await
}

/// The crate-private `update_human_provider_status`, unauthorized and
/// unaudited. Tests only.
pub async fn update_human_provider_status<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    id: &str,
    expected_revision: i64,
    status: Status,
) -> Result<HumanProvider, RegistryError> {
    config::update_human_provider_status(executor, tenant_id, id, expected_revision, status).await
}

/// The crate-private `create_human_authentication`, unauthorized and
/// unaudited. Tests only.
pub async fn create_human_authentication<'e>(
    executor: impl PgExecutor<'e>,
    new: &NewHumanAuthentication,
) -> Result<HumanAuthentication, RegistryError> {
    authentication::create_human_authentication(executor, new).await
}

/// The crate-private `revoke_human_authentication`, unauthorized and
/// unaudited. Tests only.
pub async fn revoke_human_authentication<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    id: &str,
) -> Result<HumanAuthentication, RegistryError> {
    authentication::revoke_human_authentication(executor, tenant_id, id).await
}

/// The crate-private `create_browser_flow_binding`, unauthorized and
/// unaudited. Tests only.
pub async fn create_browser_flow_binding<'e>(
    executor: impl PgExecutor<'e>,
    new: &NewBrowserFlowBinding,
) -> Result<BrowserFlowBinding, RegistryError> {
    flow::create_browser_flow_binding(executor, new).await
}

/// The crate-private `consume_browser_flow_binding`, unauthorized and
/// unaudited. Tests only.
pub async fn consume_browser_flow_binding<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    flow_kind: FlowKind,
    application_origin_id: Option<&str>,
    id_hash: &KeyedDigest,
) -> Result<Option<BrowserFlowBinding>, RegistryError> {
    flow::consume_browser_flow_binding(
        executor,
        tenant_id,
        flow_kind,
        application_origin_id,
        id_hash,
    )
    .await
}

/// The crate-private `create_oidc_transaction`, unauthorized and
/// unaudited. Tests only.
pub async fn create_oidc_transaction<'e>(
    executor: impl PgExecutor<'e>,
    new: &NewOidcTransaction,
) -> Result<OidcTransaction, RegistryError> {
    flow::create_oidc_transaction(executor, new).await
}

/// The crate-private `consume_oidc_transaction`, unauthorized and
/// unaudited. Tests only.
pub async fn consume_oidc_transaction<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    flow_kind: FlowKind,
    application_origin_id: Option<&str>,
    state_hash: &KeyedDigest,
    browser_flow_hash: &KeyedDigest,
) -> Result<Option<OidcTransaction>, RegistryError> {
    flow::consume_oidc_transaction(
        executor,
        tenant_id,
        flow_kind,
        application_origin_id,
        state_hash,
        browser_flow_hash,
    )
    .await
}

/// The crate-private `create_session`, unauthorized and unaudited. Tests
/// only.
pub async fn create_session<'e>(
    executor: impl PgExecutor<'e>,
    new: &NewSession,
) -> Result<Session, RegistryError> {
    session::create_session(executor, new).await
}

/// The crate-private `touch_session`, unauthorized and unaudited. Tests
/// only.
pub async fn touch_session<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    internal_ref: &str,
) -> Result<Option<Session>, RegistryError> {
    session::touch_session(executor, tenant_id, internal_ref).await
}

/// The crate-private `revoke_session`, unauthorized and unaudited. Tests
/// only.
pub async fn revoke_session<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    internal_ref: &str,
) -> Result<Session, RegistryError> {
    session::revoke_session(executor, tenant_id, internal_ref).await
}

/// The crate-private `revoke_sessions_by_upstream_subject`, unauthorized
/// and unaudited. Tests only.
pub async fn revoke_sessions_by_upstream_subject<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    provider_id: &str,
    upstream_sub: &str,
    upstream_sid: Option<&str>,
) -> Result<Vec<Session>, RegistryError> {
    session::revoke_sessions_by_upstream_subject(
        executor,
        tenant_id,
        provider_id,
        upstream_sub,
        upstream_sid,
    )
    .await
}

/// The crate-private `create_authorization_request`, unauthorized and
/// unaudited. Tests only.
pub async fn create_authorization_request<'e>(
    executor: impl PgExecutor<'e>,
    new: &NewOAuthAuthorizationRequest,
) -> Result<OAuthAuthorizationRequest, RegistryError> {
    native::create_authorization_request(executor, new).await
}

/// The crate-private `authenticate_authorization_request`, unauthorized
/// and unaudited. Tests only.
pub async fn authenticate_authorization_request<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    id: &str,
    principal_id: &str,
    human_authentication_id: &str,
    browser_flow_hash: &KeyedDigest,
) -> Result<Option<OAuthAuthorizationRequest>, RegistryError> {
    native::authenticate_authorization_request(
        executor,
        tenant_id,
        id,
        principal_id,
        human_authentication_id,
        browser_flow_hash,
    )
    .await
}

/// The crate-private `approve_authorization_request`, unauthorized and
/// unaudited. Tests only.
pub async fn approve_authorization_request<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    id_hash: &KeyedDigest,
    browser_flow_hash: &KeyedDigest,
    request_digest: &OpaqueBytes,
    code: &NewOAuthAuthorizationCode,
) -> Result<Option<OAuthAuthorizationCode>, RegistryError> {
    native::approve_authorization_request(
        executor,
        tenant_id,
        id_hash,
        browser_flow_hash,
        request_digest,
        code,
    )
    .await
}

/// The crate-private `deny_authorization_request`, unauthorized and
/// unaudited. Tests only.
pub async fn deny_authorization_request<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    id_hash: &KeyedDigest,
    browser_flow_hash: &KeyedDigest,
) -> Result<Option<OAuthAuthorizationRequest>, RegistryError> {
    native::deny_authorization_request(executor, tenant_id, id_hash, browser_flow_hash).await
}

/// The crate-private `consume_authorization_request`, unauthorized and
/// unaudited. Tests only.
pub async fn consume_authorization_request<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    browser_flow_hash: &KeyedDigest,
) -> Result<Option<OAuthAuthorizationRequest>, RegistryError> {
    native::consume_authorization_request(executor, tenant_id, browser_flow_hash).await
}

/// The crate-private `consume_authorization_code`, unauthorized and
/// unaudited. Tests only.
pub async fn consume_authorization_code<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    oauth_client_id: &str,
    code_hash: &KeyedDigest,
    redirect_uri: &str,
    pkce_challenge: &str,
) -> Result<Option<OAuthAuthorizationCode>, RegistryError> {
    native::consume_authorization_code(
        executor,
        tenant_id,
        oauth_client_id,
        code_hash,
        redirect_uri,
        pkce_challenge,
    )
    .await
}

/// The crate-private `create_cli_refresh_family`, unauthorized and
/// unaudited. Tests only.
pub async fn create_cli_refresh_family<'e>(
    executor: impl PgExecutor<'e>,
    new: &NewCliRefreshFamily,
) -> Result<CliRefreshFamily, RegistryError> {
    refresh::create_cli_refresh_family(executor, new).await
}

/// The crate-private `rotate_cli_refresh_credential`, unauthorized and
/// unaudited. Tests only.
pub async fn rotate_cli_refresh_credential<'e>(
    executor: impl PgExecutor<'e>,
    rotation: &CliRefreshRotation,
) -> Result<Option<CliRefreshCredential>, RegistryError> {
    refresh::rotate_cli_refresh_credential(executor, rotation).await
}

/// The crate-private `revoke_cli_refresh_family`, unauthorized and
/// unaudited. Tests only.
pub async fn revoke_cli_refresh_family<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    id: &str,
) -> Result<CliRefreshFamily, RegistryError> {
    refresh::revoke_cli_refresh_family(executor, tenant_id, id).await
}

/// The crate-private `narrow_cli_refresh_families`, unauthorized and
/// unaudited. Tests only.
pub async fn narrow_cli_refresh_families<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    oauth_client_id: &str,
    resource_server_id: &str,
    absolute_limit: Duration,
    idle_timeout_seconds: i32,
) -> Result<Vec<CliRefreshFamily>, RegistryError> {
    refresh::narrow_cli_refresh_families(
        executor,
        tenant_id,
        oauth_client_id,
        resource_server_id,
        absolute_limit,
        idle_timeout_seconds,
    )
    .await
}

/// The crate-private `purge_expired_refresh_retry_envelopes`, unauthorized
/// and unaudited. Tests only.
pub async fn purge_expired_refresh_retry_envelopes<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
) -> Result<u64, RegistryError> {
    refresh::purge_expired_refresh_retry_envelopes(executor, tenant_id).await
}
