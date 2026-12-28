//! The human-login writers that a normal build keeps crate-private, for
//! tests only.
//!
//! Each writes a `0014` or `0015` row with no authorization, no audit event and no
//! rule beyond the database's checks, so it is crate-private (`pub(crate)`)
//! and nothing in the crate calls it yet: the M3 handlers and the admin
//! writes that authorize and audit them are later work. Tests, which are
//! crates of their own, reach each through the wrapper of the same name
//! here, compiled only with the `test-support` feature, which only test
//! targets turn on.

use sqlx::PgExecutor;

use super::{
    ApplicationOrigin, BrowserFlowBinding, FlowKind, HumanAccessPolicy, HumanAuthentication,
    HumanProvider, KeyedDigest, NewApplicationOrigin, NewBrowserFlowBinding, NewHumanAccessPolicy,
    NewHumanAuthentication, NewHumanProvider, NewOAuthClient, NewOidcTransaction, NewSession,
    OAuthClient, OidcTransaction, OriginSecurityTarget, Session, authentication, config, flow,
    session,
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
