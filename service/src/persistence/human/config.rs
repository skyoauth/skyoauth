//! The configuration anchors of `0014`: application origins, OAuth clients
//! (with their audiences), human access policies and human providers.

use sqlx::{PgExecutor, types::Json};

use super::{
    ApplicationOrigin, HumanAccessPolicy, HumanProvider, NewApplicationOrigin,
    NewHumanAccessPolicy, NewHumanProvider, NewOAuthClient, OAuthClient, OriginSecurity,
    OriginSecurityTarget,
};
use crate::persistence::registry::{
    RegistryError, Status, micros, tenant_compare_and_set, updated,
};

macro_rules! origin_columns {
    () => {
        concat!(
            "id, tenant_id, canonical_origin, security_status, security_reason, \
             security_revision, ",
            micros!("created_at")
        )
    };
}

/// The columns of an [`OAuthClient`]: `resource_server_ids` is derived from
/// its list rows; the subquery names the table, not an alias, so the list
/// serves `SELECT` and `RETURNING`, as the registry's service identities do.
macro_rules! client_base_columns {
    () => {
        "id, tenant_id, client_id, name, display_name, redirect_rules, allowed_scopes, \
         status, revision"
    };
}

macro_rules! client_columns {
    () => {
        concat!(
            client_base_columns!(),
            ", ARRAY(SELECT r.resource_server_id FROM oauth_client_resource_server r \
             WHERE r.oauth_client_id = oauth_client.id \
             ORDER BY r.resource_server_id COLLATE \"C\") AS resource_server_ids"
        )
    };
}

macro_rules! policy_columns {
    () => {
        "id, tenant_id, resource_server_id, oauth_client_id, application_origin_id, \
         allowed_scopes, max_ttl, required_authentication, refresh_absolute_limit_seconds, \
         refresh_idle_timeout_seconds, status, revision"
    };
}

macro_rules! provider_columns {
    () => {
        "id, tenant_id, name, issuer, upstream_client_id, client_auth_method, credential_ref, \
         credential_revision, metadata, app_callback_config, native_callback_uri, auth_epoch, \
         status, revision"
    };
}

/// Creates an application origin of a tenant, [`OriginSecurity::NotEnrolled`]
/// at security revision 1 (`0014` refuses any other start). A canonical
/// origin another origin holds, in any tenant, is
/// [`RegistryError::AlreadyExists`] naming
/// `application_origin_canonical_origin_key`. No authorization and no audit
/// event: enrolling origin ownership is instance `security_admin`'s audited
/// write, which is later work.
#[cfg_attr(
    not(feature = "test-support"),
    expect(dead_code, reason = "no handler yet: tests only, through test_support")
)]
pub(crate) async fn create_application_origin<'e>(
    executor: impl PgExecutor<'e>,
    new: &NewApplicationOrigin,
) -> Result<ApplicationOrigin, RegistryError> {
    Ok(sqlx::query_as(concat!(
        "INSERT INTO application_origin \
         (id, tenant_id, canonical_origin, security_status, security_reason) \
         VALUES ($1, $2, $3, 'disabled', 'not_enrolled') RETURNING ",
        origin_columns!()
    ))
    .bind(&new.id)
    .bind(&new.tenant_id)
    .bind(&new.canonical_origin)
    .fetch_one(executor)
    .await?)
}

/// Reads an application origin of `tenant_id` by ID; one of another tenant
/// is [`RegistryError::NotFound`].
pub async fn get_application_origin<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    id: &str,
) -> Result<ApplicationOrigin, RegistryError> {
    sqlx::query_as(concat!(
        "SELECT ",
        origin_columns!(),
        " FROM application_origin WHERE tenant_id = $1 AND id = $2"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(executor)
    .await?
    .ok_or(RegistryError::NotFound)
}

/// Reads the application origin registered for `canonical_origin`, in any
/// tenant: the browser flow resolves the tenant from the registered origin,
/// never from the request (design section 4). The caller passes the
/// canonical form; the comparison is byte-wise.
pub async fn get_application_origin_by_canonical_origin<'e>(
    executor: impl PgExecutor<'e>,
    canonical_origin: &str,
) -> Result<ApplicationOrigin, RegistryError> {
    sqlx::query_as(concat!(
        "SELECT ",
        origin_columns!(),
        " FROM application_origin WHERE canonical_origin = $1"
    ))
    .bind(canonical_origin)
    .fetch_optional(executor)
    .await?
    .ok_or(RegistryError::NotFound)
}

/// Sets the security state of the application origin `id` of `tenant_id`
/// at `expected_security_revision` and advances its security revision by
/// one: the origin's status write (design section 4.2). A stale revision is
/// [`RegistryError::StaleRevision`], an origin of another tenant
/// [`RegistryError::NotFound`]. Which transitions are allowed (only the
/// first gateway apply enables a `not_enrolled` origin; only a named
/// re-enable target clears an `incident`) is the calling service's rule,
/// as are authorization and the audit event.
#[cfg_attr(
    not(feature = "test-support"),
    expect(dead_code, reason = "no handler yet: tests only, through test_support")
)]
pub(crate) async fn update_application_origin_security<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    id: &str,
    expected_security_revision: i64,
    target: OriginSecurityTarget,
) -> Result<ApplicationOrigin, RegistryError> {
    let security = OriginSecurity::from(target);
    let row = sqlx::query(concat!(
        "WITH updated AS (UPDATE application_origin \
         SET security_status = $4, security_reason = $5, \
         security_revision = security_revision + 1 \
         WHERE id = $1 AND security_revision = $2 AND tenant_id = $3 RETURNING ",
        origin_columns!(),
        ") SELECT updated.*, EXISTS (SELECT FROM application_origin \
         WHERE id = $1 AND tenant_id = $3) AS found \
         FROM (SELECT) AS one LEFT JOIN updated ON true"
    ))
    .bind(id)
    .bind(expected_security_revision)
    .bind(tenant_id)
    .bind(security.status().as_str())
    .bind(security.reason())
    .fetch_one(executor)
    .await?;
    updated(&row)
}

/// Creates an OAuth client with its audiences, in one statement. A
/// `client_id` another client holds, in any tenant, is
/// [`RegistryError::AlreadyExists`] naming `oauth_client_client_id_key`; a
/// name another client of the tenant has, `oauth_client_tenant_id_name_key`.
/// An audience without an assignment of the tenant is
/// [`RegistryError::Invariant`] of kind
/// [`InvariantKind::ForeignKey`](crate::persistence::registry::InvariantKind::ForeignKey)
/// naming `oauth_client_resource_server_assignment_fkey`; one whose
/// assignment is not enabled, of kind
/// [`InvariantKind::AssignmentActive`](crate::persistence::registry::InvariantKind::AssignmentActive)
/// (IR-080). Nothing is written then. No authorization and no audit event.
#[cfg_attr(
    not(feature = "test-support"),
    expect(dead_code, reason = "no handler yet: tests only, through test_support")
)]
pub(crate) async fn create_oauth_client<'e>(
    executor: impl PgExecutor<'e>,
    new: &NewOAuthClient,
) -> Result<OAuthClient, RegistryError> {
    Ok(sqlx::query_as(concat!(
        "WITH created AS (INSERT INTO oauth_client \
         (id, tenant_id, client_id, name, display_name, redirect_rules, allowed_scopes, status) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING ",
        client_base_columns!(),
        "), listed AS (INSERT INTO oauth_client_resource_server \
         (oauth_client_id, tenant_id, resource_server_id) \
         SELECT created.id, created.tenant_id, u.item FROM created, unnest($9::text[]) AS u(item) \
         RETURNING resource_server_id) \
         SELECT created.*, ARRAY(SELECT resource_server_id FROM listed \
         ORDER BY resource_server_id COLLATE \"C\") AS resource_server_ids FROM created"
    ))
    .bind(&new.id)
    .bind(&new.tenant_id)
    .bind(&new.client_id)
    .bind(&new.name)
    .bind(&new.display_name)
    .bind(Json(&new.redirect_rules))
    .bind(Json(&new.allowed_scopes))
    .bind(new.status.as_str())
    .bind(&new.resource_server_ids)
    .fetch_one(executor)
    .await?)
}

/// Reads an OAuth client of `tenant_id`, with its audiences, by ID.
pub async fn get_oauth_client<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    id: &str,
) -> Result<OAuthClient, RegistryError> {
    sqlx::query_as(concat!(
        "SELECT ",
        client_columns!(),
        " FROM oauth_client WHERE tenant_id = $1 AND id = $2"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(executor)
    .await?
    .ok_or(RegistryError::NotFound)
}

/// Reads the OAuth client whose public `client_id` this is, in any tenant:
/// `/oauth/authorize` resolves the client and its tenant from it (design
/// section 5.2). The comparison is byte-wise.
pub async fn get_oauth_client_by_client_id<'e>(
    executor: impl PgExecutor<'e>,
    client_id: &str,
) -> Result<OAuthClient, RegistryError> {
    sqlx::query_as(concat!(
        "SELECT ",
        client_columns!(),
        " FROM oauth_client WHERE client_id = $1"
    ))
    .bind(client_id)
    .fetch_optional(executor)
    .await?
    .ok_or(RegistryError::NotFound)
}

/// Sets the status of the OAuth client `id` of `tenant_id` at
/// `expected_revision` and advances its revision by one. Re-enabling is a
/// plain status change here; any approval it needs is the service's. No
/// authorization and no audit event.
#[cfg_attr(
    not(feature = "test-support"),
    expect(dead_code, reason = "no handler yet: tests only, through test_support")
)]
pub(crate) async fn update_oauth_client_status<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    id: &str,
    expected_revision: i64,
    status: Status,
) -> Result<OAuthClient, RegistryError> {
    let row = sqlx::query(tenant_compare_and_set!(
        "oauth_client",
        "status = $4",
        client_columns!()
    ))
    .bind(id)
    .bind(expected_revision)
    .bind(tenant_id)
    .bind(status.as_str())
    .fetch_one(executor)
    .await?;
    updated(&row)
}

/// Creates a human access policy for one consumer and one audience. A
/// second policy of the same consumer and audience is
/// [`RegistryError::AlreadyExists`] naming
/// `human_access_policy_client_audience_key` or
/// `human_access_policy_origin_audience_key`; a consumer or audience
/// assignment missing from the tenant, a foreign key error; an assignment
/// that is not enabled,
/// [`InvariantKind::AssignmentActive`](crate::persistence::registry::InvariantKind::AssignmentActive)
/// naming `human_access_policy_assignment_active` (IR-080). The refresh
/// limits and `max_ttl` are checked by `0014` (`..._check`). No
/// authorization and no audit event.
#[cfg_attr(
    not(feature = "test-support"),
    expect(dead_code, reason = "no handler yet: tests only, through test_support")
)]
pub(crate) async fn create_human_access_policy<'e>(
    executor: impl PgExecutor<'e>,
    new: &NewHumanAccessPolicy,
) -> Result<HumanAccessPolicy, RegistryError> {
    let (oauth_client_id, application_origin_id) = new.consumer.columns();
    Ok(sqlx::query_as(concat!(
        "INSERT INTO human_access_policy \
         (id, tenant_id, resource_server_id, oauth_client_id, application_origin_id, \
         allowed_scopes, max_ttl, required_authentication, refresh_absolute_limit_seconds, \
         refresh_idle_timeout_seconds, status) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) RETURNING ",
        policy_columns!()
    ))
    .bind(&new.id)
    .bind(&new.tenant_id)
    .bind(&new.resource_server_id)
    .bind(oauth_client_id)
    .bind(application_origin_id)
    .bind(Json(&new.allowed_scopes))
    .bind(new.max_ttl)
    .bind(Json(&new.required_authentication))
    .bind(new.refresh_absolute_limit_seconds)
    .bind(new.refresh_idle_timeout_seconds)
    .bind(new.status.as_str())
    .fetch_one(executor)
    .await?)
}

/// Reads a human access policy of `tenant_id` by ID.
pub async fn get_human_access_policy<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    id: &str,
) -> Result<HumanAccessPolicy, RegistryError> {
    sqlx::query_as(concat!(
        "SELECT ",
        policy_columns!(),
        " FROM human_access_policy WHERE tenant_id = $1 AND id = $2"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(executor)
    .await?
    .ok_or(RegistryError::NotFound)
}

/// Sets the status of the human access policy `id` of `tenant_id` at
/// `expected_revision` and advances its revision by one. No authorization
/// and no audit event.
#[cfg_attr(
    not(feature = "test-support"),
    expect(dead_code, reason = "no handler yet: tests only, through test_support")
)]
pub(crate) async fn update_human_access_policy_status<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    id: &str,
    expected_revision: i64,
    status: Status,
) -> Result<HumanAccessPolicy, RegistryError> {
    let row = sqlx::query(tenant_compare_and_set!(
        "human_access_policy",
        "status = $4",
        policy_columns!()
    ))
    .bind(id)
    .bind(expected_revision)
    .bind(tenant_id)
    .bind(status.as_str())
    .fetch_one(executor)
    .await?;
    updated(&row)
}

/// Creates a human provider of a tenant at `auth_epoch` 1 and
/// `credential_revision` 1. It does not make the provider active: only the
/// provider transition (T13.9) moves the tenant's login-state pointer. A
/// name another provider of the tenant has is
/// [`RegistryError::AlreadyExists`] naming
/// `human_provider_tenant_id_name_key`. That `credential_ref` resolves
/// within the tenant's secret namespace is the calling service's check. No
/// authorization and no audit event.
#[cfg_attr(
    not(feature = "test-support"),
    expect(dead_code, reason = "no handler yet: tests only, through test_support")
)]
pub(crate) async fn create_human_provider<'e>(
    executor: impl PgExecutor<'e>,
    new: &NewHumanProvider,
) -> Result<HumanProvider, RegistryError> {
    Ok(sqlx::query_as(concat!(
        "INSERT INTO human_provider \
         (id, tenant_id, name, issuer, upstream_client_id, client_auth_method, credential_ref, \
         metadata, app_callback_config, native_callback_uri, status) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) RETURNING ",
        provider_columns!()
    ))
    .bind(&new.id)
    .bind(&new.tenant_id)
    .bind(&new.name)
    .bind(&new.issuer)
    .bind(&new.upstream_client_id)
    .bind(&new.client_auth_method)
    .bind(&new.credential_ref)
    .bind(Json(&new.metadata))
    .bind(Json(&new.app_callback_config))
    .bind(&new.native_callback_uri)
    .bind(new.status.as_str())
    .fetch_one(executor)
    .await?)
}

/// Reads a human provider of `tenant_id` by ID.
pub async fn get_human_provider<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    id: &str,
) -> Result<HumanProvider, RegistryError> {
    sqlx::query_as(concat!(
        "SELECT ",
        provider_columns!(),
        " FROM human_provider WHERE tenant_id = $1 AND id = $2"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(executor)
    .await?
    .ok_or(RegistryError::NotFound)
}

/// Sets the status of the human provider `id` of `tenant_id` at
/// `expected_revision` and advances its revision by one; the epochs and
/// the credential do not change. Disabling the tenant's active provider is
/// [`RegistryError::Invariant`] of kind
/// [`InvariantKind::Check`](crate::persistence::registry::InvariantKind::Check)
/// naming `human_provider_active_enabled` (the `0014` guard; design
/// section 7.3): only the provider transition (T13.9) can take a provider
/// out of use. No authorization and no audit event.
#[cfg_attr(
    not(feature = "test-support"),
    expect(dead_code, reason = "no handler yet: tests only, through test_support")
)]
pub(crate) async fn update_human_provider_status<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    id: &str,
    expected_revision: i64,
    status: Status,
) -> Result<HumanProvider, RegistryError> {
    let row = sqlx::query(tenant_compare_and_set!(
        "human_provider",
        "status = $4",
        provider_columns!()
    ))
    .bind(id)
    .bind(expected_revision)
    .bind(tenant_id)
    .bind(status.as_str())
    .fetch_one(executor)
    .await?;
    updated(&row)
}
