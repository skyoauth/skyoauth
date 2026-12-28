//! The login anchors of `0014`: a tenant's login state (read only) and its
//! human authentications.

use sqlx::{FromRow, PgExecutor, Row, types::Json};

use super::{
    HumanAuthentication, NewHumanAuthentication, TenantLoginState, model::missing_reference,
};
use crate::persistence::registry::{RegistryError, micros, since_epoch};

macro_rules! authentication_columns {
    () => {
        concat!(
            "id, tenant_id, principal_id, provider_id, provider_auth_epoch, \
             tenant_auth_generation, ",
            micros!("auth_time"),
            ", verified_auth_context, ",
            micros!("expires_at"),
            ", ",
            micros!("revoked_at")
        )
    };
}

/// Reads the login state of `tenant_id`. A tenant without one, which has
/// never had an active provider, is [`RegistryError::NotFound`]. There is
/// no writer here: the provider transition (T13.9) is the sole writer of
/// the pointer, the generation and the enrollment hold.
pub async fn get_tenant_login_state<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
) -> Result<TenantLoginState, RegistryError> {
    sqlx::query_as(
        "SELECT tenant_id, active_provider_id, auth_generation, enrollment_hold, revision \
         FROM tenant_login_state WHERE tenant_id = $1",
    )
    .bind(tenant_id)
    .fetch_optional(executor)
    .await?
    .ok_or(RegistryError::NotFound)
}

/// Records a verified login. The principal must be a `human` principal of
/// the tenant and the provider a provider of the tenant (foreign keys
/// `human_authentication_principal_id_fkey` and
/// `human_authentication_provider_id_fkey`); `expires_at` must be after
/// `auth_time` (`human_authentication_validity_check`).
///
/// The row is inserted only if its provider is the tenant's active provider
/// and its epochs are current: the provider's `auth_epoch` and the tenant's
/// `auth_generation`. Otherwise it is [`RegistryError::StaleRevision`] and
/// nothing is written; a tenant with no login state has no active provider.
/// A provider missing from the tenant is [`RegistryError::Invariant`]
/// naming `human_authentication_provider_id_fkey`, as the foreign key
/// would. The statement takes no lock, so a transition committing alongside
/// it can still leave a stale row, which [`get_live_human_authentication`]
/// refuses. A time outside the range the registry writes is
/// [`RegistryError::Other`] before any statement runs. No authorization and
/// no audit event.
#[cfg_attr(
    not(feature = "test-support"),
    expect(dead_code, reason = "no handler yet: tests only, through test_support")
)]
pub(crate) async fn create_human_authentication<'e>(
    executor: impl PgExecutor<'e>,
    new: &NewHumanAuthentication,
) -> Result<HumanAuthentication, RegistryError> {
    let auth_time = since_epoch(new.auth_time)?;
    let expires_at = since_epoch(new.expires_at)?;
    // The row is selected from the current provider and login state, so a
    // stale or missing one inserts nothing; `found` tells the two apart.
    let row = sqlx::query(concat!(
        "WITH provider AS (SELECT p.* FROM human_provider p \
         WHERE p.tenant_id = $2 AND p.id = $4), \
         created AS (INSERT INTO human_authentication \
         (id, tenant_id, principal_id, provider_id, provider_auth_epoch, tenant_auth_generation, \
         auth_time, verified_auth_context, expires_at) \
         SELECT $1, p.tenant_id, $3, p.id, p.auth_epoch, s.auth_generation, \
         timestamptz 'epoch' + $7, $8, timestamptz 'epoch' + $9 \
         FROM provider p \
         JOIN tenant_login_state s ON s.tenant_id = p.tenant_id AND s.active_provider_id = p.id \
         WHERE p.auth_epoch = $5 AND s.auth_generation = $6 RETURNING ",
        authentication_columns!(),
        ") SELECT created.*, EXISTS (SELECT FROM provider) AS found \
         FROM (SELECT) AS one LEFT JOIN created ON true"
    ))
    .bind(&new.id)
    .bind(&new.tenant_id)
    .bind(&new.principal_id)
    .bind(&new.provider_id)
    .bind(new.provider_auth_epoch)
    .bind(new.tenant_auth_generation)
    .bind(auth_time)
    .bind(Json(&new.verified_auth_context))
    .bind(expires_at)
    .fetch_one(executor)
    .await?;
    if row.try_get::<Option<&str>, _>("id")?.is_some() {
        Ok(HumanAuthentication::from_row(&row)?)
    } else if row.try_get("found")? {
        Err(RegistryError::StaleRevision)
    } else {
        Err(missing_reference("human_authentication_provider_id_fkey"))
    }
}

/// Reads a human authentication of `tenant_id` by ID as stored, revoked,
/// expired or stale alike: for administration and audit, never for a live
/// decision, which [`get_live_human_authentication`] makes.
pub async fn get_human_authentication<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    id: &str,
) -> Result<HumanAuthentication, RegistryError> {
    sqlx::query_as(concat!(
        "SELECT ",
        authentication_columns!(),
        " FROM human_authentication WHERE tenant_id = $1 AND id = $2"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(executor)
    .await?
    .ok_or(RegistryError::NotFound)
}

/// Reads a human authentication of `tenant_id` by ID only if it is live,
/// by the database's clock (`statement_timestamp()`) and in one statement:
/// not revoked, `expires_at` after now, its provider the tenant's active
/// provider, its `provider_auth_epoch` that provider's current `auth_epoch`
/// and its `tenant_auth_generation` the tenant's current `auth_generation`
/// (tasks section 3 "One-time state";
/// ADR-003 items 14 and 15). Every provider plan commit advances both
/// counters and the compromise transition the generation (lifetimes
/// section 4), so a switch, a rollback, a disable-only commit or a
/// compromise ends every authentication made before it. `None` for a row
/// that is missing, of another tenant or not live; the caller denies then,
/// whichever it is. A tenant without a login state has no live
/// authentication.
///
/// It reads without a lock, so it sees the state as of its statement: a
/// transition that commits after it is seen by the next read. Other live
/// checks (the tenant's, the principal's and the provider's status, the
/// session or the refresh family) are the caller's.
pub async fn get_live_human_authentication<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    id: &str,
) -> Result<Option<HumanAuthentication>, RegistryError> {
    Ok(sqlx::query_as(concat!(
        "SELECT ",
        authentication_columns!(),
        " FROM human_authentication WHERE tenant_id = $1 AND id = $2 \
         AND revoked_at IS NULL AND expires_at > statement_timestamp() \
         AND EXISTS (SELECT FROM human_provider p \
         JOIN tenant_login_state s ON s.tenant_id = p.tenant_id \
         WHERE p.tenant_id = human_authentication.tenant_id \
         AND p.id = human_authentication.provider_id \
         AND s.active_provider_id = p.id \
         AND p.auth_epoch = human_authentication.provider_auth_epoch \
         AND s.auth_generation = human_authentication.tenant_auth_generation)"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(executor)
    .await?)
}

/// Revokes a human authentication of `tenant_id` at the database's clock
/// (`statement_timestamp()`) and returns it. Revoking a revoked one keeps
/// and returns its first `revoked_at` (`0014` sets `revoked_at` once): the
/// `UPDATE` re-reads a row a concurrent revocation changed, so of two
/// racing calls both return the first one's time. One of another tenant is
/// [`RegistryError::NotFound`]. No authorization and no audit event.
#[cfg_attr(
    not(feature = "test-support"),
    expect(dead_code, reason = "no handler yet: tests only, through test_support")
)]
pub(crate) async fn revoke_human_authentication<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    id: &str,
) -> Result<HumanAuthentication, RegistryError> {
    sqlx::query_as(concat!(
        "UPDATE human_authentication \
         SET revoked_at = coalesce(revoked_at, statement_timestamp()) \
         WHERE tenant_id = $1 AND id = $2 RETURNING ",
        authentication_columns!()
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(executor)
    .await?
    .ok_or(RegistryError::NotFound)
}
