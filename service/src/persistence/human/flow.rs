//! The one-time browser-flow state of `0015`: browser-flow bindings and
//! OIDC transactions.

use sqlx::PgExecutor;

use super::{
    BrowserFlowBinding, FlowKind, KeyedDigest, NewBrowserFlowBinding, NewOidcTransaction,
    OidcTransaction, model::lifetime_interval,
};
use crate::persistence::registry::{RegistryError, micros};

// `row_ref` names the row in an unreadable-timestamp error: the hex of its
// hash, never a secret.
macro_rules! binding_columns {
    () => {
        concat!(
            "encode(id_hash, 'hex') AS row_ref, id_hash, hash_key_version, tenant_id, flow_kind, \
             canonical_origin, application_origin_id, ",
            micros!("created_at"),
            ", ",
            micros!("expires_at"),
            ", ",
            micros!("consumed_at")
        )
    };
}

macro_rules! transaction_columns {
    () => {
        concat!(
            "encode(state_hash, 'hex') AS row_ref, state_hash, hash_key_version, tenant_id, \
             flow_kind, browser_flow_hash, provider_id, provider_auth_epoch, \
             tenant_auth_generation, expected_issuer, expected_callback_uri, \
             application_origin_id, nonce_hash, protected_pkce_context, pkce_context_key_ref, \
             validated_return_path, native_request_id, ",
            micros!("created_at"),
            ", ",
            micros!("expires_at"),
            ", ",
            micros!("consumed_at")
        )
    };
}

// The live conditions of an OIDC transaction, by the database's clock: its
// tenant, flow kind and origin ($1 to $3), its state hash ($4, $5) and its
// binding's hash ($6, $7) under the row's key version; not consumed and
// not expired; its binding of the same tenant, kind and origin not
// consumed and not expired; and its provider the tenant's active provider
// at the transaction's `auth_epoch` and `auth_generation` (ADR-003 items
// 8, 14 and 15).
macro_rules! live_transaction {
    () => {
        "tenant_id = $1 AND flow_kind = $2 \
         AND application_origin_id IS NOT DISTINCT FROM $3::text \
         AND state_hash = $4 AND hash_key_version = $5 \
         AND browser_flow_hash = $6 AND hash_key_version = $7 \
         AND consumed_at IS NULL AND expires_at > statement_timestamp() \
         AND EXISTS (SELECT FROM browser_flow_binding b \
         WHERE b.tenant_id = oidc_transaction.tenant_id \
         AND b.id_hash = oidc_transaction.browser_flow_hash \
         AND b.hash_key_version = oidc_transaction.hash_key_version \
         AND b.flow_kind = oidc_transaction.flow_kind \
         AND b.application_origin_id IS NOT DISTINCT FROM oidc_transaction.application_origin_id \
         AND b.consumed_at IS NULL AND b.expires_at > statement_timestamp()) \
         AND EXISTS (SELECT FROM human_provider p \
         JOIN tenant_login_state s ON s.tenant_id = p.tenant_id \
         WHERE p.tenant_id = oidc_transaction.tenant_id \
         AND p.id = oidc_transaction.provider_id \
         AND s.active_provider_id = p.id \
         AND p.auth_epoch = oidc_transaction.provider_auth_epoch \
         AND s.auth_generation = oidc_transaction.tenant_auth_generation)"
    };
}

/// Records a browser-flow binding, created now by the database's clock and
/// expiring `lifetime` later. The origin must be an application origin of
/// the tenant (`browser_flow_binding_origin_id_fkey`), set exactly for an
/// app flow (`browser_flow_binding_origin_kind_check`); the lifetime must
/// be positive and at most 15 minutes (`browser_flow_binding_lifetime_check`).
/// A hash already stored under the same key version is
/// [`RegistryError::AlreadyExists`]. No authorization and no audit event.
#[cfg_attr(
    not(feature = "test-support"),
    expect(dead_code, reason = "no handler yet: tests only, through test_support")
)]
pub(crate) async fn create_browser_flow_binding<'e>(
    executor: impl PgExecutor<'e>,
    new: &NewBrowserFlowBinding,
) -> Result<BrowserFlowBinding, RegistryError> {
    let lifetime = lifetime_interval(new.lifetime)?;
    Ok(sqlx::query_as(concat!(
        "INSERT INTO browser_flow_binding \
         (id_hash, hash_key_version, tenant_id, flow_kind, canonical_origin, \
         application_origin_id, created_at, expires_at) \
         VALUES ($1, $2, $3, $4, $5, $6, statement_timestamp(), statement_timestamp() + $7) \
         RETURNING ",
        binding_columns!()
    ))
    .bind(&new.id_hash.bytes)
    .bind(&new.id_hash.version)
    .bind(&new.tenant_id)
    .bind(new.flow_kind.as_str())
    .bind(&new.canonical_origin)
    .bind(&new.application_origin_id)
    .bind(lifetime)
    .fetch_one(executor)
    .await?)
}

/// Reads a browser-flow binding of `tenant_id` by its hash and key version
/// as stored, consumed or expired alike: never for a live decision, which
/// the crate-private `consume_oidc_transaction` makes. One of another tenant
/// is [`RegistryError::NotFound`].
pub async fn get_browser_flow_binding<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    id_hash: &KeyedDigest,
) -> Result<BrowserFlowBinding, RegistryError> {
    sqlx::query_as(concat!(
        "SELECT ",
        binding_columns!(),
        " FROM browser_flow_binding \
         WHERE tenant_id = $1 AND id_hash = $2 AND hash_key_version = $3"
    ))
    .bind(tenant_id)
    .bind(&id_hash.bytes)
    .bind(&id_hash.version)
    .fetch_optional(executor)
    .await?
    .ok_or(RegistryError::NotFound)
}

/// Consumes a live browser-flow binding of `tenant_id` without a
/// transaction: the one a new flow in the same cookie slot replaces
/// (design section 5.1 step 5), named by the cookie the handler was sent,
/// its flow kind and its origin (`None` for a native flow). One
/// conditional `UPDATE` by the statement's time (`statement_timestamp()`),
/// as every one-time consume: the binding must match, be unconsumed and
/// unexpired. A new native start also consumes the request of the replaced
/// binding (the crate-private `consume_authorization_request`). `None` for a binding that is missing, of
/// another tenant, kind or origin, consumed or expired; of two racing calls
/// one gets the binding and the other `None`. That holds under `READ
/// COMMITTED`, PostgreSQL's default; in a caller transaction at `REPEATABLE
/// READ` or `SERIALIZABLE` the loser may instead fail with `40001`,
/// [`RegistryError::Retry`], which is a deny too until the whole transaction
/// is retried. No authorization and no audit event.
#[cfg_attr(
    not(feature = "test-support"),
    expect(dead_code, reason = "no handler yet: tests only, through test_support")
)]
pub(crate) async fn consume_browser_flow_binding<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    flow_kind: FlowKind,
    application_origin_id: Option<&str>,
    id_hash: &KeyedDigest,
) -> Result<Option<BrowserFlowBinding>, RegistryError> {
    Ok(sqlx::query_as(concat!(
        "UPDATE browser_flow_binding SET consumed_at = statement_timestamp() \
         WHERE tenant_id = $1 AND flow_kind = $2 \
         AND application_origin_id IS NOT DISTINCT FROM $3::text \
         AND id_hash = $4 AND hash_key_version = $5 \
         AND consumed_at IS NULL AND expires_at > statement_timestamp() RETURNING ",
        binding_columns!()
    ))
    .bind(tenant_id)
    .bind(flow_kind.as_str())
    .bind(application_origin_id)
    .bind(&id_hash.bytes)
    .bind(&id_hash.version)
    .fetch_optional(executor)
    .await?)
}

/// Records an OIDC transaction, created now by the database's clock and
/// expiring `lifetime` later, which must be positive and at most 15 minutes
/// (`oidc_transaction_lifetime_check`). Its binding must be a binding of the
/// same tenant, flow kind and key version
/// (`oidc_transaction_browser_flow_fkey`); its provider a provider of the
/// tenant (`oidc_transaction_provider_id_fkey`); its origin an application
/// origin of the tenant, set exactly for an app flow; and a native request
/// only for a native flow, a native request of the tenant
/// (`oidc_transaction_native_request_id_fkey`, `0016`); whether a native
/// flow requires one is open. The three hashes must share one key version, or
/// it is [`RegistryError::Other`] before any statement runs. Whether the
/// binding is live and the epochs current is checked when the transaction is
/// consumed, not here. A state hash already stored under the same key version is
/// [`RegistryError::AlreadyExists`]. No authorization and no audit event.
#[cfg_attr(
    not(feature = "test-support"),
    expect(dead_code, reason = "no handler yet: tests only, through test_support")
)]
pub(crate) async fn create_oidc_transaction<'e>(
    executor: impl PgExecutor<'e>,
    new: &NewOidcTransaction,
) -> Result<OidcTransaction, RegistryError> {
    let version = &new.state_hash.version;
    if new.browser_flow_hash.version != *version || new.nonce_hash.version != *version {
        return Err(sqlx::Error::Encode(
            "the hashes of a transaction share one key version".into(),
        )
        .into());
    }
    let lifetime = lifetime_interval(new.lifetime)?;
    Ok(sqlx::query_as(concat!(
        "INSERT INTO oidc_transaction \
         (state_hash, hash_key_version, tenant_id, flow_kind, browser_flow_hash, provider_id, \
         provider_auth_epoch, tenant_auth_generation, expected_issuer, expected_callback_uri, \
         application_origin_id, nonce_hash, protected_pkce_context, pkce_context_key_ref, \
         validated_return_path, native_request_id, created_at, expires_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, \
         statement_timestamp(), statement_timestamp() + $17) RETURNING ",
        transaction_columns!()
    ))
    .bind(&new.state_hash.bytes)
    .bind(version)
    .bind(&new.tenant_id)
    .bind(new.flow_kind.as_str())
    .bind(&new.browser_flow_hash.bytes)
    .bind(&new.provider_id)
    .bind(new.provider_auth_epoch)
    .bind(new.tenant_auth_generation)
    .bind(&new.expected_issuer)
    .bind(&new.expected_callback_uri)
    .bind(&new.application_origin_id)
    .bind(&new.nonce_hash.bytes)
    .bind(&new.protected_pkce_context.0)
    .bind(&new.pkce_context_key_ref)
    .bind(&new.validated_return_path)
    .bind(&new.native_request_id)
    .bind(lifetime)
    .fetch_one(executor)
    .await?)
}

/// Reads an OIDC transaction of `tenant_id` by its state hash and key
/// version as stored, consumed, expired or stale alike: never for a live
/// decision. One of another tenant is [`RegistryError::NotFound`].
pub async fn get_oidc_transaction<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    state_hash: &KeyedDigest,
) -> Result<OidcTransaction, RegistryError> {
    sqlx::query_as(concat!(
        "SELECT ",
        transaction_columns!(),
        " FROM oidc_transaction \
         WHERE tenant_id = $1 AND state_hash = $2 AND hash_key_version = $3"
    ))
    .bind(tenant_id)
    .bind(&state_hash.bytes)
    .bind(&state_hash.version)
    .fetch_optional(executor)
    .await?
    .ok_or(RegistryError::NotFound)
}

/// Consumes an OIDC transaction and its browser-flow binding together, at
/// the callback (design section 5.1 step 4; ADR-003 item 8): a state alone
/// is never enough. In one statement by the statement's time
/// (`statement_timestamp()`), as every one-time consume, the transaction
/// must be of `tenant_id`, `flow_kind` and
/// `application_origin_id` (`None` for a native flow), match `state_hash`
/// and name the binding `browser_flow_hash`, from the browser's flow
/// cookie, under the same key version; be unconsumed and unexpired; its
/// binding, of the same tenant, kind and origin, unconsumed and unexpired;
/// and its provider still the tenant's active provider at the
/// transaction's `auth_epoch` and `auth_generation`. Then both get
/// `consumed_at`, and the transaction is returned.
///
/// `None` otherwise, whichever condition failed; the caller denies then.
/// Of two racing calls for one transaction one gets it and the other
/// `None`. Two transactions of one binding racing each other consume at
/// most one binding: the call that loses the binding returns `None`, its
/// transaction consumed all the same (fail closed). These hold under `READ
/// COMMITTED`, PostgreSQL's default; in a caller transaction at `REPEATABLE
/// READ` or `SERIALIZABLE` the loser may instead fail with `40001`,
/// [`RegistryError::Retry`], which is a deny too until the whole transaction
/// is retried. No authorization and no audit event.
#[cfg_attr(
    not(feature = "test-support"),
    expect(dead_code, reason = "no handler yet: tests only, through test_support")
)]
pub(crate) async fn consume_oidc_transaction<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    flow_kind: FlowKind,
    application_origin_id: Option<&str>,
    state_hash: &KeyedDigest,
    browser_flow_hash: &KeyedDigest,
) -> Result<Option<OidcTransaction>, RegistryError> {
    Ok(sqlx::query_as(concat!(
        "WITH consumed AS (UPDATE oidc_transaction SET consumed_at = statement_timestamp() \
         WHERE ",
        live_transaction!(),
        " RETURNING ",
        transaction_columns!(),
        "), flow AS (UPDATE browser_flow_binding b SET consumed_at = statement_timestamp() \
         FROM consumed c WHERE b.tenant_id = c.tenant_id AND b.id_hash = c.browser_flow_hash \
         AND b.hash_key_version = c.hash_key_version AND b.consumed_at IS NULL \
         RETURNING b.id_hash) \
         SELECT consumed.* FROM consumed WHERE EXISTS (SELECT FROM flow)"
    ))
    .bind(tenant_id)
    .bind(flow_kind.as_str())
    .bind(application_origin_id)
    .bind(&state_hash.bytes)
    .bind(&state_hash.version)
    .bind(&browser_flow_hash.bytes)
    .bind(&browser_flow_hash.version)
    .fetch_optional(executor)
    .await?)
}

/// Reads an OIDC transaction only if the crate-private
/// `consume_oidc_transaction` would consume it now, by the same conditions,
/// without consuming it. `None` otherwise, whichever condition failed.
pub async fn get_live_oidc_transaction<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    flow_kind: FlowKind,
    application_origin_id: Option<&str>,
    state_hash: &KeyedDigest,
    browser_flow_hash: &KeyedDigest,
) -> Result<Option<OidcTransaction>, RegistryError> {
    Ok(sqlx::query_as(concat!(
        "SELECT ",
        transaction_columns!(),
        " FROM oidc_transaction WHERE ",
        live_transaction!()
    ))
    .bind(tenant_id)
    .bind(flow_kind.as_str())
    .bind(application_origin_id)
    .bind(&state_hash.bytes)
    .bind(&state_hash.version)
    .bind(&browser_flow_hash.bytes)
    .bind(&browser_flow_hash.version)
    .fetch_optional(executor)
    .await?)
}
