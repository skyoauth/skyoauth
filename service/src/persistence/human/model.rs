//! Typed rows of the `0014` human-login tables and the `0015` browser-state
//! tables, and the inputs of their writes.

use std::{
    fmt,
    time::{Duration, SystemTime},
};

use serde_json::Value;
use sqlx::{
    FromRow, Row,
    postgres::{PgRow, types::PgInterval},
};

use crate::persistence::registry::{
    InvariantKind, JsonObject, Origin, RegistryError, Status, json, required_timestamp, text,
    timestamp,
};

/// The security state of an application origin: its `security_status` and
/// `security_reason` together (design section 4.2, "Protected scope").
/// `security_reason` is `not_enrolled` or `incident` while the origin is
/// disabled and empty while it is enabled, so these three are the only
/// states (`0014` checks the pairing).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OriginSecurity {
    /// `enabled`, with no reason: the first approved gateway apply, or a
    /// named re-enable, enabled it.
    Enabled,
    /// `disabled` with `not_enrolled`: every new origin, until the first
    /// approved gateway apply that covers its protected scope.
    NotEnrolled,
    /// `disabled` with `incident`: a security disable. Only a named
    /// re-enable target clears it (design section 4.2, "Incident disable").
    Incident,
}

/// The security states an existing origin can be set to. There is no
/// `not_enrolled` target: only a new origin is in that state, and `0014`
/// refuses a return to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OriginSecurityTarget {
    /// [`OriginSecurity::Enabled`].
    Enabled,
    /// [`OriginSecurity::Incident`].
    Incident,
}

impl From<OriginSecurityTarget> for OriginSecurity {
    fn from(target: OriginSecurityTarget) -> Self {
        match target {
            OriginSecurityTarget::Enabled => Self::Enabled,
            OriginSecurityTarget::Incident => Self::Incident,
        }
    }
}

impl OriginSecurity {
    /// The stored `security_status`.
    pub fn status(self) -> Status {
        match self {
            Self::Enabled => Status::Enabled,
            Self::NotEnrolled | Self::Incident => Status::Disabled,
        }
    }

    /// The stored `security_reason`, `None` (SQL `NULL`) while enabled.
    pub fn reason(self) -> Option<&'static str> {
        match self {
            Self::Enabled => None,
            Self::NotEnrolled => Some("not_enrolled"),
            Self::Incident => Some("incident"),
        }
    }

    /// The state of a row's two columns; a pairing `0014` refuses is a
    /// decode error.
    fn from_row(row: &PgRow) -> Result<Self, sqlx::Error> {
        let status: Status = text(row, "security_status")?;
        let reason: Option<&str> = row.try_get("security_reason")?;
        match (status, reason) {
            (Status::Enabled, None) => Ok(Self::Enabled),
            (Status::Disabled, Some("not_enrolled")) => Ok(Self::NotEnrolled),
            (Status::Disabled, Some("incident")) => Ok(Self::Incident),
            _ => Err(sqlx::Error::ColumnDecode {
                index: "security_reason".into(),
                source: "not a security state of an application origin".into(),
            }),
        }
    }
}

/// An application origin (tasks section 3, `ApplicationOrigin`): one
/// canonical HTTPS origin bound to one tenant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplicationOrigin {
    pub id: String,
    /// Immutable.
    pub tenant_id: String,
    /// Globally unique and immutable.
    pub canonical_origin: String,
    pub security: OriginSecurity,
    /// 1 at insert, one more on every change of [`Self::security`]: the
    /// origin's compare-and-set counter.
    pub security_revision: i64,
    /// Immutable.
    pub created_at: SystemTime,
}

impl FromRow<'_, PgRow> for ApplicationOrigin {
    fn from_row(row: &PgRow) -> Result<Self, sqlx::Error> {
        const ORIGIN: Origin = Origin::new("application_origin");
        Ok(Self {
            id: row.try_get("id")?,
            tenant_id: row.try_get("tenant_id")?,
            canonical_origin: row.try_get("canonical_origin")?,
            security: OriginSecurity::from_row(row)?,
            security_revision: row.try_get("security_revision")?,
            created_at: required_timestamp(row, ORIGIN, "created_at")?,
        })
    }
}

/// The input of the crate-private writer `create_application_origin`.
/// A new origin is always [`OriginSecurity::NotEnrolled`] at security
/// revision 1, created now by the database's clock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewApplicationOrigin {
    pub id: String,
    pub tenant_id: String,
    pub canonical_origin: String,
}

/// A registered native OAuth client of SkyOAuth (tasks section 3,
/// `OAuthClient`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuthClient {
    pub id: String,
    /// Immutable.
    pub tenant_id: String,
    /// The public, generated, globally unique selector; immutable.
    pub client_id: String,
    /// Unique within the tenant.
    pub name: String,
    pub display_name: String,
    /// The registered loopback redirect rules, a JSON array whose rules the
    /// writing service checks.
    pub redirect_rules: Vec<Value>,
    /// The client's audiences, byte-wise, from `oauth_client_resource_server`.
    pub resource_server_ids: Vec<String>,
    pub allowed_scopes: Vec<String>,
    pub status: Status,
    pub revision: i64,
}

impl FromRow<'_, PgRow> for OAuthClient {
    fn from_row(row: &PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            id: row.try_get("id")?,
            tenant_id: row.try_get("tenant_id")?,
            client_id: row.try_get("client_id")?,
            name: row.try_get("name")?,
            display_name: row.try_get("display_name")?,
            redirect_rules: json(row, "redirect_rules")?,
            resource_server_ids: row.try_get("resource_server_ids")?,
            allowed_scopes: json(row, "allowed_scopes")?,
            status: text(row, "status")?,
            revision: row.try_get("revision")?,
        })
    }
}

/// The input of the crate-private writer `create_oauth_client`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewOAuthClient {
    pub id: String,
    pub tenant_id: String,
    pub client_id: String,
    pub name: String,
    pub display_name: String,
    pub redirect_rules: Vec<Value>,
    /// Each through an enabled assignment of the tenant (IR-080).
    pub resource_server_ids: Vec<String>,
    pub allowed_scopes: Vec<String>,
    pub status: Status,
}

/// The one consumer of a human access policy: an OAuth client or an
/// application origin of the policy's tenant.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum PolicyConsumer {
    /// `oauth_client_id`: a native client's policy, the only kind that may
    /// set refresh limits.
    OAuthClient(String),
    /// `application_origin_id`: a browser origin's policy.
    ApplicationOrigin(String),
}

impl PolicyConsumer {
    /// The `oauth_client_id` column.
    fn oauth_client_id(&self) -> Option<&str> {
        match self {
            Self::OAuthClient(id) => Some(id),
            Self::ApplicationOrigin(_) => None,
        }
    }

    /// The `application_origin_id` column.
    fn application_origin_id(&self) -> Option<&str> {
        match self {
            Self::OAuthClient(_) => None,
            Self::ApplicationOrigin(id) => Some(id),
        }
    }

    pub(super) fn columns(&self) -> (Option<&str>, Option<&str>) {
        (self.oauth_client_id(), self.application_origin_id())
    }
}

/// A human access policy (tasks section 3, `HumanAccessPolicy`): the
/// scope, lifetime and authentication ceilings of one consumer for one
/// audience.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HumanAccessPolicy {
    pub id: String,
    /// Immutable.
    pub tenant_id: String,
    /// Immutable.
    pub resource_server_id: String,
    /// Immutable.
    pub consumer: PolicyConsumer,
    pub allowed_scopes: Vec<String>,
    /// Seconds: at most 300, and at most 30 for an origin's policy.
    pub max_ttl: i32,
    pub required_authentication: JsonObject,
    /// Seconds, at most 7 days; `None` takes the 12-hour default. Only a
    /// client's policy sets it.
    pub refresh_absolute_limit_seconds: Option<i32>,
    /// Seconds, at most 24 hours and within the absolute limit; `None` takes
    /// the 1-hour default. Only a client's policy sets it.
    pub refresh_idle_timeout_seconds: Option<i32>,
    pub status: Status,
    pub revision: i64,
}

impl FromRow<'_, PgRow> for HumanAccessPolicy {
    fn from_row(row: &PgRow) -> Result<Self, sqlx::Error> {
        let client: Option<String> = row.try_get("oauth_client_id")?;
        let origin: Option<String> = row.try_get("application_origin_id")?;
        let consumer = match (client, origin) {
            (Some(client), None) => PolicyConsumer::OAuthClient(client),
            (None, Some(origin)) => PolicyConsumer::ApplicationOrigin(origin),
            _ => {
                return Err(sqlx::Error::ColumnDecode {
                    index: "oauth_client_id".into(),
                    source: "a policy has exactly one consumer".into(),
                });
            }
        };
        Ok(Self {
            id: row.try_get("id")?,
            tenant_id: row.try_get("tenant_id")?,
            resource_server_id: row.try_get("resource_server_id")?,
            consumer,
            allowed_scopes: json(row, "allowed_scopes")?,
            max_ttl: row.try_get("max_ttl")?,
            required_authentication: json(row, "required_authentication")?,
            refresh_absolute_limit_seconds: row.try_get("refresh_absolute_limit_seconds")?,
            refresh_idle_timeout_seconds: row.try_get("refresh_idle_timeout_seconds")?,
            status: text(row, "status")?,
            revision: row.try_get("revision")?,
        })
    }
}

/// The input of the crate-private writer `create_human_access_policy`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewHumanAccessPolicy {
    pub id: String,
    pub tenant_id: String,
    /// Through an enabled assignment of the tenant (IR-080).
    pub resource_server_id: String,
    pub consumer: PolicyConsumer,
    pub allowed_scopes: Vec<String>,
    pub max_ttl: i32,
    pub required_authentication: JsonObject,
    pub refresh_absolute_limit_seconds: Option<i32>,
    pub refresh_idle_timeout_seconds: Option<i32>,
    pub status: Status,
}

/// An upstream human provider of a tenant (tasks section 3,
/// `HumanProvider`). Whether it is the tenant's active provider is
/// [`TenantLoginState::active_provider_id`], never a column of its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HumanProvider {
    pub id: String,
    /// Immutable.
    pub tenant_id: String,
    /// Unique within the tenant.
    pub name: String,
    pub issuer: String,
    pub upstream_client_id: String,
    pub client_auth_method: String,
    /// A reference within the tenant's secret namespace, never secret bytes.
    pub credential_ref: String,
    /// Never lowered.
    pub credential_revision: i64,
    pub metadata: JsonObject,
    pub app_callback_config: JsonObject,
    pub native_callback_uri: String,
    /// Monotonic; only the provider transition (T13.9) advances it.
    pub auth_epoch: i64,
    pub status: Status,
    pub revision: i64,
}

impl FromRow<'_, PgRow> for HumanProvider {
    fn from_row(row: &PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            id: row.try_get("id")?,
            tenant_id: row.try_get("tenant_id")?,
            name: row.try_get("name")?,
            issuer: row.try_get("issuer")?,
            upstream_client_id: row.try_get("upstream_client_id")?,
            client_auth_method: row.try_get("client_auth_method")?,
            credential_ref: row.try_get("credential_ref")?,
            credential_revision: row.try_get("credential_revision")?,
            metadata: json(row, "metadata")?,
            app_callback_config: json(row, "app_callback_config")?,
            native_callback_uri: row.try_get("native_callback_uri")?,
            auth_epoch: row.try_get("auth_epoch")?,
            status: text(row, "status")?,
            revision: row.try_get("revision")?,
        })
    }
}

/// The input of the crate-private writer `create_human_provider`. A new
/// provider starts at `auth_epoch` 1 and `credential_revision` 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewHumanProvider {
    pub id: String,
    pub tenant_id: String,
    pub name: String,
    pub issuer: String,
    pub upstream_client_id: String,
    pub client_auth_method: String,
    pub credential_ref: String,
    pub metadata: JsonObject,
    pub app_callback_config: JsonObject,
    pub native_callback_uri: String,
    pub status: Status,
}

/// A tenant's login state (tasks section 3, `TenantLoginState`): the
/// authoritative active-provider pointer, the tenant's authentication
/// generation and its enrollment hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantLoginState {
    pub tenant_id: String,
    /// `None`: the tenant has no active provider.
    pub active_provider_id: Option<String>,
    /// Monotonic, never reset.
    pub auth_generation: i64,
    pub enrollment_hold: bool,
    pub revision: i64,
}

impl FromRow<'_, PgRow> for TenantLoginState {
    fn from_row(row: &PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            tenant_id: row.try_get("tenant_id")?,
            active_provider_id: row.try_get("active_provider_id")?,
            auth_generation: row.try_get("auth_generation")?,
            enrollment_hold: row.try_get("enrollment_hold")?,
            revision: row.try_get("revision")?,
        })
    }
}

/// One verified login of a human principal (tasks section 3,
/// `HumanAuthentication`), linked to the provider's `auth_epoch` and the
/// tenant's `auth_generation` at login. Fixed at insert but
/// [`Self::revoked_at`], which is set once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HumanAuthentication {
    pub id: String,
    pub tenant_id: String,
    /// A `human` principal of the tenant.
    pub principal_id: String,
    pub provider_id: String,
    pub provider_auth_epoch: i64,
    pub tenant_auth_generation: i64,
    pub auth_time: SystemTime,
    pub verified_auth_context: JsonObject,
    /// After [`Self::auth_time`].
    pub expires_at: SystemTime,
    pub revoked_at: Option<SystemTime>,
}

impl FromRow<'_, PgRow> for HumanAuthentication {
    fn from_row(row: &PgRow) -> Result<Self, sqlx::Error> {
        const ORIGIN: Origin = Origin::new("human_authentication");
        Ok(Self {
            id: row.try_get("id")?,
            tenant_id: row.try_get("tenant_id")?,
            principal_id: row.try_get("principal_id")?,
            provider_id: row.try_get("provider_id")?,
            provider_auth_epoch: row.try_get("provider_auth_epoch")?,
            tenant_auth_generation: row.try_get("tenant_auth_generation")?,
            auth_time: required_timestamp(row, ORIGIN, "auth_time")?,
            verified_auth_context: json(row, "verified_auth_context")?,
            expires_at: required_timestamp(row, ORIGIN, "expires_at")?,
            revoked_at: timestamp(row, ORIGIN, "revoked_at")?,
        })
    }
}

/// The input of the crate-private writer `create_human_authentication`.
/// The times are truncated to the microsecond, as the registry stores
/// every time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewHumanAuthentication {
    pub id: String,
    pub tenant_id: String,
    pub principal_id: String,
    pub provider_id: String,
    pub provider_auth_epoch: i64,
    pub tenant_auth_generation: i64,
    pub auth_time: SystemTime,
    pub verified_auth_context: JsonObject,
    pub expires_at: SystemTime,
}

/// A keyed hash the service computed over a browser secret (a flow cookie,
/// a state, a nonce or a session ticket) and the version of the key it
/// used (OQ-ADR003-1). `0015` stores these, never the secret (ADR-003
/// item 2); a lookup matches the version and the bytes. Its [`Debug`]
/// shows the version and the length, never the bytes.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct KeyedDigest {
    /// The key version, 1 to 255 bytes.
    pub version: String,
    /// The hash, 32 to 64 bytes.
    pub bytes: Vec<u8>,
}

impl fmt::Debug for KeyedDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyedDigest")
            .field("version", &self.version)
            .field("len", &self.bytes.len())
            .finish_non_exhaustive()
    }
}

/// Bytes `0015` stores and never reads: a protected PKCE context or a
/// CSRF verifier. Its [`Debug`] shows the length only.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct OpaqueBytes(pub Vec<u8>);

impl fmt::Debug for OpaqueBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpaqueBytes")
            .field("len", &self.0.len())
            .finish_non_exhaustive()
    }
}

/// The kind of a browser flow (ADR-003 item 6): an app login on a
/// registered application origin or a native login on the issuer origin.
/// The two are never interchangeable: a transaction belongs to a binding
/// of its own kind. Stored as `app` and `native` (inferred names).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FlowKind {
    /// `app`: the `__Host-skyoauth_login` cookie of an application origin.
    App,
    /// `native`: the `__Host-skyoauth_native` cookie of the issuer origin.
    Native,
}

impl FlowKind {
    /// The stored `flow_kind`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::App => "app",
            Self::Native => "native",
        }
    }

    fn from_row(row: &PgRow) -> Result<Self, sqlx::Error> {
        match row.try_get::<&str, _>("flow_kind")? {
            "app" => Ok(Self::App),
            "native" => Ok(Self::Native),
            _ => Err(sqlx::Error::ColumnDecode {
                index: "flow_kind".into(),
                source: "not a flow kind".into(),
            }),
        }
    }
}

/// A lifetime as the interval a writer adds to the database's clock,
/// truncated to the microsecond; one too long for an interval is an encode
/// error, [`RegistryError::Other`], before any statement runs.
pub(super) fn lifetime_interval(lifetime: Duration) -> Result<PgInterval, sqlx::Error> {
    i64::try_from(lifetime.as_micros())
        .map(|microseconds| PgInterval {
            months: 0,
            days: 0,
            microseconds,
        })
        .map_err(|_| sqlx::Error::Encode("lifetime out of range".into()))
}

/// The refusal of a write whose referenced row is missing from the tenant,
/// named as the foreign key `constraint` would name it.
pub(super) fn missing_reference(constraint: &'static str) -> RegistryError {
    RegistryError::Invariant {
        kind: InvariantKind::ForeignKey,
        constraint: Some(constraint),
    }
}

fn keyed_digest(row: &PgRow, column: &str) -> Result<KeyedDigest, sqlx::Error> {
    Ok(KeyedDigest {
        version: row.try_get("hash_key_version")?,
        bytes: row.try_get(column)?,
    })
}

/// A browser-flow binding (tasks section 3, `BrowserFlowBinding`): the
/// keyed hash of a flow cookie, consumed once. Fixed at insert but
/// [`Self::consumed_at`], which is set once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowserFlowBinding {
    /// The keyed hash of the cookie value; with its version, the key.
    pub id_hash: KeyedDigest,
    pub tenant_id: String,
    pub flow_kind: FlowKind,
    /// The origin the cookie was set on.
    pub canonical_origin: String,
    /// Set exactly for [`FlowKind::App`].
    pub application_origin_id: Option<String>,
    pub created_at: SystemTime,
    /// At most 15 minutes after [`Self::created_at`].
    pub expires_at: SystemTime,
    pub consumed_at: Option<SystemTime>,
}

impl FromRow<'_, PgRow> for BrowserFlowBinding {
    fn from_row(row: &PgRow) -> Result<Self, sqlx::Error> {
        const ORIGIN: Origin = Origin::with_id_column("browser_flow_binding", "row_ref");
        Ok(Self {
            id_hash: keyed_digest(row, "id_hash")?,
            tenant_id: row.try_get("tenant_id")?,
            flow_kind: FlowKind::from_row(row)?,
            canonical_origin: row.try_get("canonical_origin")?,
            application_origin_id: row.try_get("application_origin_id")?,
            created_at: required_timestamp(row, ORIGIN, "created_at")?,
            expires_at: required_timestamp(row, ORIGIN, "expires_at")?,
            consumed_at: timestamp(row, ORIGIN, "consumed_at")?,
        })
    }
}

/// The input of the crate-private writer `create_browser_flow_binding`.
/// The binding is created now by the database's clock and expires
/// `lifetime` later: the configured 10 minutes by default, at most 15
/// (`browser_flow_binding_lifetime_check`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewBrowserFlowBinding {
    pub id_hash: KeyedDigest,
    pub tenant_id: String,
    pub flow_kind: FlowKind,
    pub canonical_origin: String,
    /// `Some` exactly for [`FlowKind::App`].
    pub application_origin_id: Option<String>,
    pub lifetime: Duration,
}

/// An OIDC transaction (tasks section 3, `OIDCTransaction`): one upstream
/// login, bound to its browser-flow binding. Fixed at insert but
/// [`Self::consumed_at`], which is set once. Its three hashes share the
/// row's key version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcTransaction {
    /// The keyed hash of the `state`; with its version, the key.
    pub state_hash: KeyedDigest,
    pub tenant_id: String,
    pub flow_kind: FlowKind,
    /// The [`BrowserFlowBinding::id_hash`] of its binding.
    pub browser_flow_hash: KeyedDigest,
    pub provider_id: String,
    pub provider_auth_epoch: i64,
    pub tenant_auth_generation: i64,
    pub expected_issuer: String,
    pub expected_callback_uri: String,
    /// Set exactly for [`FlowKind::App`].
    pub application_origin_id: Option<String>,
    pub nonce_hash: KeyedDigest,
    /// Protected by the service with the key [`Self::pkce_context_key_ref`]
    /// names (OQ-ADR003-3).
    pub protected_pkce_context: OpaqueBytes,
    pub pkce_context_key_ref: String,
    pub validated_return_path: Option<String>,
    /// Only for [`FlowKind::Native`].
    pub native_request_id: Option<String>,
    pub created_at: SystemTime,
    pub expires_at: SystemTime,
    pub consumed_at: Option<SystemTime>,
}

impl FromRow<'_, PgRow> for OidcTransaction {
    fn from_row(row: &PgRow) -> Result<Self, sqlx::Error> {
        const ORIGIN: Origin = Origin::with_id_column("oidc_transaction", "row_ref");
        Ok(Self {
            state_hash: keyed_digest(row, "state_hash")?,
            tenant_id: row.try_get("tenant_id")?,
            flow_kind: FlowKind::from_row(row)?,
            browser_flow_hash: keyed_digest(row, "browser_flow_hash")?,
            provider_id: row.try_get("provider_id")?,
            provider_auth_epoch: row.try_get("provider_auth_epoch")?,
            tenant_auth_generation: row.try_get("tenant_auth_generation")?,
            expected_issuer: row.try_get("expected_issuer")?,
            expected_callback_uri: row.try_get("expected_callback_uri")?,
            application_origin_id: row.try_get("application_origin_id")?,
            nonce_hash: keyed_digest(row, "nonce_hash")?,
            protected_pkce_context: OpaqueBytes(row.try_get("protected_pkce_context")?),
            pkce_context_key_ref: row.try_get("pkce_context_key_ref")?,
            validated_return_path: row.try_get("validated_return_path")?,
            native_request_id: row.try_get("native_request_id")?,
            created_at: required_timestamp(row, ORIGIN, "created_at")?,
            expires_at: required_timestamp(row, ORIGIN, "expires_at")?,
            consumed_at: timestamp(row, ORIGIN, "consumed_at")?,
        })
    }
}

/// The input of the crate-private writer `create_oidc_transaction`. The
/// three hashes must share one key version, the row's. The transaction
/// expires `lifetime` after now by the database's clock, at most 15 minutes
/// (`oidc_transaction_lifetime_check`); it is consumed only while its
/// binding is live too.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewOidcTransaction {
    pub state_hash: KeyedDigest,
    pub tenant_id: String,
    pub flow_kind: FlowKind,
    pub browser_flow_hash: KeyedDigest,
    pub provider_id: String,
    pub provider_auth_epoch: i64,
    pub tenant_auth_generation: i64,
    pub expected_issuer: String,
    pub expected_callback_uri: String,
    pub application_origin_id: Option<String>,
    pub nonce_hash: KeyedDigest,
    pub protected_pkce_context: OpaqueBytes,
    pub pkce_context_key_ref: String,
    pub validated_return_path: Option<String>,
    pub native_request_id: Option<String>,
    pub lifetime: Duration,
}

/// A browser session (tasks section 3, `Session`) on its application
/// origin. Fixed at insert but the touch ([`Self::last_seen_at`],
/// [`Self::idle_expires_at`]) and [`Self::revoked_at`], which is set once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    /// The opaque reference a backend sees, never the cookie hash.
    pub internal_ref: String,
    /// The keyed hash of the session ticket.
    pub id_hash: KeyedDigest,
    pub tenant_id: String,
    pub application_origin_id: String,
    /// The authentication's principal.
    pub principal_id: String,
    pub human_authentication_id: String,
    /// The authentication's provider.
    pub provider_id: String,
    pub upstream_sub: String,
    pub upstream_sid: Option<String>,
    pub created_at: SystemTime,
    pub last_seen_at: SystemTime,
    /// Seconds, 1 to 86 400.
    pub idle_timeout_seconds: i32,
    /// At most [`Self::idle_timeout_seconds`] after [`Self::last_seen_at`]
    /// and never after [`Self::absolute_expires_at`].
    pub idle_expires_at: SystemTime,
    /// At most 7 days after [`Self::created_at`]; never extended.
    pub absolute_expires_at: SystemTime,
    pub revoked_at: Option<SystemTime>,
    /// Compared by the service, in constant time.
    pub csrf_verifier: OpaqueBytes,
}

impl FromRow<'_, PgRow> for Session {
    fn from_row(row: &PgRow) -> Result<Self, sqlx::Error> {
        const ORIGIN: Origin = Origin::with_id_column("session", "internal_ref");
        Ok(Self {
            internal_ref: row.try_get("internal_ref")?,
            id_hash: keyed_digest(row, "id_hash")?,
            tenant_id: row.try_get("tenant_id")?,
            application_origin_id: row.try_get("application_origin_id")?,
            principal_id: row.try_get("principal_id")?,
            human_authentication_id: row.try_get("human_authentication_id")?,
            provider_id: row.try_get("provider_id")?,
            upstream_sub: row.try_get("upstream_sub")?,
            upstream_sid: row.try_get("upstream_sid")?,
            created_at: required_timestamp(row, ORIGIN, "created_at")?,
            last_seen_at: required_timestamp(row, ORIGIN, "last_seen_at")?,
            idle_timeout_seconds: row.try_get("idle_timeout_seconds")?,
            idle_expires_at: required_timestamp(row, ORIGIN, "idle_expires_at")?,
            absolute_expires_at: required_timestamp(row, ORIGIN, "absolute_expires_at")?,
            revoked_at: timestamp(row, ORIGIN, "revoked_at")?,
            csrf_verifier: OpaqueBytes(row.try_get("csrf_verifier")?),
        })
    }
}

/// The input of the crate-private writer `create_session`. The session is
/// created and last seen now by the database's clock; it ends
/// `absolute_lifetime` later (default 24 hours, at most 7 days,
/// `session_absolute_lifetime_check`) and, while idle,
/// `idle_timeout_seconds` after its last touch (default 8 hours, at most
/// 24), whichever comes first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewSession {
    pub internal_ref: String,
    pub id_hash: KeyedDigest,
    pub tenant_id: String,
    pub application_origin_id: String,
    pub principal_id: String,
    pub human_authentication_id: String,
    pub provider_id: String,
    pub upstream_sub: String,
    pub upstream_sid: Option<String>,
    pub idle_timeout_seconds: i32,
    pub absolute_lifetime: Duration,
    pub csrf_verifier: OpaqueBytes,
}
