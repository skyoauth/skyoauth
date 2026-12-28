//! Typed reads and writes of the human-login anchors of migration `0014`
//! (B1 PR 1; tasks section 3): application origins, OAuth clients and
//! their audiences, human access policies, human providers, tenant login
//! states and human authentications.
//!
//! The functions follow the registry's conventions
//! ([`crate::persistence::registry`], "Rust registry surface" in
//! `service/migrations/README.md`): each runs one statement on any
//! [`sqlx::PgExecutor`], so a caller composes them in its own transaction;
//! IDs are caller-supplied opaque strings compared byte for byte (no
//! [`IdKind`](crate::ids::IdKind) exists for these tables yet: a kind is
//! added with its own ruling); a tenant-owned row is read and written
//! within its tenant, and one of another tenant is
//! [`RegistryError::NotFound`](crate::persistence::registry::RegistryError::NotFound);
//! an update is a compare-and-set on the row's revision
//! ([`RegistryError::StaleRevision`](crate::persistence::registry::RegistryError::StaleRevision)
//! when another write came first); and a database refusal maps to
//! [`RegistryError`](crate::persistence::registry::RegistryError) by
//! SQLSTATE and constraint name, the `0014` names being in
//! [`KNOWN_CONSTRAINTS`](crate::persistence::registry::KNOWN_CONSTRAINTS).
//!
//! # What is here
//!
//! Only what an M3 handler or the admin CRUD of these objects plausibly
//! needs: create, read and a status write for the configuration anchors
//! (for an origin the status write is its security state, checked on
//! `security_revision`); create, read, a live read and revoke for human
//! authentications; and a read of a tenant's login state. There is no
//! writer of the login state, of a provider's `auth_epoch` or of its
//! credential: the provider transition (T13.9) is the sole writer of the
//! pointer and the epochs, and credential-only rotation has its own
//! revision-checked path (design section 7.3).
//!
//! # Visibility
//!
//! The reads are public. The writers apply a write with no authorization,
//! no audit event and no rule beyond the database's checks, so they are
//! crate-private (`pub(crate)`) and nothing in the crate calls them yet;
//! tests reach each through a wrapper of the same name in the
//! `#[doc(hidden)]` module `test_support`, compiled only with the
//! `test-support` feature, as for the registry's writers.
//!
//! # Live decisions
//!
//! [`get_live_human_authentication`] is the read for a live decision: it
//! checks revocation, expiry and both epochs by the database's clock in one
//! statement. [`get_human_authentication`] returns the row as stored.
//!
//! # Timestamps
//!
//! As in the registry, times are written as microseconds since the Unix
//! epoch, truncated toward the past, and read back exactly; a stored time
//! outside the readable range is
//! [`RegistryError::UnreadableTimestamp`](crate::persistence::registry::RegistryError::UnreadableTimestamp).

mod authentication;
mod config;
mod model;
// Off in a normal build: for tests only, the writers of this module.
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub mod test_support;

pub use authentication::{
    get_human_authentication, get_live_human_authentication, get_tenant_login_state,
};
pub use config::{
    get_application_origin, get_application_origin_by_canonical_origin, get_human_access_policy,
    get_human_provider, get_oauth_client, get_oauth_client_by_client_id,
};
pub use model::{
    ApplicationOrigin, HumanAccessPolicy, HumanAuthentication, HumanProvider, NewApplicationOrigin,
    NewHumanAccessPolicy, NewHumanAuthentication, NewHumanProvider, NewOAuthClient, OAuthClient,
    OriginSecurity, OriginSecurityTarget, PolicyConsumer, TenantLoginState,
};
// The writers (`pub(crate)` in `config` and `authentication`) are not
// re-exported until a handler calls them; tests reach them through
// `test_support`.
