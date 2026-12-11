//! Trust keysets, their versions and trust sources (`0004`). All three are
//! tenant-owned, so every read and update names the tenant.

use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, SystemTime},
};

use sqlx::{Connection as _, FromRow, PgExecutor, PgPool, Row, postgres::PgRow, types::Json};

use crate::{algorithm_policy::PolicyKey, jwk::parse_stored};

use super::{
    KeyAlgorithm, NewTrustKeyset, NewTrustKeysetVersion, NewTrustSource, Page, RegistryError,
    Status, TrustKeyset, TrustKeysetChanges, TrustKeysetVersion, TrustSource, TrustSourceChanges,
    micros,
    mirror::{CloseUnlessKept, SET_TIMEOUTS},
    model::{Origin, optional_since_epoch, required_timestamp, since_epoch, text, timestamp},
    tenant_compare_and_set, tenant_list_page, updated,
};

macro_rules! keyset_columns {
    () => {
        "id, tenant_id, name, status, revision"
    };
}

macro_rules! version_columns {
    () => {
        concat!(
            "id, tenant_id, keyset_id, public_jwks, fingerprint, ",
            micros!("effective_at"),
            ", ",
            micros!("expires_at"),
            ", status, provenance, revision"
        )
    };
}

macro_rules! source_columns {
    () => {
        "id, tenant_id, name, kind, exact_issuer, discovery_url, jwks_keyset_id, cluster_id, \
         token_review_endpoint, ca_bundle_ref, ca_fingerprint, reviewer_credential_ref, \
         review_timeout_ms, audiences, algorithms, proof_bounds, assertion_profile, \
         stale_revocation_acknowledged, replay_mode, status, revision"
    };
}
pub(super) use source_columns;

/// Creates a keyset at revision 1.
#[cfg_attr(
    not(feature = "test-support"),
    expect(dead_code, reason = "ungated: tests only, through test_support")
)]
pub(super) async fn create_trust_keyset<'e>(
    executor: impl PgExecutor<'e>,
    new: &NewTrustKeyset,
) -> Result<TrustKeyset, RegistryError> {
    Ok(sqlx::query_as(concat!(
        "INSERT INTO trust_keyset (id, tenant_id, name, status) VALUES ($1, $2, $3, $4) \
         RETURNING ",
        keyset_columns!()
    ))
    .bind(&new.id)
    .bind(&new.tenant_id)
    .bind(&new.name)
    .bind(new.status.as_str())
    .fetch_one(executor)
    .await?)
}

/// Reads a keyset of `tenant_id` by ID.
pub async fn get_trust_keyset<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    id: &str,
) -> Result<TrustKeyset, RegistryError> {
    sqlx::query_as(concat!(
        "SELECT ",
        keyset_columns!(),
        " FROM trust_keyset WHERE tenant_id = $1 AND id = $2"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(executor)
    .await?
    .ok_or(RegistryError::NotFound)
}

/// Lists the keysets of `tenant_id` by ID.
pub async fn list_trust_keysets<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    page: Page<'_>,
) -> Result<Vec<TrustKeyset>, RegistryError> {
    Ok(
        sqlx::query_as(tenant_list_page!("trust_keyset", keyset_columns!()))
            .bind(tenant_id)
            .bind(page.after_id())
            .bind(i64::from(page.limit()))
            .fetch_all(executor)
            .await?,
    )
}

/// Replaces the mutable columns of a keyset of `tenant_id` at
/// `expected_revision` and advances its revision by one.
#[cfg_attr(
    not(feature = "test-support"),
    expect(dead_code, reason = "ungated: tests only, through test_support")
)]
pub(super) async fn update_trust_keyset<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    id: &str,
    expected_revision: i64,
    changes: &TrustKeysetChanges,
) -> Result<TrustKeyset, RegistryError> {
    let row = sqlx::query(tenant_compare_and_set!(
        "trust_keyset",
        "name = $4, status = $5",
        keyset_columns!()
    ))
    .bind(id)
    .bind(expected_revision)
    .bind(tenant_id)
    .bind(&changes.name)
    .bind(changes.status.as_str())
    .fetch_one(executor)
    .await?;
    updated(&row)
}

/// Creates a version of a same-tenant keyset at revision 1. Versions are
/// immutable but for `status`, which [`update_trust_keyset_version`]
/// changes.
///
/// **The unchecked floor, crate-private.** This writer stores whatever
/// `public_jwks` and `fingerprint` it is given: no JWK rule, no point
/// check, no overlap check, no authorization and no audit event; only the
/// `0004` `CHECK`s apply. Within the crate only the keyset write path
/// ([`crate::trust::keyset`]) calls it, after its own checks, the gate and
/// with the audit event; it must stay unreachable from any endpoint. It was
/// public for the integration and scenario tests until the second-approver
/// proposal's PR 9 made it `pub(crate)`: those crates now reach it through
/// the `#[doc(hidden)]` `test_support` module of this registry, compiled
/// only with the `test-support` feature, which only their test targets
/// turn on (inferred: the mechanism, as PR 7's). The write path is the
/// gated
/// [`trust::keyset::submit_create_version`](crate::trust::keyset::submit_create_version),
/// which validates the upload, stores its canonical projection and
/// fingerprint, checks the overlap and appends the audit event; it must be
/// the only path that writes a keyset version outside tests.
pub(crate) async fn create_trust_keyset_version<'e>(
    executor: impl PgExecutor<'e>,
    new: &NewTrustKeysetVersion,
) -> Result<TrustKeysetVersion, RegistryError> {
    let effective_at = since_epoch(new.effective_at)?;
    let expires_at = optional_since_epoch(new.expires_at)?;
    Ok(sqlx::query_as(concat!(
        "INSERT INTO trust_keyset_version \
         (id, tenant_id, keyset_id, public_jwks, fingerprint, effective_at, expires_at, status, \
         provenance) VALUES ($1, $2, $3, $4, $5, timestamptz 'epoch' + $6::interval, \
         timestamptz 'epoch' + $7::interval, $8, $9) RETURNING ",
        version_columns!()
    ))
    .bind(&new.id)
    .bind(&new.tenant_id)
    .bind(&new.keyset_id)
    .bind(Json(&new.public_jwks))
    .bind(&new.fingerprint)
    .bind(effective_at)
    .bind(expires_at)
    .bind(new.status.as_str())
    .bind(Json(&new.provenance))
    .fetch_one(executor)
    .await?)
}

/// Reads a keyset version of `tenant_id` by ID.
pub async fn get_trust_keyset_version<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    id: &str,
) -> Result<TrustKeysetVersion, RegistryError> {
    sqlx::query_as(concat!(
        "SELECT ",
        version_columns!(),
        " FROM trust_keyset_version WHERE tenant_id = $1 AND id = $2"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(executor)
    .await?
    .ok_or(RegistryError::NotFound)
}

/// Lists the versions of the keyset `keyset_id` of `tenant_id` by ID
/// (inferred: per keyset, the set a verifier reads).
pub async fn list_trust_keyset_versions<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    keyset_id: &str,
    page: Page<'_>,
) -> Result<Vec<TrustKeysetVersion>, RegistryError> {
    Ok(sqlx::query_as(concat!(
        "SELECT ",
        version_columns!(),
        " FROM trust_keyset_version WHERE tenant_id = $1 AND keyset_id = $2 \
         AND ($3::text IS NULL OR id > $3 COLLATE \"C\") ORDER BY id COLLATE \"C\" LIMIT $4"
    ))
    .bind(tenant_id)
    .bind(keyset_id)
    .bind(page.after_id())
    .bind(i64::from(page.limit()))
    .fetch_all(executor)
    .await?)
}

/// One version of a keyset as the keyset write path
/// ([`crate::trust::keyset`]) reads it: its `public_jwks` as the text
/// PostgreSQL prints, not parsed, so the write path can bound it before
/// any parse.
pub(crate) struct KeysetVersionText {
    pub(crate) id: String,
    pub(crate) public_jwks: String,
    pub(crate) effective_at: SystemTime,
    pub(crate) expires_at: Option<SystemTime>,
    pub(crate) status: Status,
    pub(crate) revision: i64,
}

impl FromRow<'_, PgRow> for KeysetVersionText {
    fn from_row(row: &PgRow) -> Result<Self, sqlx::Error> {
        const ORIGIN: Origin = Origin::new("trust_keyset_version");
        Ok(Self {
            id: row.try_get("id")?,
            public_jwks: row.try_get("public_jwks")?,
            effective_at: required_timestamp(row, ORIGIN, "effective_at")?,
            expires_at: timestamp(row, ORIGIN, "expires_at")?,
            status: text(row, "status")?,
            revision: row.try_get("revision")?,
        })
    }
}

/// The enabled versions of the keyset `keyset_id` of `tenant_id`, by ID,
/// for the keyset write path, which holds the parent keyset row locked
/// while it reads them. A disabled version is never fetched, so neither its
/// size nor its content costs the write anything (inferred). Takes no lock
/// of its own.
pub(crate) async fn read_enabled_keyset_versions<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    keyset_id: &str,
) -> Result<Vec<KeysetVersionText>, RegistryError> {
    Ok(sqlx::query_as(concat!(
        "SELECT id, public_jwks::text AS public_jwks, ",
        micros!("effective_at"),
        ", ",
        micros!("expires_at"),
        ", status, revision FROM trust_keyset_version WHERE tenant_id = $1 AND keyset_id = $2 \
         AND status = 'enabled' ORDER BY id COLLATE \"C\""
    ))
    .bind(tenant_id)
    .bind(keyset_id)
    .fetch_all(executor)
    .await?)
}

/// The version `id` of `tenant_id`, for the keyset write path's enable,
/// read after the parent keyset row is locked; `None` if there is none.
/// Takes no lock of its own.
pub(crate) async fn read_keyset_version<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    id: &str,
) -> Result<Option<KeysetVersionText>, RegistryError> {
    Ok(sqlx::query_as(concat!(
        "SELECT id, public_jwks::text AS public_jwks, ",
        micros!("effective_at"),
        ", ",
        micros!("expires_at"),
        ", status, revision FROM trust_keyset_version WHERE tenant_id = $1 AND id = $2"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(executor)
    .await?)
}

/// Sets the `status` of the keyset version `id` of `tenant_id` at
/// `expected_revision` and advances the version's own revision by one, with
/// no tie to the keyset's revision (lead decision, 2026-11-21). Every other
/// column keeps its value. A version of another tenant is
/// [`RegistryError::NotFound`], whatever its revision.
///
/// Re-enabling a disabled version is a plain status change here; whether it
/// needs an approval, and any other widening rule, belongs to the service
/// layer (provisional lead pick, 2026-11-21).
///
/// A row holding a time outside the `0007` range checks fails the update
/// with `23514` while the checks are in force; with them dropped, the write
/// applies and the call returns [`RegistryError::UnreadableTimestamp`] (see
/// the module documentation, "Timestamps").
///
/// **The unchecked floor, crate-private**, like
/// [`create_trust_keyset_version`]: a re-enable here runs no overlap check,
/// no authorization and no audit event. Within the crate only the keyset
/// write path calls it, and tests reach it through the registry's
/// `test_support` module (PR 9); it must stay unreachable from any
/// endpoint. The write path is the gated
/// [`trust::keyset::submit_enable_version`](crate::trust::keyset::submit_enable_version)
/// and [`trust::keyset::disable_version`](crate::trust::keyset::disable_version)
/// (provisional lead pick, 2026-11-22).
pub(crate) async fn update_trust_keyset_version<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    id: &str,
    expected_revision: i64,
    status: Status,
) -> Result<TrustKeysetVersion, RegistryError> {
    let row = sqlx::query(tenant_compare_and_set!(
        "trust_keyset_version",
        "status = $4",
        version_columns!()
    ))
    .bind(id)
    .bind(expected_revision)
    .bind(tenant_id)
    .bind(status.as_str())
    .fetch_one(executor)
    .await?;
    updated(&row)
}

/// How many enabled keyset versions, of every tenant, hold a key on each
/// signature algorithm policy key: the objects the start's WARN counts per
/// flagged key (`docs/proposals/signature-algorithm-policy.md`, section 4).
/// The operator credentials and checkers on each key are counted apart
/// ([`IdentityKeyCounts`], slice 1b).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PolicyKeyCounts {
    /// Per policy key, the enabled versions with at least one key on it; a
    /// key with none is absent.
    pub versions: BTreeMap<PolicyKey, u64>,
    /// Enabled versions whose stored `public_jwks` does not parse
    /// ([`parse_stored`]), one longer than
    /// [`MAX_STORED_BYTES`](crate::jwk::MAX_STORED_BYTES) included, which
    /// is not fetched: counted on no key.
    pub unreadable: u64,
}

impl PolicyKeyCounts {
    /// The enabled versions with a key on `key`.
    pub fn versions_on(&self, key: PolicyKey) -> u64 {
        self.versions.get(&key).copied().unwrap_or(0)
    }
}

/// The page size of [`count_keyset_versions_by_policy_key`] (inferred).
const COUNT_PAGE: i64 = 100;

/// The transaction of [`count_keyset_versions_by_policy_key`]: read only,
/// and `READ COMMITTED` whatever the connection's default, so each page
/// reads its own snapshot.
const COUNT_BEGIN: &str = "BEGIN ISOLATION LEVEL READ COMMITTED, READ ONLY";

/// The bound of [`COUNT_PAGE_ROWS`]' SQL sizing of a stored set, as a
/// literal of the statement: [`parse_stored`]'s own limit on its input,
/// which is the set's text, `jwk::MAX_STORED_BYTES` (a unit test checks
/// they are equal). Written into the statement rather than bound, so a
/// test of the statement pins the bound the count uses.
macro_rules! max_stored_len {
    () => {
        "262144"
    };
}

/// One page of [`count_keyset_versions_by_policy_key`]: the enabled
/// versions after the ID `$1` (`NULL`: from the first), at most `$2`, by
/// ID. Each row is its ID, whether its `public_jwks` text is longer than
/// `jwk::MAX_STORED_BYTES`, and that text only when it is not (`NULL`
/// otherwise), so an oversized set is sized in SQL and never fetched.
pub(super) const COUNT_PAGE_ROWS: &str = concat!(
    "SELECT id, octet_length(public_jwks::text) > ",
    max_stored_len!(),
    " AS oversized, CASE WHEN octet_length(public_jwks::text) <= ",
    max_stored_len!(),
    " THEN public_jwks::text END FROM trust_keyset_version \
     WHERE status = 'enabled' AND ($1::text IS NULL OR id > $1 COLLATE \"C\") \
     ORDER BY id COLLATE \"C\" LIMIT $2"
);

/// Counts the enabled keyset versions of every tenant on each policy key
/// ([`PolicyKeyCounts`]), deriving each stored key's policy key from the
/// key itself ([`PublicKey::policy_key`](crate::jwk::PublicKey::policy_key):
/// the curve, or the RSA modulus size). Reads the versions by ID in pages
/// of 100, each page a statement of its own, so the count is not
/// one snapshot (inferred: it feeds a log line only). A stored set longer
/// than [`MAX_STORED_BYTES`](crate::jwk::MAX_STORED_BYTES), which
/// [`parse_stored`] would refuse unread, is sized in SQL and not fetched,
/// and counted as unreadable. Takes no lock and writes nothing.
///
/// Runs on one connection of `pool`, in a `READ ONLY` transaction with
/// `lock_timeout` and `statement_timeout` at `bound`, as the policy
/// mirror's, so the server ends a statement that waits longer (on a lock
/// another session holds, say). Cancel-safe in the same way: dropped in
/// the middle of a statement (a caller's timeout, a stop signal), it
/// closes its connection rather than return it to the pool, which would
/// wait for that statement before the pool could close.
///
/// # Errors
///
/// [`RegistryError`] of a read, a timeout among them; an unreadable stored
/// set is counted, not an error.
pub async fn count_keyset_versions_by_policy_key(
    pool: &PgPool,
    bound: Duration,
) -> Result<PolicyKeyCounts, RegistryError> {
    let mut guard = CloseUnlessKept::acquire(pool).await?;
    let mut transaction = guard.connection().begin_with(COUNT_BEGIN).await?;
    sqlx::query(SET_TIMEOUTS)
        .bind(format!("{}ms", bound.as_millis().max(1)))
        .execute(&mut *transaction)
        .await?;
    let mut counts = PolicyKeyCounts::default();
    let mut after: Option<String> = None;
    loop {
        let rows: Vec<(String, bool, Option<String>)> = sqlx::query_as(COUNT_PAGE_ROWS)
            .bind(after.as_deref())
            .bind(COUNT_PAGE)
            .fetch_all(&mut *transaction)
            .await?;
        for (_, oversized, public_jwks) in &rows {
            // Not fetched: what `parse_stored` refuses unread.
            let public_jwks = match public_jwks {
                Some(public_jwks) if !oversized => public_jwks,
                _ => {
                    counts.unreadable += 1;
                    continue;
                }
            };
            match parse_stored(public_jwks) {
                Ok(stored) => {
                    let keys: BTreeSet<PolicyKey> = stored
                        .keys()
                        .iter()
                        .map(|jwk| jwk.key().policy_key())
                        .collect();
                    for key in keys {
                        *counts.versions.entry(key).or_default() += 1;
                    }
                }
                Err(_) => counts.unreadable += 1,
            }
        }
        if rows.len() < usize::try_from(COUNT_PAGE).unwrap_or(usize::MAX) {
            break;
        }
        after = rows.last().map(|(id, _, _)| id.clone());
    }
    transaction.commit().await?;
    guard.keep();
    Ok(counts)
}

/// How many enabled operator credentials and enabled resource server
/// checkers hold a key on each signature algorithm policy key, by their
/// stored `key_algorithm` (`0005`, `0003`): the rest of the start's WARN
/// count per flagged key (`docs/proposals/signature-algorithm-policy.md`,
/// section 4, slice 1b). Only `ed25519` and `p256` can be stored, so the
/// other keys are never present.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IdentityKeyCounts {
    /// Per policy key, the enabled `admin_credential` rows on it (a revoked
    /// credential is disabled, so never counted); a key with none is
    /// absent.
    pub admin_credentials: BTreeMap<PolicyKey, u64>,
    /// Per policy key, the enabled `resource_server_checker` rows on it; a
    /// key with none is absent.
    pub checkers: BTreeMap<PolicyKey, u64>,
}

impl IdentityKeyCounts {
    /// The enabled operator credentials with a key on `key`.
    pub fn admin_credentials_on(&self, key: PolicyKey) -> u64 {
        self.admin_credentials.get(&key).copied().unwrap_or(0)
    }

    /// The enabled checkers with a key on `key`.
    pub fn checkers_on(&self, key: PolicyKey) -> u64 {
        self.checkers.get(&key).copied().unwrap_or(0)
    }
}

/// The statement of [`count_identities_by_policy_key`]: per table and
/// stored `key_algorithm`, the number of enabled rows. One statement, so
/// one snapshot.
const COUNT_IDENTITY_KEYS: &str = "SELECT 'admin_credential' AS kind, key_algorithm, count(*) \
     FROM admin_credential WHERE status = 'enabled' GROUP BY key_algorithm \
     UNION ALL SELECT 'resource_server_checker', key_algorithm, count(*) \
     FROM resource_server_checker WHERE status = 'enabled' GROUP BY key_algorithm";

/// Counts the enabled operator credentials and the enabled checkers on
/// each policy key ([`IdentityKeyCounts`]), by the algorithm each row
/// stores. Bounded, cancel-safe and read only as
/// [`count_keyset_versions_by_policy_key`]; takes no lock and writes
/// nothing.
///
/// # Errors
///
/// [`RegistryError`] of the read, a timeout among them, or a decode error
/// for a stored `key_algorithm` that is not `ed25519` or `p256` (which
/// the columns' `CHECK` constraints refuse).
pub async fn count_identities_by_policy_key(
    pool: &PgPool,
    bound: Duration,
) -> Result<IdentityKeyCounts, RegistryError> {
    let mut guard = CloseUnlessKept::acquire(pool).await?;
    let mut transaction = guard.connection().begin_with(COUNT_BEGIN).await?;
    sqlx::query(SET_TIMEOUTS)
        .bind(format!("{}ms", bound.as_millis().max(1)))
        .execute(&mut *transaction)
        .await?;
    let rows = sqlx::query(COUNT_IDENTITY_KEYS)
        .fetch_all(&mut *transaction)
        .await?;
    let mut counts = IdentityKeyCounts::default();
    for row in &rows {
        let kind: String = row.try_get("kind")?;
        let key_algorithm: KeyAlgorithm = text(row, "key_algorithm")?;
        let count: i64 = row.try_get("count")?;
        let counted = if kind == "admin_credential" {
            &mut counts.admin_credentials
        } else {
            &mut counts.checkers
        };
        *counted.entry(key_algorithm.policy_key()).or_default() +=
            u64::try_from(count).unwrap_or(0);
    }
    transaction.commit().await?;
    guard.keep();
    Ok(counts)
}

/// Creates a trust source at revision 1. The database checks that the
/// kind-specific fields match `kind` (the `trust_source_*_kind_check`
/// constraints).
///
/// The `0011` egress guard refuses a `discovery_url` or
/// `token_review_endpoint` that matches no enabled egress allowlist entry
/// of its purpose with [`RegistryError::Invariant`] of kind
/// [`InvariantKind::EgressEntryEnabled`](super::InvariantKind::EgressEntryEnabled),
/// after every other check. It checks no syntax, so this still writes a
/// non-canonical destination that an enabled entry lists. The guard runs
/// with the caller's privileges: a role that writes a destination needs
/// `SELECT` on `egress_allowlist_entry` and `UPDATE` on one of its columns,
/// granted on `id` only (migrations README, "What 0011 adds").
///
/// **The unchecked floor, crate-private**: no syntax rule, no
/// authorization, no gate and no audit event; only the database's checks
/// apply. Within the crate only the trust source write path
/// ([`crate::trust::source`]) calls it, and tests reach it through the
/// registry's `test_support` module (second-approver proposal, PR 9); it
/// must stay unreachable from any endpoint. The write path is the gated
/// [`trust::source::submit_create_source`](crate::trust::source::submit_create_source).
pub(crate) async fn create_trust_source<'e>(
    executor: impl PgExecutor<'e>,
    new: &NewTrustSource,
) -> Result<TrustSource, RegistryError> {
    Ok(sqlx::query_as(concat!(
        "INSERT INTO trust_source \
         (id, tenant_id, name, kind, exact_issuer, discovery_url, jwks_keyset_id, cluster_id, \
         token_review_endpoint, ca_bundle_ref, ca_fingerprint, reviewer_credential_ref, \
         review_timeout_ms, audiences, algorithms, proof_bounds, assertion_profile, \
         stale_revocation_acknowledged, replay_mode, status) VALUES ($1, $2, $3, $4, $5, $6, \
         $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20) RETURNING ",
        source_columns!()
    ))
    .bind(&new.id)
    .bind(&new.tenant_id)
    .bind(&new.name)
    .bind(new.kind.as_str())
    .bind(&new.exact_issuer)
    .bind(&new.discovery_url)
    .bind(&new.jwks_keyset_id)
    .bind(&new.cluster_id)
    .bind(&new.token_review_endpoint)
    .bind(&new.ca_bundle_ref)
    .bind(&new.ca_fingerprint)
    .bind(&new.reviewer_credential_ref)
    .bind(new.review_timeout_ms)
    .bind(Json(&new.audiences))
    .bind(new.algorithms.as_ref().map(Json))
    .bind(Json(&new.proof_bounds))
    .bind(new.assertion_profile.as_str())
    .bind(new.stale_revocation_acknowledged)
    .bind(new.replay_mode.as_str())
    .bind(new.status.as_str())
    .fetch_one(executor)
    .await?)
}

/// Reads a trust source of `tenant_id` by ID.
pub async fn get_trust_source<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    id: &str,
) -> Result<TrustSource, RegistryError> {
    sqlx::query_as(concat!(
        "SELECT ",
        source_columns!(),
        " FROM trust_source WHERE tenant_id = $1 AND id = $2"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(executor)
    .await?
    .ok_or(RegistryError::NotFound)
}

/// Lists the trust sources of `tenant_id` by ID.
pub async fn list_trust_sources<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    page: Page<'_>,
) -> Result<Vec<TrustSource>, RegistryError> {
    Ok(
        sqlx::query_as(tenant_list_page!("trust_source", source_columns!()))
            .bind(tenant_id)
            .bind(page.after_id())
            .bind(i64::from(page.limit()))
            .fetch_all(executor)
            .await?,
    )
}

/// Replaces the mutable columns of a trust source of `tenant_id` at
/// `expected_revision` and advances its revision by one. `kind`,
/// `cluster_id` and `jwks_keyset_id` keep their values.
///
/// A changed `discovery_url` or `token_review_endpoint` meets the `0011`
/// egress guard and needs the privileges, as in [`create_trust_source`]; an
/// unchanged one is not checked, so a source whose entry was disabled
/// still takes this write.
///
/// **The unchecked floor, crate-private**, like [`create_trust_source`]:
/// within the crate only the trust source write path calls it, and tests
/// reach it through the registry's `test_support` module (PR 9). The write
/// path is the gated
/// [`trust::source::submit_update_source`](crate::trust::source::submit_update_source).
pub(crate) async fn update_trust_source<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    id: &str,
    expected_revision: i64,
    changes: &TrustSourceChanges,
) -> Result<TrustSource, RegistryError> {
    let row = sqlx::query(tenant_compare_and_set!(
        "trust_source",
        "name = $4, exact_issuer = $5, discovery_url = $6, token_review_endpoint = $7, \
         ca_bundle_ref = $8, ca_fingerprint = $9, reviewer_credential_ref = $10, \
         review_timeout_ms = $11, audiences = $12, algorithms = $13, proof_bounds = $14, \
         assertion_profile = $15, stale_revocation_acknowledged = $16, replay_mode = $17, \
         status = $18",
        source_columns!()
    ))
    .bind(id)
    .bind(expected_revision)
    .bind(tenant_id)
    .bind(&changes.name)
    .bind(&changes.exact_issuer)
    .bind(&changes.discovery_url)
    .bind(&changes.token_review_endpoint)
    .bind(&changes.ca_bundle_ref)
    .bind(&changes.ca_fingerprint)
    .bind(&changes.reviewer_credential_ref)
    .bind(changes.review_timeout_ms)
    .bind(Json(&changes.audiences))
    .bind(changes.algorithms.as_ref().map(Json))
    .bind(Json(&changes.proof_bounds))
    .bind(changes.assertion_profile.as_str())
    .bind(changes.stale_revocation_acknowledged)
    .bind(changes.replay_mode.as_str())
    .bind(changes.status.as_str())
    .fetch_one(executor)
    .await?;
    updated(&row)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jwk::MAX_STORED_BYTES;

    /// The count's size bound, a literal of its page statement, is
    /// `parse_stored`'s limit, in both places the statement sizes a set.
    #[test]
    fn the_count_sizes_a_set_at_the_stored_set_limit() {
        assert_eq!(max_stored_len!(), MAX_STORED_BYTES.to_string());
        let bound = format!(" {MAX_STORED_BYTES} ");
        assert_eq!(
            COUNT_PAGE_ROWS.matches(&bound).count(),
            2,
            "{COUNT_PAGE_ROWS}"
        );
        assert!(
            COUNT_PAGE_ROWS.contains(&format!("octet_length(public_jwks::text) >{bound}AS")),
            "{COUNT_PAGE_ROWS}"
        );
        assert!(
            COUNT_PAGE_ROWS.contains(&format!("octet_length(public_jwks::text) <={bound}THEN")),
            "{COUNT_PAGE_ROWS}"
        );
        assert!(!COUNT_PAGE_ROWS.contains("$3"), "{COUNT_PAGE_ROWS}");
    }
}
