//! Trust keysets, their versions and trust sources (`0004`). All three are
//! tenant-owned, so every read and update names the tenant, but the
//! selected-source verifier's read of a source by its ID.

use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, SystemTime},
};

use sqlx::{
    Connection as _, FromRow, PgConnection, PgExecutor, PgPool, Row, postgres::PgRow, types::Json,
};

use crate::{algorithm_policy::PolicyKey, jwk::parse_stored};

use super::{
    JsonObject, KeyAlgorithm, NewTrustKeyset, NewTrustKeysetVersion, NewTrustSource, Page,
    RegistryError, Status, TrustKeyset, TrustKeysetChanges, TrustKeysetVersion, TrustSource,
    TrustSourceChanges, micros,
    mirror::{CloseUnlessKept, SET_TIMEOUTS},
    model::{Origin, json, optional_since_epoch, required_timestamp, since_epoch, text, timestamp},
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

/// The columns of a [`TrustKeysetVersionSummary`]: those of
/// `version_columns!` but `public_jwks`.
macro_rules! summary_columns {
    () => {
        concat!(
            "id, tenant_id, keyset_id, fingerprint, ",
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

/// The columns of a [`TrustSourceText`]: those of `source_columns!` but
/// `proof_bounds`, an empty object, and the stored one as its `jsonb` text
/// in `proof_bounds_text`, as the short disable returns them.
macro_rules! source_text_columns {
    () => {
        "id, tenant_id, name, kind, exact_issuer, discovery_url, jwks_keyset_id, cluster_id, \
         token_review_endpoint, ca_bundle_ref, ca_fingerprint, reviewer_credential_ref, \
         review_timeout_ms, audiences, algorithms, '{}'::jsonb AS proof_bounds, \
         proof_bounds::text AS proof_bounds_text, assertion_profile, \
         stale_revocation_acknowledged, replay_mode, status, revision"
    };
}

/// Creates a keyset at revision 1. No authorization and no audit event:
/// within the crate only the audited, authorized and gated keyset writes of
/// `crate::trust::keyset_parent` and the approval of their pending
/// operations in `crate::operation` call it.
pub(crate) async fn create_trust_keyset<'e>(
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

/// The keysets [`list_trust_keyset_page`] fetched, by ID, and whether the
/// tenant holds a keyset after the last of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TrustKeysetPage {
    pub(crate) keysets: Vec<TrustKeyset>,
    /// A further keyset exists after the last one fetched: the fetch was
    /// cut by its budget, or it is full and one follows. Never set on an
    /// empty fetch.
    pub(crate) more: bool,
}

/// The probe of [`list_trust_keyset_page`]: the keysets of the tenant `$1`
/// after the ID `$2` (`NULL`: from the first), at most `$3`, by ID
/// byte-wise, each row only its ID and its size, measured as the trust
/// source probe measures a source (`row_to_json` of every column of
/// [`TrustKeyset`], plus its ID as a JSON string). An estimate: it only
/// bounds what is fetched. A keyset's ID is at most 255 bytes and its name
/// at most 2,048 (`0004`), but a name's `"` or `\` is written as two bytes,
/// so 500 keysets can be a page of over 2 MiB.
const KEYSET_PROBE: &str = concat!(
    "SELECT s.id, (octet_length(row_to_json(s)::text) + octet_length(to_json(s.id)::text))::bigint \
     FROM (SELECT ",
    keyset_columns!(),
    " FROM trust_keyset WHERE tenant_id = $1 AND ($2::text IS NULL OR id > $2 COLLATE \"C\") \
     ORDER BY id COLLATE \"C\" LIMIT $3) AS s ORDER BY s.id COLLATE \"C\""
);

/// The rows of [`list_trust_keyset_page`]: every column of the keysets of
/// the tenant `$1` whose IDs are in `$2`, by ID byte-wise, read as
/// [`get_trust_keyset`] reads one.
const KEYSET_ROWS: &str = concat!(
    "SELECT ",
    keyset_columns!(),
    " FROM trust_keyset WHERE tenant_id = $1 AND id = ANY($2) ORDER BY id COLLATE \"C\""
);

/// The leading keysets of `tenant_id` by ID byte-wise (the order and cursor
/// of [`list_trust_keysets`]) that a page of the admin API may hold: at most
/// `page.limit()`, and while the running sum of their sizes as
/// [`KEYSET_PROBE`] estimates them stays at most `fetch_budget`, but always
/// the first, whatever its size, as [`list_trust_source_page`] reads
/// sources. [`TrustKeysetPage::more`] says whether a keyset follows the last
/// one fetched. A tenant with none, or one that does not exist, is an empty
/// page.
///
/// Two statements on `connection`, which the caller runs in one
/// `REPEATABLE READ` transaction to read one snapshot (the admin API's
/// keyset list does). Takes no lock and writes nothing.
pub(crate) async fn list_trust_keyset_page(
    connection: &mut PgConnection,
    tenant_id: &str,
    page: Page<'_>,
    fetch_budget: i64,
) -> Result<TrustKeysetPage, RegistryError> {
    let probe: Vec<(String, i64)> = sqlx::query_as(KEYSET_PROBE)
        .bind(tenant_id)
        .bind(page.after_id())
        .bind(i64::from(page.limit()) + 1)
        .fetch_all(&mut *connection)
        .await?;
    let taken = within(
        probe.iter().map(|(_, size)| *size),
        page.limit(),
        fetch_budget,
    );
    if taken == 0 {
        return Ok(TrustKeysetPage {
            keysets: Vec::new(),
            more: false,
        });
    }
    let ids: Vec<&str> = probe[..taken].iter().map(|(id, _)| id.as_str()).collect();
    let keysets = sqlx::query_as(KEYSET_ROWS)
        .bind(tenant_id)
        .bind(&ids)
        .fetch_all(&mut *connection)
        .await?;
    Ok(TrustKeysetPage {
        keysets,
        more: taken < probe.len(),
    })
}

/// Replaces the mutable columns of a keyset of `tenant_id` at
/// `expected_revision` and advances its revision by one, a re-enable
/// included. No authorization and no audit event: its callers are those of
/// [`create_trust_keyset`].
pub(crate) async fn update_trust_keyset<'e>(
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

/// A keyset version without its key set: every column of
/// [`TrustKeysetVersion`] but `public_jwks`, which
/// [`list_trust_keyset_version_summaries`] never selects (the admin API's
/// versions read answers the stored `fingerprint`, never the key set).
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct TrustKeysetVersionSummary {
    pub(crate) id: String,
    pub(crate) tenant_id: String,
    pub(crate) keyset_id: String,
    pub(crate) fingerprint: String,
    pub(crate) effective_at: SystemTime,
    pub(crate) expires_at: Option<SystemTime>,
    pub(crate) status: Status,
    pub(crate) provenance: JsonObject,
    pub(crate) revision: i64,
}

impl FromRow<'_, PgRow> for TrustKeysetVersionSummary {
    fn from_row(row: &PgRow) -> Result<Self, sqlx::Error> {
        const ORIGIN: Origin = Origin::new("trust_keyset_version");
        Ok(Self {
            id: row.try_get("id")?,
            tenant_id: row.try_get("tenant_id")?,
            keyset_id: row.try_get("keyset_id")?,
            fingerprint: row.try_get("fingerprint")?,
            effective_at: required_timestamp(row, ORIGIN, "effective_at")?,
            expires_at: timestamp(row, ORIGIN, "expires_at")?,
            status: text(row, "status")?,
            provenance: json(row, "provenance")?,
            revision: row.try_get("revision")?,
        })
    }
}

/// A full version without its key set.
impl From<TrustKeysetVersion> for TrustKeysetVersionSummary {
    fn from(version: TrustKeysetVersion) -> Self {
        Self {
            id: version.id,
            tenant_id: version.tenant_id,
            keyset_id: version.keyset_id,
            fingerprint: version.fingerprint,
            effective_at: version.effective_at,
            expires_at: version.expires_at,
            status: version.status,
            provenance: version.provenance,
            revision: version.revision,
        }
    }
}

/// One page of [`list_trust_keyset_version_summaries`]: the versions by
/// ID, and whether the keyset holds a version after the last of them.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct TrustKeysetVersionSummaries {
    pub(crate) versions: Vec<TrustKeysetVersionSummary>,
    /// A further version exists after the last one fetched: the fetch was
    /// cut by its bound, or it is full and one follows. Never
    /// set on an empty page.
    pub(crate) more: bool,
}

/// The probe of [`list_trust_keyset_version_summaries`]: the versions of
/// the keyset `$2` of the tenant `$1` after the ID `$3` (`NULL`: from the
/// first), at most `$4`, by ID byte-wise, each row only its ID and the
/// length in bytes of its `provenance` as text, so no `jsonb` reaches the
/// caller. The length is an estimate of the `provenance` the admin API
/// writes, not a bound: PostgreSQL writes a space after each `:` and `,`,
/// but a number beyond the 64-bit integers is written back by the service
/// as an `f64` with an exponent, up to three bytes longer.
///
/// The `provenance` is cast to its text only above the `LIMIT`, in the
/// outer query, as the open operations' probe casts the plan: the
/// subquery `v` carries the stored `jsonb` as is, so a plan that sorts the
/// candidates under the `LIMIT` sorts the rows as stored and writes the
/// text of the at most `$4` rows it keeps, not of every version of the
/// keyset. Each size is the same as when the cast was under the `LIMIT`.
const SUMMARY_PROBE: &str = "SELECT v.id, octet_length(v.provenance::text)::bigint \
     FROM (SELECT id, provenance FROM trust_keyset_version WHERE tenant_id = $1 AND keyset_id = $2 \
     AND ($3::text IS NULL OR id > $3 COLLATE \"C\") ORDER BY id COLLATE \"C\" LIMIT $4) AS v \
     ORDER BY v.id COLLATE \"C\"";

/// The rows of [`list_trust_keyset_version_summaries`]: the summary
/// columns (no `public_jwks`) of the versions of the keyset `$2` of the
/// tenant `$1` whose IDs are in `$3`, by ID byte-wise.
const SUMMARY_ROWS: &str = concat!(
    "SELECT ",
    summary_columns!(),
    " FROM trust_keyset_version WHERE tenant_id = $1 AND keyset_id = $2 AND id = ANY($3) \
     ORDER BY id COLLATE \"C\""
);

/// The row of [`get_trust_keyset_version_summary`]: the summary columns (no
/// `public_jwks`) of the version `$3` of the keyset `$2` of the tenant `$1`.
const SUMMARY_ROW: &str = concat!(
    "SELECT ",
    summary_columns!(),
    " FROM trust_keyset_version WHERE tenant_id = $1 AND keyset_id = $2 AND id = $3"
);

/// Reads the version `id` of the keyset `keyset_id` of `tenant_id` as a
/// [`TrustKeysetVersionSummary`]: the statement never selects
/// `public_jwks` (the admin API's single version read answers the stored
/// `fingerprint`, never the key set, as its versions read). A version of
/// another keyset or tenant is [`RegistryError::NotFound`], as a missing
/// one. Takes no lock and writes nothing.
pub(crate) async fn get_trust_keyset_version_summary<'e>(
    executor: impl PgExecutor<'e>,
    (tenant_id, keyset_id, id): (&str, &str, &str),
) -> Result<TrustKeysetVersionSummary, RegistryError> {
    sqlx::query_as(SUMMARY_ROW)
        .bind(tenant_id)
        .bind(keyset_id)
        .bind(id)
        .fetch_optional(executor)
        .await?
        .ok_or(RegistryError::NotFound)
}

/// How many of the leading `sizes` a fetch takes: at most `limit`, and
/// while the running sum of their sizes stays at most `budget`, but always
/// the first (a page never stops short of one row). The sizes are
/// PostgreSQL's estimates, so this only bounds what
/// [`list_trust_keyset_page`], [`list_trust_keyset_version_summaries`],
/// [`list_trust_source_page`],
/// [`list_resource_server_page`](super::list_resource_server_page),
/// [`list_assignment_page`](super::list_assignment_page),
/// [`list_action_page`](super::list_action_page),
/// [`list_checker_page`](super::list_checker_page),
/// [`list_tenant_page`](super::list_tenant_page),
/// [`list_principal_page`](super::list_principal_page),
/// [`list_service_identity_page`](super::list_service_identity_page),
/// [`list_principal_binding_page`](super::list_principal_binding_page) and
/// [`list_open_administrative_operations`](super::list_open_administrative_operations)
/// fetch; the admin API measures and trims each page as it writes it.
pub(super) fn within(sizes: impl IntoIterator<Item = i64>, limit: u32, budget: i64) -> usize {
    let limit = usize::try_from(limit).unwrap_or(usize::MAX);
    let mut total: i64 = 0;
    let mut taken = 0;
    for size in sizes.into_iter().take(limit) {
        total = total.saturating_add(size);
        if taken > 0 && total > budget {
            break;
        }
        taken += 1;
    }
    taken
}

/// One page of the versions of the keyset `keyset_id` of `tenant_id` by ID
/// byte-wise (the order and cursor of [`list_trust_keyset_versions`]), as
/// [`TrustKeysetVersionSummary`] rows: no statement selects `public_jwks`.
/// The page holds at most `page.limit()` versions, and stops before the
/// version that would take the sum, over its versions, of the length in
/// bytes of each `provenance`'s text as PostgreSQL prints it over
/// `fetch_budget`; the first version is fetched whatever its size.
/// [`TrustKeysetVersionSummaries::more`] says whether a version follows the
/// last one fetched. The sum only bounds what is fetched (a page of 500
/// versions of 128 KiB creates would otherwise load tens of MiB); it does
/// not bound the page: the admin API measures each version's object as it
/// writes it and leaves out the trailing versions that would take the page
/// body over its budget.
///
/// Two statements on `connection`: [`SUMMARY_PROBE`] reads the IDs and
/// sizes of up to `page.limit() + 1` versions (the extra one only says
/// whether more follow), and [`SUMMARY_ROWS`] then the fetched versions by
/// ID, so neither the key sets nor the `provenance` of a version past the
/// bound is fetched. The caller runs both in one `REPEATABLE READ`
/// transaction to read one snapshot (the admin API's versions read does).
/// Takes no lock and writes nothing.
pub(crate) async fn list_trust_keyset_version_summaries(
    connection: &mut PgConnection,
    tenant_id: &str,
    keyset_id: &str,
    page: Page<'_>,
    fetch_budget: i64,
) -> Result<TrustKeysetVersionSummaries, RegistryError> {
    let probe: Vec<(String, i64)> = sqlx::query_as(SUMMARY_PROBE)
        .bind(tenant_id)
        .bind(keyset_id)
        .bind(page.after_id())
        .bind(i64::from(page.limit()) + 1)
        .fetch_all(&mut *connection)
        .await?;
    let taken = within(
        probe.iter().map(|(_, size)| *size),
        page.limit(),
        fetch_budget,
    );
    if taken == 0 {
        return Ok(TrustKeysetVersionSummaries {
            versions: Vec::new(),
            more: false,
        });
    }
    let ids: Vec<&str> = probe[..taken].iter().map(|(id, _)| id.as_str()).collect();
    let versions = sqlx::query_as(SUMMARY_ROWS)
        .bind(tenant_id)
        .bind(keyset_id)
        .bind(&ids)
        .fetch_all(&mut *connection)
        .await?;
    Ok(TrustKeysetVersionSummaries {
        versions,
        more: taken < probe.len(),
    })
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

/// The trust source `id`, whatever its tenant, as [`TrustSourceText`];
/// `None` if there is none. For the selected-source verifier
/// ([`crate::verifier`]) only: the caller has no tenant yet and takes it
/// from the row (an ID is unique across tenants). Every other read names a
/// tenant.
pub(crate) async fn read_selected_source<'e>(
    executor: impl PgExecutor<'e>,
    id: &str,
) -> Result<Option<TrustSourceText>, RegistryError> {
    Ok(sqlx::query_as(concat!(
        "SELECT ",
        source_text_columns!(),
        " FROM trust_source WHERE id = $1"
    ))
    .bind(id)
    .fetch_optional(executor)
    .await?)
}

/// What [`update_trust_source`] does with the stored `proof_bounds`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StoredBounds {
    /// The changes' bounds replace them.
    Replace,
    /// The column stays as it is.
    Keep,
}

/// An enabled keyset version as the verifier reads it: [`KeysetVersionText`]
/// and the stored fingerprint.
pub(crate) struct SelectedVersion {
    pub(crate) version: KeysetVersionText,
    pub(crate) fingerprint: String,
}

impl FromRow<'_, PgRow> for SelectedVersion {
    fn from_row(row: &PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            version: KeysetVersionText::from_row(row)?,
            fingerprint: row.try_get("fingerprint")?,
        })
    }
}

/// [`read_enabled_keyset_versions`] with each version's fingerprint, for the
/// verifier. Takes no lock of its own.
pub(crate) async fn read_selected_versions<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    keyset_id: &str,
) -> Result<Vec<SelectedVersion>, RegistryError> {
    Ok(sqlx::query_as(concat!(
        "SELECT id, public_jwks::text AS public_jwks, ",
        micros!("effective_at"),
        ", ",
        micros!("expires_at"),
        ", status, revision, fingerprint FROM trust_keyset_version \
         WHERE tenant_id = $1 AND keyset_id = $2 AND status = 'enabled' \
         ORDER BY id COLLATE \"C\""
    ))
    .bind(tenant_id)
    .bind(keyset_id)
    .fetch_all(executor)
    .await?)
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
/// reads its own snapshot. The start's other reads that feed a log line
/// only begin with it too.
pub(super) const COUNT_BEGIN: &str = "BEGIN ISOLATION LEVEL READ COMMITTED, READ ONLY";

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

/// A trust source as the admin API's reads and the short disable answer it
/// ([`crate::trust::source`]): every column as [`TrustSource`] reads it but
/// `proof_bounds`, an empty object that stands for nothing stored, and the
/// stored `proof_bounds` as the text PostgreSQL prints, not parsed, so the
/// caller renders it ([`crate::trust::rendered_source`]) and no stored
/// value that `serde_json` refuses (a number beyond `f64` range, nesting
/// beyond its recursion limit) fails the read.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct TrustSourceText {
    /// The row, its `proof_bounds` an empty object.
    pub(crate) source: TrustSource,
    /// The stored `proof_bounds` as its `jsonb` text.
    pub(crate) proof_bounds: String,
}

impl FromRow<'_, PgRow> for TrustSourceText {
    fn from_row(row: &PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            source: TrustSource::from_row(row)?,
            proof_bounds: row.try_get("proof_bounds_text")?,
        })
    }
}

/// Reads a trust source of `tenant_id` by ID as [`TrustSourceText`], for
/// the admin API's source read: [`get_trust_source`] but its
/// `proof_bounds` as text. A missing row is [`RegistryError::NotFound`].
/// Takes no lock and writes nothing.
pub(crate) async fn read_trust_source_text<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    id: &str,
) -> Result<TrustSourceText, RegistryError> {
    sqlx::query_as(concat!(
        "SELECT ",
        source_text_columns!(),
        " FROM trust_source WHERE tenant_id = $1 AND id = $2"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(executor)
    .await?
    .ok_or(RegistryError::NotFound)
}

/// [`read_trust_source_text`], the row locked `FOR SHARE`: the trust
/// source a pending binding create names, at its approve, which compares
/// it with its plan.
pub(crate) async fn lock_trust_source_text_shared<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    id: &str,
) -> Result<TrustSourceText, RegistryError> {
    sqlx::query_as(concat!(
        "SELECT ",
        source_text_columns!(),
        " FROM trust_source WHERE tenant_id = $1 AND id = $2 FOR SHARE"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(executor)
    .await?
    .ok_or(RegistryError::NotFound)
}

/// [`read_trust_source_text`], the row locked `FOR KEY SHARE`: the source a
/// binding write checks its profile against (ADR-016 item 4). A source
/// update that replaces its members (`FOR UPDATE`) and this lock wait for
/// each other; the short disable (`FOR NO KEY UPDATE`) and this lock do
/// not.
pub(crate) async fn lock_trust_source_text_key_shared<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    id: &str,
) -> Result<TrustSourceText, RegistryError> {
    sqlx::query_as(concat!(
        "SELECT ",
        source_text_columns!(),
        " FROM trust_source WHERE tenant_id = $1 AND id = $2 FOR KEY SHARE"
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

/// The sources [`list_trust_source_page`] fetched, by ID, each with its
/// `proof_bounds` as text ([`TrustSourceText`]), and whether the tenant
/// holds a source after the last of them.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct TrustSourcePage {
    pub(crate) sources: Vec<TrustSourceText>,
    /// A further source exists after the last one fetched: the fetch was
    /// cut by its budget, or it is full and one follows. Never set on an
    /// empty fetch.
    pub(crate) more: bool,
}

/// The probe of [`list_trust_source_page`]: the sources of the tenant `$1`
/// after the ID `$2` (`NULL`: from the first), at most `$3`, by ID
/// byte-wise, each row only its ID and its size: the length in bytes of
/// the row as PostgreSQL writes it as a JSON object (`row_to_json` of every
/// column of [`TrustSource`], so the members of the admin API's source
/// object, by the same names), plus the length of its ID as a JSON string.
/// That size is an estimate of the source's bytes in the admin API's page,
/// not a bound: it only bounds what is fetched, and the admin API measures
/// the page it answers itself (PostgreSQL writes its `jsonb` with a space
/// after each `:` and `,`, so the estimate is mostly larger, but a number
/// beyond the 64-bit integers is written back by the service as an `f64`
/// with an exponent, up to three bytes longer than PostgreSQL writes it).
/// No row's `jsonb` reaches the caller.
const SOURCE_PROBE: &str = concat!(
    "SELECT s.id, (octet_length(row_to_json(s)::text) + octet_length(to_json(s.id)::text))::bigint \
     FROM (SELECT ",
    source_columns!(),
    " FROM trust_source WHERE tenant_id = $1 AND ($2::text IS NULL OR id > $2 COLLATE \"C\") \
     ORDER BY id COLLATE \"C\" LIMIT $3) AS s ORDER BY s.id COLLATE \"C\""
);

/// The rows of [`list_trust_source_page`]: every column of the sources of
/// the tenant `$1` whose IDs are in `$2`, by ID byte-wise, `proof_bounds`
/// as its text ([`TrustSourceText`]).
const SOURCE_ROWS: &str = concat!(
    "SELECT ",
    source_text_columns!(),
    " FROM trust_source WHERE tenant_id = $1 AND id = ANY($2) ORDER BY id COLLATE \"C\""
);

/// The leading trust sources of `tenant_id` by ID byte-wise (the order
/// and cursor of [`list_trust_sources`]) that a page of the admin API may
/// hold, each row whole (its `proof_bounds` as text, [`TrustSourceText`],
/// so a stored value `serde_json` refuses fails no page): at most
/// `page.limit()`, and while the running sum
/// of their sizes as [`SOURCE_PROBE`] estimates them stays at most
/// `fetch_budget`, but always the first, whatever its size.
/// [`TrustSourcePage::more`] says whether a source follows the last one
/// fetched. The estimate only bounds what is fetched (a page of 500
/// sources of 64 KiB bodies would otherwise load tens of MiB); it does not
/// bound the page: the admin API measures each source's object as it
/// writes it and leaves out the trailing sources that would take the page
/// body over its budget.
///
/// Two statements on `connection`: [`SOURCE_PROBE`] reads the IDs and
/// sizes of up to `page.limit() + 1` sources (the extra one only says
/// whether more follow), and [`SOURCE_ROWS`] then the fetched sources by
/// ID, so no source past the bound is fetched. The caller runs both in one
/// `REPEATABLE READ` transaction to read one snapshot (the admin API's
/// trust sources read does). Takes no lock and writes nothing.
pub(crate) async fn list_trust_source_page(
    connection: &mut PgConnection,
    tenant_id: &str,
    page: Page<'_>,
    fetch_budget: i64,
) -> Result<TrustSourcePage, RegistryError> {
    let probe: Vec<(String, i64)> = sqlx::query_as(SOURCE_PROBE)
        .bind(tenant_id)
        .bind(page.after_id())
        .bind(i64::from(page.limit()) + 1)
        .fetch_all(&mut *connection)
        .await?;
    let taken = within(
        probe.iter().map(|(_, size)| *size),
        page.limit(),
        fetch_budget,
    );
    if taken == 0 {
        return Ok(TrustSourcePage {
            sources: Vec::new(),
            more: false,
        });
    }
    let ids: Vec<&str> = probe[..taken].iter().map(|(id, _)| id.as_str()).collect();
    let sources = sqlx::query_as(SOURCE_ROWS)
        .bind(tenant_id)
        .bind(&ids)
        .fetch_all(&mut *connection)
        .await?;
    Ok(TrustSourcePage {
        sources,
        more: taken < probe.len(),
    })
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
///
/// `proof_bounds` says whether the changes' bounds are written
/// ([`StoredBounds`]).
///
/// [`StoredBounds::Keep`] is for a disable-only update, whose bounds equal
/// the stored ones as `jsonb`: it leaves the column as it is, so another
/// spelling of an equal number (`600.0` for `600`) never replaces it.
pub(crate) async fn update_trust_source<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    id: &str,
    expected_revision: i64,
    changes: &TrustSourceChanges,
    proof_bounds: StoredBounds,
) -> Result<TrustSource, RegistryError> {
    let row = sqlx::query(tenant_compare_and_set!(
        "trust_source",
        "name = $4, exact_issuer = $5, discovery_url = $6, token_review_endpoint = $7, \
         ca_bundle_ref = $8, ca_fingerprint = $9, reviewer_credential_ref = $10, \
         review_timeout_ms = $11, audiences = $12, algorithms = $13, \
         proof_bounds = COALESCE($14, proof_bounds), \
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
    .bind((proof_bounds == StoredBounds::Replace).then_some(Json(&changes.proof_bounds)))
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

    /// A fetch takes rows while the running sum of their sizes alone is at
    /// most the budget (a sum equal to it fits), never more than `limit`,
    /// and always the first row, however large.
    #[test]
    fn a_fetch_takes_rows_while_their_sizes_fit_the_budget() {
        for (sizes, limit, budget, taken) in [
            (&[][..], 10, 100, 0),
            (&[40, 60, 1][..], 10, 100, 2),
            (&[40, 60, 0][..], 10, 100, 3),
            (&[40, 61][..], 10, 100, 1),
            (&[100][..], 10, 100, 1),
            (&[101, 1][..], 10, 100, 1),
            (&[0, 0][..], 10, 0, 2),
            (&[1, 1][..], 10, 1, 1),
            (&[0, 0, 0, 0][..], 3, 0, 3),
            (&[10, 10, 10, 10][..], 4, 40, 4),
            (&[10, 10, 10, 10][..], 4, 39, 3),
            (&[10, 10][..], 1, 100, 1),
            (&[0][..], 10, 0, 1),
            (&[i64::MAX, i64::MAX][..], 10, 100, 1),
            (&[1, i64::MAX, 1][..], 10, 100, 1),
        ] {
            assert_eq!(
                within(sizes.iter().copied(), limit, budget),
                taken,
                "{sizes:?} {limit} {budget}"
            );
        }
        // Sixteen versions of 64 KiB of `provenance` are the 1 MiB fetch
        // bound exactly; a seventeenth is past it.
        let sizes = [64 * 1024; 17];
        assert_eq!(sizes[..16].iter().sum::<i64>(), 1_048_576);
        assert_eq!(within(sizes, 500, 1_048_576), 16);
    }

    /// The trust source fetch: two sources of half the fetch budget each are fetched,
    /// one byte more is not (with a zero size after them, a third fits only
    /// in the first case), and a source over the budget is still fetched
    /// alone.
    #[test]
    fn a_source_fetch_counts_the_estimates_alone() {
        let half = 524_288;
        for (sizes, limit, taken) in [
            (&[half, half, 0][..], 500, 3),
            (&[half, half + 1, 0][..], 500, 1),
            (&[half + 1, half][..], 500, 1),
            (&[half, half][..], 1, 1),
            (&[2 * 1_048_576, 1][..], 500, 1),
            (&[1; 501][..], 500, 500),
        ] {
            assert_eq!(
                within(sizes.iter().copied(), limit, 1_048_576),
                taken,
                "{sizes:?} {limit}"
            );
        }
    }

    /// The keyset probe measures each keyset by its `row_to_json` text and
    /// its ID's JSON string, over every column of [`TrustKeyset`], of the
    /// tenant `$1` only, after the cursor `$2` byte-wise, at most `$3`, and
    /// returns only the ID and that size; the rows statement reads the
    /// probed IDs of the same tenant only, every column as
    /// [`get_trust_keyset`] reads one, in the same order.
    #[test]
    fn the_keyset_page_statements_measure_and_read_one_tenants_keysets() {
        assert_eq!(
            KEYSET_PROBE,
            concat!(
                "SELECT s.id, (octet_length(row_to_json(s)::text) \
                 + octet_length(to_json(s.id)::text))::bigint FROM (SELECT ",
                keyset_columns!(),
                " FROM trust_keyset WHERE tenant_id = $1 \
                 AND ($2::text IS NULL OR id > $2 COLLATE \"C\") \
                 ORDER BY id COLLATE \"C\" LIMIT $3) AS s ORDER BY s.id COLLATE \"C\""
            )
        );
        assert_eq!(
            KEYSET_ROWS,
            concat!(
                "SELECT ",
                keyset_columns!(),
                " FROM trust_keyset WHERE tenant_id = $1 AND id = ANY($2) \
                 ORDER BY id COLLATE \"C\""
            )
        );
    }

    /// The source probe measures each source by its `row_to_json` text and
    /// its ID's JSON string, over every column of [`TrustSource`], of the
    /// tenant `$1` only, after the cursor `$2` byte-wise, at most `$3`, and
    /// returns only the ID and that size; the rows statement reads the
    /// probed IDs of the same tenant only, in the same order.
    #[test]
    fn the_source_page_statements_measure_and_read_one_tenants_sources() {
        assert!(
            SOURCE_PROBE.starts_with(
                "SELECT s.id, (octet_length(row_to_json(s)::text) \
                 + octet_length(to_json(s.id)::text))::bigint FROM (SELECT "
            ),
            "{SOURCE_PROBE}"
        );
        assert!(
            SOURCE_PROBE.contains(concat!(
                "(SELECT ",
                source_columns!(),
                " FROM trust_source "
            )),
            "{SOURCE_PROBE}"
        );
        for clause in [
            "WHERE tenant_id = $1 AND ($2::text IS NULL OR id > $2 COLLATE \"C\")",
            "ORDER BY id COLLATE \"C\" LIMIT $3) AS s ORDER BY s.id COLLATE \"C\"",
        ] {
            assert!(SOURCE_PROBE.contains(clause), "{SOURCE_PROBE}");
        }
        assert!(
            SOURCE_ROWS.ends_with(
                " FROM trust_source WHERE tenant_id = $1 AND id = ANY($2) ORDER BY id COLLATE \"C\""
            ),
            "{SOURCE_ROWS}"
        );
        assert!(
            SOURCE_ROWS.starts_with(concat!("SELECT ", source_text_columns!(), " FROM ")),
            "{SOURCE_ROWS}"
        );
    }

    /// The columns of a [`TrustSourceText`] are every column of
    /// [`TrustSource`], in its order, but `proof_bounds`, an empty object,
    /// and the stored one as its text, so a read decodes no stored
    /// `proof_bounds` as JSON.
    #[test]
    fn the_source_text_columns_read_the_bounds_as_text() {
        assert_eq!(
            source_text_columns!(),
            source_columns!().replace(
                " proof_bounds,",
                " '{}'::jsonb AS proof_bounds, proof_bounds::text AS proof_bounds_text,"
            )
        );
    }

    /// No statement of the summaries (the page's two, the single
    /// version's one) names the key set; the probe returns no `jsonb`, only
    /// each version's ID and size, and casts the `provenance` to its text
    /// above the `LIMIT` only.
    #[test]
    fn the_summary_statements_never_read_the_key_set() {
        for statement in [SUMMARY_PROBE, SUMMARY_ROWS, SUMMARY_ROW] {
            assert!(!statement.contains("public_jwks"), "{statement}");
        }
        // The text is written only above the `LIMIT`: the subquery under it
        // carries the stored `jsonb`, uncast.
        let (outer, rest) = SUMMARY_PROBE.split_once(" FROM (").unwrap();
        let (inner, tail) = rest.split_once(") AS v ").unwrap();
        assert_eq!(
            outer,
            "SELECT v.id, octet_length(v.provenance::text)::bigint"
        );
        assert!(!inner.contains("provenance::"), "{inner}");
        assert!(inner.starts_with("SELECT id, provenance FROM "), "{inner}");
        assert!(inner.ends_with(" LIMIT $4"), "{inner}");
        assert!(!tail.contains("LIMIT"), "{tail}");
    }

    /// The summaries against a real PostgreSQL server. Needs
    /// `SKYOAUTH_IT_DATABASE_URL`, as the `service/tests` database tests
    /// (see `service/tests/common/mod.rs`).
    mod database {
        use std::str::FromStr;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Duration;

        use sqlx::{
            AssertSqlSafe, Connection, PgPool,
            postgres::{PgConnectOptions, PgPoolOptions},
        };

        use super::*;
        use crate::persistence;

        /// A database of its own, dropped by [`Db::drop`] or, after a
        /// failure, by `Drop`.
        struct Db {
            admin_url: String,
            name: String,
            pool: Option<PgPool>,
        }

        impl Db {
            /// A fresh database, migrated.
            async fn create() -> Self {
                let admin_url = std::env::var("SKYOAUTH_IT_DATABASE_URL")
                    .ok()
                    .filter(|url| !url.is_empty())
                    .expect("SKYOAUTH_IT_DATABASE_URL must be set to run this database test");
                static COUNTER: AtomicUsize = AtomicUsize::new(0);
                let count = COUNTER.fetch_add(1, Ordering::Relaxed);
                let nanos = SystemTime::now()
                    .duration_since(SystemTime::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos();
                let name = format!(
                    "skyoauth_test_{}_summaries_{count}_{nanos}",
                    std::process::id()
                );
                let mut admin = PgConnection::connect(&admin_url).await.unwrap();
                // The name is digits, letters and underscores.
                sqlx::raw_sql(AssertSqlSafe(format!(
                    "CREATE DATABASE {name} TEMPLATE template0 ENCODING 'UTF8'"
                )))
                .execute(&mut admin)
                .await
                .unwrap();
                admin.close().await.unwrap();
                let mut db = Self {
                    admin_url,
                    name,
                    pool: None,
                };
                let connect = PgConnectOptions::from_str(&db.admin_url)
                    .unwrap()
                    .database(&db.name);
                let pool = PgPoolOptions::new()
                    .max_connections(2)
                    .acquire_timeout(Duration::from_secs(10))
                    .connect_with(connect)
                    .await
                    .unwrap();
                persistence::migrate(&pool).await.unwrap();
                db.pool = Some(pool);
                db
            }

            fn pool(&self) -> &PgPool {
                self.pool.as_ref().unwrap()
            }

            async fn drop(mut self) {
                if let Some(pool) = self.pool.take() {
                    pool.close().await;
                }
                drop_database(&self.admin_url, &self.name).await;
                self.name.clear();
            }
        }

        /// A test that fails before [`Db::drop`] drops its database on a
        /// thread with a runtime of its own; errors are ignored.
        impl Drop for Db {
            fn drop(&mut self) {
                if self.name.is_empty() {
                    return;
                }
                let (admin_url, name) = (self.admin_url.clone(), self.name.clone());
                let cleanup = std::thread::spawn(move || {
                    let runtime = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .ok()?;
                    runtime.block_on(drop_database(&admin_url, &name));
                    Some(())
                });
                let _ = cleanup.join();
            }
        }

        /// `DROP DATABASE … WITH (FORCE)`, retried for up to 5 s while it
        /// is refused with 42501 (as `trust::keyset`'s database tests).
        async fn drop_database(admin_url: &str, name: &str) {
            let Ok(mut admin) = PgConnection::connect(admin_url).await else {
                return;
            };
            let start = std::time::Instant::now();
            loop {
                let result = sqlx::raw_sql(AssertSqlSafe(format!(
                    "DROP DATABASE IF EXISTS {name} WITH (FORCE)"
                )))
                .execute(&mut admin)
                .await;
                let Err(err) = result else { return };
                let denied = err
                    .as_database_error()
                    .and_then(|err| err.code())
                    .is_some_and(|code| code == "42501");
                if !denied || start.elapsed() >= Duration::from_secs(5) {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }

        /// The fetch bound of the page tests: 100 bytes of `provenance`
        /// text.
        const BUDGET: i64 = 100;

        /// The versions of `ks_1` (and two of `ks_2`, and one of `ten_b`'s
        /// `ks_b`) in plain SQL, each `provenance` `{"pad": "x…x"}` of
        /// exactly the size given (its text is the pad's length plus 11
        /// bytes), the sizes checked by the database.
        async fn seed(pool: &PgPool) {
            sqlx::raw_sql(
                "INSERT INTO tenant (id, name, secret_namespace, status) VALUES \
                   ('ten_a', 'Tenant A', 'ns_a', 'enabled'), \
                   ('ten_b', 'Tenant B', 'ns_b', 'enabled'); \
                 INSERT INTO trust_keyset (id, tenant_id, name, status) VALUES \
                   ('ks_1', 'ten_a', 'keyset-1', 'enabled'), \
                   ('ks_2', 'ten_a', 'keyset-2', 'enabled'), \
                   ('ks_b', 'ten_b', 'keyset-b', 'enabled'); \
                 INSERT INTO trust_keyset_version (id, tenant_id, keyset_id, public_jwks, \
                   fingerprint, effective_at, status, provenance) \
                 SELECT v.id, v.tenant_id, v.keyset_id, '{\"keys\": [{\"kty\": \"EC\"}]}', \
                   'fp_' || v.id, timestamptz '2026-01-01 00:00:00+00', 'disabled', \
                   jsonb_build_object('pad', repeat('x', v.size - 11)) \
                 FROM (VALUES ('kv_1', 'ten_a', 'ks_1', 40), ('kv_2', 'ten_a', 'ks_1', 60), \
                   ('kv_3', 'ten_a', 'ks_1', 30), ('kv_4', 'ten_a', 'ks_1', 1200), \
                   ('kv_5', 'ten_a', 'ks_1', 11), ('kv_6', 'ten_a', 'ks_1', 12), \
                   ('kv_7', 'ten_a', 'ks_2', 100), ('kv_9', 'ten_a', 'ks_2', 1200), \
                   ('kv_8', 'ten_b', 'ks_b', 11)) \
                   AS v (id, tenant_id, keyset_id, size);",
            )
            .execute(pool)
            .await
            .unwrap();
            let sizes: Vec<(String, i32)> = sqlx::query_as(
                "SELECT id, octet_length(provenance::text) FROM trust_keyset_version \
                 WHERE keyset_id = 'ks_1' ORDER BY id COLLATE \"C\"",
            )
            .fetch_all(pool)
            .await
            .unwrap();
            let expected = [40, 60, 30, 1200, 11, 12];
            let expected: Vec<(String, i32)> = (1..=6)
                .zip(expected)
                .map(|(n, size)| (format!("kv_{n}"), size))
                .collect();
            assert_eq!(sizes, expected);
        }

        /// The IDs and `more` of one page of `keyset_id` of `tenant_id`.
        async fn ids(
            pool: &PgPool,
            tenant_id: &str,
            keyset_id: &str,
            page: Page<'_>,
        ) -> (Vec<String>, bool) {
            let mut connection = pool.acquire().await.unwrap();
            let summaries = list_trust_keyset_version_summaries(
                &mut connection,
                tenant_id,
                keyset_id,
                page,
                BUDGET,
            )
            .await
            .unwrap();
            let ids = summaries.versions.into_iter().map(|v| v.id).collect();
            (ids, summaries.more)
        }

        /// A fetch stops before the version that would take its
        /// provenance text over the bound (a sum equal to it fits), takes
        /// its first version whatever its size, and holds at most `limit`;
        /// `more` is
        /// set exactly when a version follows the page's last, a full page
        /// with none behind it included. Each summary is the version's row
        /// without its key set; another keyset's or tenant's versions are
        /// never listed.
        #[tokio::test]
        #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
        async fn the_summaries_are_bounded_by_the_provenance_budget() {
            let db = Db::create().await;
            let pool = db.pool();
            seed(pool).await;
            let read = |page: Page<'static>| ids(pool, "ten_a", "ks_1", page);
            let owned = |ids: &[&str]| ids.iter().map(|id| (*id).to_owned()).collect::<Vec<_>>();

            // 40 + 60 are the bound exactly; 30 more are over it.
            assert_eq!(
                read(Page::first(10)).await,
                (owned(&["kv_1", "kv_2"]), true)
            );
            assert_eq!(
                read(Page::after("kv_2", 10)).await,
                (owned(&["kv_3"]), true)
            );
            // Over the budget alone: listed alone.
            assert_eq!(
                read(Page::after("kv_3", 10)).await,
                (owned(&["kv_4"]), true)
            );
            // The last page: short, under the budget, nothing behind.
            assert_eq!(
                read(Page::after("kv_4", 10)).await,
                (owned(&["kv_5", "kv_6"]), false)
            );
            // `limit` under the budget's count.
            assert_eq!(read(Page::first(1)).await, (owned(&["kv_1"]), true));
            // A full page with nothing behind it, and with one behind it.
            assert_eq!(
                read(Page::after("kv_4", 2)).await,
                (owned(&["kv_5", "kv_6"]), false)
            );
            assert_eq!(read(Page::after("kv_4", 1)).await, (owned(&["kv_5"]), true));
            assert_eq!(
                read(Page::after("kv_5", 1)).await,
                (owned(&["kv_6"]), false)
            );
            assert_eq!(read(Page::after("kv_6", 10)).await, (Vec::new(), false));
            assert_eq!(read(Page::after("zzz", 10)).await, (Vec::new(), false));
            // Only the path's keyset of the path's tenant. In `ks_2`, a
            // version of exactly the bound (100), then one over it: the last
            // page, although over the budget, has nothing behind it.
            assert_eq!(
                ids(pool, "ten_a", "ks_2", Page::first(10)).await,
                (owned(&["kv_7"]), true)
            );
            assert_eq!(
                ids(pool, "ten_a", "ks_2", Page::after("kv_7", 10)).await,
                (owned(&["kv_9"]), false)
            );
            for (tenant, keyset) in [("ten_a", "ks_b"), ("ten_b", "ks_1"), ("ten_a", "ks_x")] {
                assert_eq!(
                    ids(pool, tenant, keyset, Page::first(10)).await,
                    (Vec::new(), false)
                );
            }

            // Each summary is the full row without its key set.
            let full = list_trust_keyset_versions(pool, "ten_a", "ks_1", Page::first(10))
                .await
                .unwrap();
            let mut connection = pool.acquire().await.unwrap();
            let mut summaries = Vec::new();
            let mut after: Option<String> = None;
            loop {
                let page = match after.as_deref() {
                    Some(after) => Page::after(after, 10),
                    None => Page::first(10),
                };
                let listed = list_trust_keyset_version_summaries(
                    &mut connection,
                    "ten_a",
                    "ks_1",
                    page,
                    BUDGET,
                )
                .await
                .unwrap();
                let more = listed.more;
                summaries.extend(listed.versions);
                if !more {
                    break;
                }
                after = summaries.last().map(|last| last.id.clone());
            }
            drop(connection);
            assert_eq!(full.len(), 6);
            let full: Vec<TrustKeysetVersionSummary> = full.into_iter().map(Into::into).collect();
            assert_eq!(summaries, full);
            db.drop().await;
        }

        /// The probe as it first measured each version: the `provenance`
        /// cast to its text under the `LIMIT`. [`SUMMARY_PROBE`] now casts
        /// it above the `LIMIT` only, and its sizes must stay the same.
        const SIZES_AS_BEFORE: &str = "SELECT id, octet_length(provenance::text)::bigint \
             FROM trust_keyset_version WHERE tenant_id = $1 AND keyset_id = $2 \
             AND ($3::text IS NULL OR id > $3 COLLATE \"C\") ORDER BY id COLLATE \"C\" LIMIT $4";

        /// The probe measures each version exactly as before: for every
        /// cursor and limit over a keyset whose `provenance` values hold
        /// escapes, non-ASCII text, nesting, numbers beyond the 64-bit
        /// integers and a large value, [`SUMMARY_PROBE`] returns the IDs and
        /// sizes [`SIZES_AS_BEFORE`] returns, byte for byte, row by row. Its
        /// plan, forced to sort, casts the `provenance` above the `LIMIT`
        /// only, which equal sizes alone cannot show.
        #[tokio::test]
        #[ignore = "requires SKYOAUTH_IT_DATABASE_URL"]
        async fn the_probe_measures_each_version_as_before() {
            let db = Db::create().await;
            let pool = db.pool();
            seed(pool).await;
            sqlx::raw_sql(
                "INSERT INTO trust_keyset (id, tenant_id, name, status) VALUES \
                   ('ks_3', 'ten_a', 'keyset-3', 'enabled')",
            )
            .execute(pool)
            .await
            .unwrap();
            let large = format!(r#"{{"pad": "{}", "n": 1}}"#, "é\\\"x".repeat(20_000));
            let provenances = [
                r#"{"quote": "\"\\/\u0001\t\n", "text": "é😀\u00e9\ud83d\ude00", "k\"ey": "\u001f"}"#,
                r#"{"nested": {"list": [1, 2.5, null, true, false, {"deep": [[[]], {}]}]}}"#,
                r#"{"big": 18446744073709551616, "huge": 1e400, "neg": -7, "f": 1.5e300, "tiny": 1e-30, "zero": -0.0, "exact": 1.50}"#,
                r#"{"z": 1, "a": 2, "mm": 3, "b": "ü", "": [], "ab": {"y": null, "x": "Ω"}}"#,
                r#"{}"#,
                large.as_str(),
            ];
            let mut ids = Vec::new();
            for (n, provenance) in provenances.iter().enumerate() {
                let id = format!("kv_p{n}");
                sqlx::query(
                    "INSERT INTO trust_keyset_version (id, tenant_id, keyset_id, public_jwks, \
                       fingerprint, effective_at, status, provenance) \
                     VALUES ($1, 'ten_a', 'ks_3', '{\"keys\": [{\"kty\": \"EC\"}]}', 'fp_' || $1, \
                       timestamptz '2026-01-01 00:00:00+00', 'disabled', $2::jsonb)",
                )
                .bind(&id)
                .bind(*provenance)
                .execute(pool)
                .await
                .unwrap();
                ids.push(id);
            }
            let mut connection = pool.acquire().await.unwrap();
            let probe = |statement: &'static str,
                         keyset: &'static str,
                         after: Option<String>,
                         limit: i64| {
                sqlx::query_as::<_, (String, i64)>(statement)
                    .bind("ten_a")
                    .bind(keyset)
                    .bind(after)
                    .bind(limit)
            };
            for (keyset, count) in [("ks_3", ids.len()), ("ks_1", 6)] {
                let all = probe(SIZES_AS_BEFORE, keyset, None, 100)
                    .fetch_all(&mut *connection)
                    .await
                    .unwrap();
                assert_eq!(all.len(), count, "{keyset}");
                let cursors =
                    std::iter::once(None).chain(all.iter().map(|(id, _)| Some(id.clone())));
                for after in cursors {
                    for limit in 1..=i64::try_from(count).unwrap() + 1 {
                        let before = probe(SIZES_AS_BEFORE, keyset, after.clone(), limit)
                            .fetch_all(&mut *connection)
                            .await
                            .unwrap();
                        let now = probe(SUMMARY_PROBE, keyset, after.clone(), limit)
                            .fetch_all(&mut *connection)
                            .await
                            .unwrap();
                        assert_eq!(now, before, "{keyset} {after:?} {limit}");
                    }
                }
            }
            // The values measured: the large one past 100 KB, and a
            // non-ASCII one whose bytes are more than its characters.
            let sizes = probe(SUMMARY_PROBE, "ks_3", None, 100)
                .fetch_all(&mut *connection)
                .await
                .unwrap();
            let chars: Vec<(String, i64)> = sqlx::query_as(
                "SELECT id, length(provenance::text)::bigint FROM trust_keyset_version \
                 WHERE keyset_id = 'ks_3' ORDER BY id COLLATE \"C\"",
            )
            .fetch_all(&mut *connection)
            .await
            .unwrap();
            drop(connection);
            assert_eq!(
                sizes.iter().map(|(id, _)| id.clone()).collect::<Vec<_>>(),
                ids
            );
            assert!(sizes[5].1 > 100_000, "{sizes:?}");
            assert!(sizes[0].1 > chars[0].1, "{sizes:?} {chars:?}");

            // Forced to sort the candidates (no index scan, so no path
            // reads them in ID order: a bitmap scan returns them unordered,
            // and no index holds `provenance` for an index-only scan), the
            // plan carries the stored `jsonb` through the sort and the
            // `LIMIT`, uncast, and writes its text only above them. The
            // identifiers are quoted as the server needs, not all, so the
            // plan's text does not depend on that setting.
            let mut transaction = pool.begin().await.unwrap();
            sqlx::raw_sql(
                "SET LOCAL enable_indexscan = off; SET LOCAL quote_all_identifiers = off",
            )
            .execute(&mut *transaction)
            .await
            .unwrap();
            let plan: Vec<String> = sqlx::query_scalar(AssertSqlSafe(format!(
                "EXPLAIN (VERBOSE, COSTS OFF) {SUMMARY_PROBE}"
            )))
            .bind("ten_a")
            .bind("ks_3")
            .bind(None::<String>)
            .bind(100_i64)
            .fetch_all(&mut *transaction)
            .await
            .unwrap();
            transaction.rollback().await.unwrap();
            let nodes = plan_nodes(&plan);
            let outputs = |node: &PlanNode| -> Vec<String> {
                node.properties
                    .iter()
                    .filter(|line| line.starts_with("Output:"))
                    .cloned()
                    .collect()
            };
            // The one `Limit`, the nodes under it (those after it, indented
            // deeper, up to the first that is not) and those above it (each
            // earlier node indented less than every node since).
            let limits: Vec<usize> = (0..nodes.len())
                .filter(|&n| nodes[n].name.starts_with("Limit"))
                .collect();
            let [limit] = limits[..] else {
                panic!("not one Limit: {plan:#?}")
            };
            let under: Vec<&PlanNode> = nodes[limit + 1..]
                .iter()
                .take_while(|node| node.indent > nodes[limit].indent)
                .collect();
            let mut above = Vec::new();
            let mut indent = nodes[limit].indent;
            for (n, node) in nodes[..limit].iter().enumerate().rev() {
                if node.indent < indent {
                    above.push(n);
                    indent = node.indent;
                }
            }
            // The `Limit`'s input is the sort of the candidates by ID.
            let sort = under.first().unwrap_or_else(|| panic!("{plan:#?}"));
            assert!(sort.name.starts_with("Sort"), "{plan:#?}");
            assert!(
                sort.properties
                    .iter()
                    .any(|line| line.starts_with("Sort Key:") && line.contains("id")),
                "{plan:#?}"
            );
            // At and under the `Limit`, the `provenance` is the stored
            // `jsonb`, carried and never cast.
            let limit_outputs = outputs(&nodes[limit]);
            assert!(
                limit_outputs.iter().any(|line| line.contains("provenance")),
                "{plan:#?}"
            );
            assert!(
                outputs(sort).iter().any(|line| line.contains("provenance")),
                "{plan:#?}"
            );
            for node in std::iter::once(&nodes[limit]).chain(under.iter().copied()) {
                for line in outputs(node) {
                    assert!(!line.contains("::text"), "{plan:#?}");
                }
            }
            // Its text is written above the `Limit`, and only there.
            assert!(
                above.iter().any(|&n| outputs(&nodes[n])
                    .iter()
                    .any(|line| line.contains("(v.provenance)::text"))),
                "{plan:#?}"
            );
            for (n, node) in nodes.iter().enumerate() {
                if !above.contains(&n) {
                    for line in outputs(node) {
                        assert!(!line.contains("provenance)::text"), "{plan:#?}");
                    }
                }
            }
            db.drop().await;
        }

        /// A node of an `EXPLAIN` text plan: the indentation of its line,
        /// its name (the line without the indentation and the `->`), and the
        /// lines of its properties (`Output:`, `Sort Key:` ...), trimmed.
        struct PlanNode {
            indent: usize,
            name: String,
            properties: Vec<String>,
        }

        /// The nodes of an `EXPLAIN` text plan, in its order. The first line
        /// is the root, at indentation 0; every other node's line starts
        /// with `->` after its indentation, deeper than its parent's and the
        /// same as its siblings'. A property line belongs to the node line
        /// before it and is indented deeper than it; a line that is neither
        /// (a trailer such as `Query Identifier:`) belongs to no node and is
        /// never an `Output:` line.
        fn plan_nodes(plan: &[String]) -> Vec<PlanNode> {
            let mut nodes: Vec<PlanNode> = Vec::new();
            for line in plan {
                let text = line.trim_start();
                let indent = line.len() - text.len();
                if nodes.is_empty() {
                    assert_eq!(indent, 0, "{plan:#?}");
                    nodes.push(PlanNode {
                        indent,
                        name: text.to_owned(),
                        properties: Vec::new(),
                    });
                } else if let Some(name) = text.strip_prefix("->") {
                    nodes.push(PlanNode {
                        indent,
                        name: name.trim_start().to_owned(),
                        properties: Vec::new(),
                    });
                } else {
                    match nodes.last_mut() {
                        Some(node) if indent > node.indent => {
                            node.properties.push(text.trim_end().to_owned());
                        }
                        _ => assert!(!text.starts_with("Output:"), "{plan:#?}"),
                    }
                }
            }
            assert!(!nodes.is_empty(), "{plan:#?}");
            nodes
        }
    }
}
