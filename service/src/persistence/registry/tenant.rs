//! Tenants and principals (`0002`), with the revisions `0007` adds.

use sqlx::{PgConnection, PgExecutor};

use super::trust::within;
use super::{
    NewPrincipal, NewTenant, Page, Principal, PrincipalPatch, RegistryError, Status, Tenant,
    TenantPatch, compare_and_set, list_page, micros, tenant_compare_and_set, updated,
};

macro_rules! tenant_columns {
    () => {
        concat!(
            "id, name, secret_namespace, status, ",
            micros!("created_at"),
            ", revision"
        )
    };
}

macro_rules! principal_columns {
    () => {
        concat!(
            "id, tenant_id, kind, name, status, ",
            micros!("created_at"),
            ", revision"
        )
    };
}

/// The error of an update with an empty patch: an encode error, mapped to
/// [`RegistryError::Other`] like an out-of-range time, returned before any
/// statement runs (lead ruling, 2026-11-21).
fn empty_patch() -> RegistryError {
    sqlx::Error::Encode("empty patch".into()).into()
}

/// Creates a tenant with the caller's ID and secret namespace.
pub(crate) async fn create_tenant<'e>(
    executor: impl PgExecutor<'e>,
    new: &NewTenant,
) -> Result<Tenant, RegistryError> {
    Ok(sqlx::query_as(concat!(
        "INSERT INTO tenant (id, name, secret_namespace, status) VALUES ($1, $2, $3, $4) \
         RETURNING ",
        tenant_columns!()
    ))
    .bind(&new.id)
    .bind(&new.name)
    .bind(&new.secret_namespace)
    .bind(new.status.as_str())
    .fetch_one(executor)
    .await?)
}

/// Reads a tenant by ID.
pub async fn get_tenant<'e>(
    executor: impl PgExecutor<'e>,
    id: &str,
) -> Result<Tenant, RegistryError> {
    sqlx::query_as(concat!(
        "SELECT ",
        tenant_columns!(),
        " FROM tenant WHERE id = $1"
    ))
    .bind(id)
    .fetch_optional(executor)
    .await?
    .ok_or(RegistryError::NotFound)
}

/// Lists tenants by ID.
pub async fn list_tenants<'e>(
    executor: impl PgExecutor<'e>,
    page: Page<'_>,
) -> Result<Vec<Tenant>, RegistryError> {
    Ok(sqlx::query_as(list_page!("tenant", tenant_columns!()))
        .bind(page.after_id())
        .bind(i64::from(page.limit()))
        .fetch_all(executor)
        .await?)
}

/// The tenants [`list_tenant_page`] fetched, by ID, and whether a tenant
/// follows the last of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TenantPage {
    pub(crate) tenants: Vec<Tenant>,
    /// A further tenant exists after the last one fetched: the fetch was
    /// cut by its budget, or it is full and one follows. Never set on an
    /// empty fetch.
    pub(crate) more: bool,
}

/// The probe of [`list_tenant_page`]: the tenants after the ID `$1`
/// (`NULL`: from the first), at most `$2`, by ID byte-wise, each row only
/// its ID and its size: the length in bytes of the row as PostgreSQL writes
/// it as a JSON object (`row_to_json` of every column of [`Tenant`], its
/// creation time as integer microseconds, as the admin API's tenant object
/// writes it), plus the length of its ID as a JSON string. An estimate, as
/// the resource server probe's is: it only bounds what is fetched. A
/// tenant's `name` has no length bound in the schema (`0002` checks only
/// that it is not empty).
const TENANT_PROBE: &str = concat!(
    "SELECT s.id, (octet_length(row_to_json(s)::text) + octet_length(to_json(s.id)::text))::bigint \
     FROM (SELECT ",
    tenant_columns!(),
    " FROM tenant WHERE ($1::text IS NULL OR id > $1 COLLATE \"C\") \
     ORDER BY id COLLATE \"C\" LIMIT $2) AS s ORDER BY s.id COLLATE \"C\""
);

/// The rows of [`list_tenant_page`]: every column of the tenants whose IDs
/// are in `$1`, by ID byte-wise, read as [`get_tenant`] reads one.
const TENANT_ROWS: &str = concat!(
    "SELECT ",
    tenant_columns!(),
    " FROM tenant WHERE id = ANY($1) ORDER BY id COLLATE \"C\""
);

/// The leading tenants by ID byte-wise (the order and cursor of
/// [`list_tenants`]) that a page of the admin API may hold, each row whole:
/// at most `page.limit()`, and while the running sum of their sizes as
/// [`TENANT_PROBE`] estimates them stays at most `fetch_budget`, but always
/// the first, whatever its size. [`TenantPage::more`] says whether a tenant
/// follows the last one fetched. The estimate only bounds what is fetched;
/// the admin API measures each object as it writes it and leaves out the
/// trailing ones that would take the page body over its budget.
///
/// Two statements on `connection`: [`TENANT_PROBE`] reads the IDs and sizes
/// of up to `page.limit() + 1` tenants (the extra one only says whether
/// more follow), and [`TENANT_ROWS`] then the fetched ones by ID. The
/// caller runs both in one `REPEATABLE READ` transaction to read one
/// snapshot (the admin API's tenant list does). Takes no lock and writes
/// nothing.
pub(crate) async fn list_tenant_page(
    connection: &mut PgConnection,
    page: Page<'_>,
    fetch_budget: i64,
) -> Result<TenantPage, RegistryError> {
    let probe: Vec<(String, i64)> = sqlx::query_as(TENANT_PROBE)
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
        return Ok(TenantPage {
            tenants: Vec::new(),
            more: false,
        });
    }
    let ids: Vec<&str> = probe[..taken].iter().map(|(id, _)| id.as_str()).collect();
    let tenants = sqlx::query_as(TENANT_ROWS)
        .bind(&ids)
        .fetch_all(&mut *connection)
        .await?;
    Ok(TenantPage {
        tenants,
        more: taken < probe.len(),
    })
}

/// Changes the columns set in `patch` of the tenant `id` at
/// `expected_revision` and advances its revision by one. `id`,
/// `secret_namespace` and `created_at` keep their values.
///
/// A name need not be unique: `0002` has no unique constraint on it. An
/// empty patch is an encode error, [`RegistryError::Other`], before any
/// statement runs. Re-enabling a disabled tenant is a plain status change
/// here; whether it needs an approval, and any other widening rule, belongs
/// to the service layer (provisional lead pick, 2026-11-21).
///
/// A row holding a time outside the `0007` range checks fails the update
/// with `23514` while the checks are in force; with them dropped, the write
/// applies and the call returns [`RegistryError::UnreadableTimestamp`] (see
/// the module documentation, "Timestamps").
pub(crate) async fn update_tenant<'e>(
    executor: impl PgExecutor<'e>,
    id: &str,
    expected_revision: i64,
    patch: &TenantPatch,
) -> Result<Tenant, RegistryError> {
    if patch.is_empty() {
        return Err(empty_patch());
    }
    let row = sqlx::query(compare_and_set!(
        "tenant",
        "name = coalesce($3, name), status = coalesce($4, status)",
        tenant_columns!()
    ))
    .bind(id)
    .bind(expected_revision)
    .bind(patch.name.as_deref())
    .bind(patch.status.map(Status::as_str))
    .fetch_one(executor)
    .await?;
    updated(&row)
}

/// Creates a principal in its tenant. A name another principal of the same
/// tenant and kind has, disabled or not, is [`RegistryError::AlreadyExists`]
/// naming `principal_tenant_id_kind_name_key`; the same name in another
/// tenant or of another kind is accepted (`0002`; IR-021). A name with a
/// control character other than NUL is [`RegistryError::Invariant`] of kind
/// [`InvariantKind::Check`](super::InvariantKind::Check) naming
/// `principal_name_no_control_check`. A NUL (U+0000) never reaches that
/// check: PostgreSQL refuses it while decoding the text argument, so it is
/// [`RegistryError::Other`] with SQLSTATE `22021`; the request layer must
/// reject it first (T14.1).
pub(crate) async fn create_principal<'e>(
    executor: impl PgExecutor<'e>,
    new: &NewPrincipal,
) -> Result<Principal, RegistryError> {
    Ok(sqlx::query_as(concat!(
        "INSERT INTO principal (id, tenant_id, kind, name, status) \
         VALUES ($1, $2, $3, $4, $5) RETURNING ",
        principal_columns!()
    ))
    .bind(&new.id)
    .bind(&new.tenant_id)
    .bind(new.kind.as_str())
    .bind(&new.name)
    .bind(new.status.as_str())
    .fetch_one(executor)
    .await?)
}

/// Reads a principal of `tenant_id` by ID; one of another tenant is
/// [`RegistryError::NotFound`].
pub async fn get_principal<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    id: &str,
) -> Result<Principal, RegistryError> {
    sqlx::query_as(concat!(
        "SELECT ",
        principal_columns!(),
        " FROM principal WHERE tenant_id = $1 AND id = $2"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(executor)
    .await?
    .ok_or(RegistryError::NotFound)
}

/// [`get_principal`], the row locked `FOR SHARE`: the service principal a
/// pending grant create names, at its approve, which compares it with its
/// plan.
pub(crate) async fn lock_principal_shared<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    id: &str,
) -> Result<Principal, RegistryError> {
    sqlx::query_as(concat!(
        "SELECT ",
        principal_columns!(),
        " FROM principal WHERE tenant_id = $1 AND id = $2 FOR SHARE"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(executor)
    .await?
    .ok_or(RegistryError::NotFound)
}

/// Changes the columns set in `patch` of the principal `id` of `tenant_id`
/// at `expected_revision` and advances its revision by one. `id`,
/// `tenant_id`, `kind` and `created_at` keep their values. A principal of
/// another tenant is [`RegistryError::NotFound`], whatever its revision.
///
/// The update is kind-agnostic: the rule that only workload and service
/// principals change through this path belongs to the service handler
/// (lead ruling, 2026-11-21). A name is unique within the tenant and kind:
/// a rename to a name another principal of the same tenant and kind has,
/// disabled or not, is [`RegistryError::AlreadyExists`] naming
/// `principal_tenant_id_kind_name_key` and changes nothing. A name with a
/// control character other than NUL is [`RegistryError::Invariant`] of kind
/// [`InvariantKind::Check`](super::InvariantKind::Check) naming
/// `principal_name_no_control_check` and changes nothing; a NUL is
/// [`RegistryError::Other`] with SQLSTATE `22021`, as for
/// [`create_principal`]. An empty patch is an encode error,
/// [`RegistryError::Other`], before any statement runs. Re-enabling a
/// disabled principal is a plain status change here; whether it needs an
/// approval, and any other widening rule, belongs to the service layer
/// (provisional lead pick, 2026-11-21).
///
/// A row holding a time outside the `0007` range checks fails the update
/// with `23514` while the checks are in force; with them dropped, the write
/// applies and the call returns [`RegistryError::UnreadableTimestamp`] (see
/// the module documentation, "Timestamps").
pub(crate) async fn update_principal<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    id: &str,
    expected_revision: i64,
    patch: &PrincipalPatch,
) -> Result<Principal, RegistryError> {
    if patch.is_empty() {
        return Err(empty_patch());
    }
    let row = sqlx::query(tenant_compare_and_set!(
        "principal",
        "name = coalesce($4, name), status = coalesce($5, status)",
        principal_columns!()
    ))
    .bind(id)
    .bind(expected_revision)
    .bind(tenant_id)
    .bind(patch.name.as_deref())
    .bind(patch.status.map(Status::as_str))
    .fetch_one(executor)
    .await?;
    updated(&row)
}

/// Lists the principals of `tenant_id` by ID.
pub async fn list_principals<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    page: Page<'_>,
) -> Result<Vec<Principal>, RegistryError> {
    Ok(sqlx::query_as(concat!(
        "SELECT ",
        principal_columns!(),
        " FROM principal WHERE tenant_id = $1 AND ($2::text IS NULL OR id > $2 COLLATE \"C\") \
         ORDER BY id COLLATE \"C\" LIMIT $3"
    ))
    .bind(tenant_id)
    .bind(page.after_id())
    .bind(i64::from(page.limit()))
    .fetch_all(executor)
    .await?)
}

#[cfg(test)]
mod tests {
    use super::{TENANT_PROBE, TENANT_ROWS, micros};

    /// The tenant probe measures each row as the resource server probe
    /// does, over every column of `Tenant`, after the cursor `$1` byte-wise,
    /// at most `$2`; the rows statement reads the probed IDs, every column
    /// as `get_tenant` reads it, in the same order.
    #[test]
    fn the_tenant_page_statements_measure_then_read_the_probed_rows() {
        assert!(
            TENANT_PROBE.starts_with(
                "SELECT s.id, (octet_length(row_to_json(s)::text) \
                 + octet_length(to_json(s.id)::text))::bigint FROM (SELECT "
            ),
            "{TENANT_PROBE}"
        );
        assert!(
            TENANT_PROBE.contains(concat!(
                "(SELECT ",
                tenant_columns!(),
                " FROM tenant WHERE ($1::text IS NULL OR id > $1 COLLATE \"C\") \
                 ORDER BY id COLLATE \"C\" LIMIT $2) AS s ORDER BY s.id COLLATE \"C\""
            )),
            "{TENANT_PROBE}"
        );
        assert_eq!(
            TENANT_ROWS,
            concat!(
                "SELECT ",
                tenant_columns!(),
                " FROM tenant WHERE id = ANY($1) ORDER BY id COLLATE \"C\""
            )
        );
    }
}
