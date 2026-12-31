//! Principal bindings, service identities with their audience rows, and
//! service grants with their binding and audience rows (`0004`). All are
//! tenant-owned, so every read, update and list-set change names the
//! tenant.

use sqlx::{PgConnection, PgExecutor, types::Json};

use super::trust::within;
use super::{
    BindingProfile, JsonObject, NewPrincipalBinding, NewServiceGrant, NewServiceIdentity, Page,
    PrincipalBinding, PrincipalBindingChanges, RegistryError, Rendered, ServiceGrant,
    ServiceGrantChanges, ServiceIdentity, ServiceIdentityChanges, list_change, micros,
    model::optional_since_epoch, tenant_compare_and_set, tenant_list_page, updated,
    validate_claim_match_policy,
};

macro_rules! binding_columns {
    () => {
        "id, tenant_id, name, trust_source_id, profile, claim_match_policy, \
         workload_principal_id, status, revision"
    };
}

/// The columns of a [`ServiceIdentity`] row; with an argument, the select
/// expression in place of `max_resource_constraints` (for a [`Rendered`]
/// row, the placeholder `{}` and the stored value as text), so the two
/// lists cannot drift.
macro_rules! service_base_columns {
    () => {
        service_base_columns!("max_resource_constraints")
    };
    ($max_resource_constraints:expr) => {
        concat!(
            "id, tenant_id, name, max_scopes, ",
            $max_resource_constraints,
            ", status, revision"
        )
    };
}

/// `resource_server_ids` is derived from the identity's rows; the subquery
/// names the table, not an alias, so the list serves `SELECT` and
/// `RETURNING`, as for checkers. An argument is
/// [`service_base_columns!`]'s.
macro_rules! service_columns {
    () => {
        service_columns!("max_resource_constraints")
    };
    ($max_resource_constraints:expr) => {
        concat!(
            service_base_columns!($max_resource_constraints),
            ", ARRAY(SELECT r.resource_server_id FROM service_identity_resource_server r \
             WHERE r.service_id = service_identity.id \
             ORDER BY r.resource_server_id COLLATE \"C\") AS resource_server_ids"
        )
    };
}

/// The columns of a [`ServiceGrant`] row but its derived lists; with an
/// argument, the select expression in place of `resource_constraints`, as
/// for [`service_base_columns!`].
macro_rules! grant_base_columns {
    () => {
        grant_base_columns!("resource_constraints")
    };
    ($resource_constraints:expr) => {
        concat!(
            "id, tenant_id, name, actor_principal_id, target_service_id, mode, scopes, \
             default_scopes, ",
            $resource_constraints,
            ", max_ttl, ",
            micros!("valid_until"),
            ", status, activation_state, revision"
        )
    };
}
pub(super) use grant_base_columns;

/// `allowed_binding_ids` and `resource_server_ids` are derived from the
/// grant's rows, as for service identities. An argument is
/// [`grant_base_columns!`]'s.
macro_rules! grant_columns {
    () => {
        grant_columns!("resource_constraints")
    };
    ($resource_constraints:expr) => {
        concat!(
            grant_base_columns!($resource_constraints),
            ", ARRAY(SELECT b.binding_id FROM service_grant_binding b \
             WHERE b.grant_id = service_grant.id \
             ORDER BY b.binding_id COLLATE \"C\") AS allowed_binding_ids, \
             ARRAY(SELECT r.resource_server_id FROM service_grant_resource_server r \
             WHERE r.grant_id = service_grant.id \
             ORDER BY r.resource_server_id COLLATE \"C\") AS resource_server_ids"
        )
    };
}
pub(super) use grant_columns;

/// Adds the row `$4` to a list set of the `$owner` row `$1` of tenant `$3`
/// at revision `$2`, advancing the owner's revision in the same statement.
/// The row copies `tenant_id` and the `$carried` owner columns. The owner's
/// revision moves to `revision + 1`, not `$2 + 1`, for the reason given at
/// `compare_and_set!`. The result is read by [`list_change`].
macro_rules! list_add {
    ($owner:literal, $list:literal, $owner_column:literal, $item:literal, $carried:literal) => {
        concat!(
            "WITH bumped AS (UPDATE ",
            $owner,
            " SET revision = revision + 1 WHERE id = $1 AND tenant_id = $3 AND revision = $2 \
             RETURNING id, tenant_id",
            $carried,
            ", revision), added AS (INSERT INTO ",
            $list,
            " (",
            $owner_column,
            ", tenant_id",
            $carried,
            ", ",
            $item,
            ") SELECT id, tenant_id",
            $carried,
            ", $4 FROM bumped) SELECT (SELECT revision FROM bumped) AS revision, \
             (SELECT revision FROM ",
            $owner,
            " WHERE id = $1 AND tenant_id = $3) AS current_revision, true AS listed"
        )
    };
}

/// Removes the row `$4` from a list set of the `$owner` row `$1` of tenant
/// `$3` at revision `$2`, advancing the owner's revision in the same
/// statement. The owner row is locked before the list row is deleted, so
/// two changes from one revision serialize on it. The owner's revision
/// moves as in [`list_add!`]. The result is read by [`list_change`].
macro_rules! list_remove {
    ($owner:literal, $list:literal, $owner_column:literal, $item:literal) => {
        concat!(
            "WITH bumped AS (UPDATE ",
            $owner,
            " SET revision = revision + 1 WHERE id = $1 AND tenant_id = $3 AND revision = $2 \
             AND EXISTS (SELECT FROM ",
            $list,
            " WHERE ",
            $owner_column,
            " = $1 AND ",
            $item,
            " = $4) RETURNING id, revision), removed AS (DELETE FROM ",
            $list,
            " WHERE ",
            $owner_column,
            " IN (SELECT id FROM bumped) AND ",
            $item,
            " = $4) SELECT (SELECT revision FROM bumped) AS revision, (SELECT revision FROM ",
            $owner,
            " WHERE id = $1 AND tenant_id = $3) AS current_revision, EXISTS (SELECT FROM ",
            $list,
            " WHERE ",
            $owner_column,
            " = $1 AND ",
            $item,
            " = $4) AS listed"
        )
    };
}

/// Runs a [`list_add!`] or [`list_remove!`] statement.
async fn change_list<'e>(
    executor: impl PgExecutor<'e>,
    sql: &'static str,
    tenant_id: &str,
    owner_id: &str,
    expected_revision: i64,
    item: &str,
) -> Result<i64, RegistryError> {
    let row = sqlx::query(sql)
        .bind(owner_id)
        .bind(expected_revision)
        .bind(tenant_id)
        .bind(item)
        .fetch_one(executor)
        .await?;
    list_change(&row, expected_revision)
}

/// Creates a binding at revision 1. Its source and its workload principal
/// must be of the same tenant, and the principal a workload. Its
/// `claim_match_policy` must have every predicate its profile requires
/// ([`validate_claim_match_policy`], checked before the statement; an unmet
/// one is [`RegistryError::RequiredPredicate`]).
pub(crate) async fn create_principal_binding<'e>(
    executor: impl PgExecutor<'e>,
    new: &NewPrincipalBinding,
) -> Result<PrincipalBinding, RegistryError> {
    validate_claim_match_policy(new.profile, &new.claim_match_policy)?;
    Ok(sqlx::query_as(concat!(
        "INSERT INTO principal_binding \
         (id, tenant_id, name, trust_source_id, profile, claim_match_policy, \
         workload_principal_id, status) VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING ",
        binding_columns!()
    ))
    .bind(&new.id)
    .bind(&new.tenant_id)
    .bind(&new.name)
    .bind(&new.trust_source_id)
    .bind(new.profile.as_str())
    .bind(Json(&new.claim_match_policy))
    .bind(&new.workload_principal_id)
    .bind(new.status.as_str())
    .fetch_one(executor)
    .await?)
}

/// Reads a binding of `tenant_id` by ID.
pub async fn get_principal_binding<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    id: &str,
) -> Result<PrincipalBinding, RegistryError> {
    sqlx::query_as(concat!(
        "SELECT ",
        binding_columns!(),
        " FROM principal_binding WHERE tenant_id = $1 AND id = $2"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(executor)
    .await?
    .ok_or(RegistryError::NotFound)
}

/// The bindings of `tenant_id` among `ids`, locked `FOR SHARE` in one
/// statement, by ID byte-wise (the `0005` order of rows): the bindings a
/// pending grant create names, at its request and at its approve
/// (`docs/proposals/workload-admin-routes.md`, "The pending path", step 7).
/// An ID of no binding of the tenant has no row; a repeated ID one.
pub(crate) async fn lock_principal_bindings_shared<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    ids: &[String],
) -> Result<Vec<PrincipalBinding>, RegistryError> {
    Ok(sqlx::query_as(concat!(
        "SELECT ",
        binding_columns!(),
        " FROM principal_binding WHERE tenant_id = $1 AND id = ANY($2) \
         ORDER BY id COLLATE \"C\" FOR SHARE"
    ))
    .bind(tenant_id)
    .bind(ids)
    .fetch_all(executor)
    .await?)
}

/// Lists the bindings of `tenant_id` by ID.
pub async fn list_principal_bindings<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    page: Page<'_>,
) -> Result<Vec<PrincipalBinding>, RegistryError> {
    Ok(
        sqlx::query_as(tenant_list_page!("principal_binding", binding_columns!()))
            .bind(tenant_id)
            .bind(page.after_id())
            .bind(i64::from(page.limit()))
            .fetch_all(executor)
            .await?,
    )
}

/// The profiles of the bindings of the trust source `trust_source_id` of
/// `tenant_id`, each once.
pub(crate) async fn binding_profiles_of_source<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    trust_source_id: &str,
) -> Result<Vec<BindingProfile>, RegistryError> {
    let names: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT profile FROM principal_binding \
         WHERE tenant_id = $1 AND trust_source_id = $2",
    )
    .bind(tenant_id)
    .bind(trust_source_id)
    .fetch_all(executor)
    .await?;
    names
        .iter()
        .map(|name| name.parse())
        .collect::<Result<_, _>>()
        .map_err(|err: super::UnknownValue| {
            RegistryError::Other(sqlx::Error::Decode(Box::new(err)))
        })
}

/// Replaces the mutable columns of a binding of `tenant_id` at
/// `expected_revision` and advances its revision by one. The new
/// `claim_match_policy` must have every predicate the new profile requires
/// ([`validate_claim_match_policy`], checked before the statement, so a
/// rejected policy is [`RegistryError::RequiredPredicate`] whether or not
/// the binding exists).
/// Removing an optional predicate widens the binding; reviewing that stays
/// with the service (ADR-016 item 2).
pub(crate) async fn update_principal_binding<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    id: &str,
    expected_revision: i64,
    changes: &PrincipalBindingChanges,
) -> Result<PrincipalBinding, RegistryError> {
    validate_claim_match_policy(changes.profile, &changes.claim_match_policy)?;
    let row = sqlx::query(tenant_compare_and_set!(
        "principal_binding",
        "name = $4, profile = $5, claim_match_policy = $6, status = $7",
        binding_columns!()
    ))
    .bind(id)
    .bind(expected_revision)
    .bind(tenant_id)
    .bind(&changes.name)
    .bind(changes.profile.as_str())
    .bind(Json(&changes.claim_match_policy))
    .bind(changes.status.as_str())
    .fetch_one(executor)
    .await?;
    updated(&row)
}

/// Hard-deletes the binding of `tenant_id` at `expected_revision`, in one
/// statement that locks the row `FOR UPDATE` at that revision first
/// (ADR-008 item 3; migrations README: "hard-delete a binding or grant only
/// under ADR-008 item 3"). A binding of another tenant, or none, is
/// [`RegistryError::NotFound`]; another revision is
/// [`RegistryError::StaleRevision`]. The `0006` guard refuses an enabled
/// binding with `SK001` ([`RegistryError::Guard`]), and a grant's binding
/// row that names it makes its foreign key refuse the delete
/// ([`RegistryError::Invariant`] with
/// `service_grant_binding_binding_id_fkey`), as a `0017` policy snapshot
/// that names it does (`policy_revision_selected_binding_id_fkey`: a binding
/// that has issued is disable-only); nothing is deleted either way.
/// The other references, an approval of an open operation, are the
/// service's to check before this call (migrations README, "The database
/// does not enforce these rules").
pub(crate) async fn delete_principal_binding<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    id: &str,
    expected_revision: i64,
) -> Result<(), RegistryError> {
    let row = sqlx::query(
        "WITH target AS (SELECT id FROM principal_binding \
         WHERE id = $1 AND tenant_id = $3 AND revision = $2 FOR UPDATE), \
         deleted AS (DELETE FROM principal_binding WHERE id IN (SELECT id FROM target) \
         RETURNING revision) \
         SELECT (SELECT revision FROM deleted) AS revision, \
         (SELECT revision FROM principal_binding WHERE id = $1 AND tenant_id = $3) \
         AS current_revision, true AS listed",
    )
    .bind(id)
    .bind(expected_revision)
    .bind(tenant_id)
    .fetch_one(executor)
    .await?;
    list_change(&row, expected_revision).map(|_| ())
}

/// Creates a service identity at revision 1 with its initial audiences, in
/// one statement. Its ID must be that of a same-tenant service principal,
/// created first (in the caller's transaction, identity-registry section
/// 5.1), and each audience must be assigned to the tenant
/// (`service_identity_resource_server_assignment_fkey`) by an enabled
/// assignment: since `0010` one that is disabled is
/// [`RegistryError::Invariant`] with [`InvariantKind::AssignmentActive`] and
/// `service_identity_resource_server_assignment_active`, and nothing is
/// written. The guard locks each assignment `FOR SHARE` until the caller's
/// transaction ends (migrations README, "What 0010 adds", for the lock
/// order).
///
/// [`InvariantKind::AssignmentActive`]: super::InvariantKind::AssignmentActive
pub(crate) async fn create_service_identity<'e>(
    executor: impl PgExecutor<'e>,
    new: &NewServiceIdentity,
) -> Result<ServiceIdentity, RegistryError> {
    Ok(sqlx::query_as(concat!(
        "WITH created AS (INSERT INTO service_identity \
         (id, tenant_id, name, max_scopes, max_resource_constraints, status) \
         VALUES ($1, $2, $3, $4, $5, $6) RETURNING ",
        service_base_columns!(),
        "), listed AS (INSERT INTO service_identity_resource_server \
         (service_id, tenant_id, resource_server_id) \
         SELECT created.id, created.tenant_id, u.item FROM created, unnest($7::text[]) AS u(item) \
         RETURNING resource_server_id) \
         SELECT created.*, ARRAY(SELECT resource_server_id FROM listed \
         ORDER BY resource_server_id COLLATE \"C\") AS resource_server_ids FROM created"
    ))
    .bind(&new.id)
    .bind(&new.tenant_id)
    .bind(&new.name)
    .bind(Json(&new.max_scopes))
    .bind(Json(&new.max_resource_constraints))
    .bind(new.status.as_str())
    .bind(&new.resource_server_ids)
    .fetch_one(executor)
    .await?)
}

/// Reads a service identity of `tenant_id`, with its audiences, by ID.
pub async fn get_service_identity<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    id: &str,
) -> Result<ServiceIdentity, RegistryError> {
    sqlx::query_as(concat!(
        "SELECT ",
        service_columns!(),
        " FROM service_identity WHERE tenant_id = $1 AND id = $2"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(executor)
    .await?
    .ok_or(RegistryError::NotFound)
}

/// Reads a service identity of `tenant_id` as [`get_service_identity`]
/// does, but its `max_resource_constraints` rendered from its text
/// ([`Rendered`]), so a stored value that cannot be rendered fails no read.
pub async fn get_service_identity_rendered<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    id: &str,
) -> Result<Rendered<ServiceIdentity>, RegistryError> {
    sqlx::query_as(concat!(
        "SELECT ",
        service_columns!(
            "'{}'::jsonb AS max_resource_constraints, \
             max_resource_constraints::text AS max_resource_constraints_text"
        ),
        " FROM service_identity WHERE tenant_id = $1 AND id = $2"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(executor)
    .await?
    .ok_or(RegistryError::NotFound)
}

/// Lists the service identities of `tenant_id`, with their audiences, by
/// ID.
pub async fn list_service_identities<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    page: Page<'_>,
) -> Result<Vec<ServiceIdentity>, RegistryError> {
    Ok(
        sqlx::query_as(tenant_list_page!("service_identity", service_columns!()))
            .bind(tenant_id)
            .bind(page.after_id())
            .bind(i64::from(page.limit()))
            .fetch_all(executor)
            .await?,
    )
}

/// The service identities of one tenant [`list_service_identity_page`]
/// fetched, by ID, each with its audiences and its
/// `max_resource_constraints` rendered ([`Rendered`]), and whether one
/// follows the last of them.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct ServiceIdentityPage {
    pub(crate) identities: Vec<Rendered<ServiceIdentity>>,
    /// A further service identity of the tenant exists after the last one
    /// fetched: the fetch was cut by its budget, or it is full and one
    /// follows. Never set on an empty fetch.
    pub(crate) more: bool,
}

/// The condition of [`list_service_identity_page`]'s statements that a
/// service identity has its service principal (the same tenant and ID, kind
/// `service`), as the single read's check asks
/// ([`check_tenant_child`](super::check_tenant_child)): one written past its
/// foreign key is not listed.
macro_rules! has_service_principal {
    () => {
        " AND EXISTS (SELECT 1 FROM principal AS p \
         WHERE p.tenant_id = service_identity.tenant_id AND p.id = service_identity.id \
         AND p.kind = 'service')"
    };
}

/// The probe of [`list_service_identity_page`]: the service identities of
/// the tenant `$1`, each with its service principal, after the ID `$2` (`NULL`: from the first), at most
/// `$3`, by ID byte-wise, each row only its ID and its size: the length in
/// bytes of the row as PostgreSQL writes it as a JSON object (`row_to_json`
/// of every column of [`ServiceIdentity`], its audiences included, so the
/// members of the admin API's service identity object, by the same names),
/// plus the length of its ID as a JSON string, as the resource server
/// probe measures a resource server. An estimate: it only bounds what is
/// fetched. No row's `jsonb` reaches the caller.
const SERVICE_IDENTITY_PROBE: &str = concat!(
    "SELECT s.id, (octet_length(row_to_json(s)::text) + octet_length(to_json(s.id)::text))::bigint \
     FROM (SELECT ",
    service_columns!(),
    " FROM service_identity WHERE tenant_id = $1",
    has_service_principal!(),
    " AND ($2::text IS NULL OR id > $2 COLLATE \"C\") \
     ORDER BY id COLLATE \"C\" LIMIT $3) AS s ORDER BY s.id COLLATE \"C\""
);

/// The rows of [`list_service_identity_page`]: every column of the service
/// identities of the tenant `$2` whose IDs are in `$1`, by ID byte-wise,
/// each with its audiences, `max_resource_constraints` as its text
/// ([`Rendered`], as [`get_service_identity_rendered`] reads one).
const SERVICE_IDENTITY_ROWS: &str = concat!(
    "SELECT ",
    service_columns!(
        "'{}'::jsonb AS max_resource_constraints, \
         max_resource_constraints::text AS max_resource_constraints_text"
    ),
    " FROM service_identity WHERE id = ANY($1) AND tenant_id = $2",
    has_service_principal!(),
    " ORDER BY id COLLATE \"C\""
);

/// The leading service identities of the tenant `tenant_id` by ID
/// byte-wise that a page of the admin API may hold, each row whole with its
/// audiences, its `max_resource_constraints` rendered ([`Rendered`], so a
/// stored value that cannot be rendered fails no page): at most
/// `page.limit()`, and while the running sum of their sizes as
/// [`SERVICE_IDENTITY_PROBE`] estimates them stays at most `fetch_budget`,
/// but always the first, whatever its size, as the admin API's other pages
/// read theirs. [`ServiceIdentityPage::more`] says whether a service
/// identity of the tenant follows the last one fetched. A tenant with none,
/// or one that does not exist, is an empty page: the caller checks the
/// tenant.
///
/// Two statements on `connection`, which the caller runs in one
/// `REPEATABLE READ` transaction to read one snapshot (the admin API's
/// service list does). Takes no lock and writes nothing.
pub(crate) async fn list_service_identity_page(
    connection: &mut PgConnection,
    tenant_id: &str,
    page: Page<'_>,
    fetch_budget: i64,
) -> Result<ServiceIdentityPage, RegistryError> {
    let probe: Vec<(String, i64)> = sqlx::query_as(SERVICE_IDENTITY_PROBE)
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
        return Ok(ServiceIdentityPage {
            identities: Vec::new(),
            more: false,
        });
    }
    let ids: Vec<&str> = probe[..taken].iter().map(|(id, _)| id.as_str()).collect();
    let identities = sqlx::query_as(SERVICE_IDENTITY_ROWS)
        .bind(&ids)
        .bind(tenant_id)
        .fetch_all(&mut *connection)
        .await?;
    Ok(ServiceIdentityPage {
        identities,
        more: taken < probe.len(),
    })
}

/// The condition that the binding row named `$binding` (a table name or an
/// alias) has the rows it depends on besides its tenant: its trust source
/// (the same tenant and ID) and its workload principal (the same tenant and
/// ID, kind `workload`), each read, not inferred from the binding's
/// composite foreign keys, so that a binding written past them (a
/// replica-mode session, a restore) is not there for the admin API. The
/// one text of the single read's check
/// ([`check_tenant_child`](super::check_tenant_child) for
/// [`TenantChild::Binding`](super::TenantChild::Binding)) and of
/// [`list_principal_binding_page`]'s statements, so a binding the read
/// answers 404 is never listed, nor the other way round.
macro_rules! has_binding_parents {
    ($binding:literal) => {
        concat!(
            " AND EXISTS (SELECT 1 FROM trust_source AS s WHERE s.tenant_id = ",
            $binding,
            ".tenant_id AND s.id = ",
            $binding,
            ".trust_source_id) AND EXISTS (SELECT 1 FROM principal AS p WHERE p.tenant_id = ",
            $binding,
            ".tenant_id AND p.id = ",
            $binding,
            ".workload_principal_id AND p.kind = 'workload')"
        )
    };
}
pub(super) use has_binding_parents;

/// The principal bindings of one tenant [`list_principal_binding_page`]
/// fetched, by ID, and whether one follows the last of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PrincipalBindingPage {
    pub(crate) bindings: Vec<PrincipalBinding>,
    /// A further binding of the tenant, with its trust source and its
    /// workload principal, exists after the last one fetched: the fetch was
    /// cut by its budget, or it is full and one follows. Never set on an
    /// empty fetch.
    pub(crate) more: bool,
}

/// The probe of [`list_principal_binding_page`]: the bindings of the tenant
/// `$1` that have their trust source and their workload principal
/// ([`has_binding_parents!`]), after the ID `$2` (`NULL`: from the first),
/// at most `$3`, by ID byte-wise, each row only its ID and its size: the
/// length in bytes of the row as PostgreSQL writes it as a JSON object
/// (`row_to_json` of every column of [`PrincipalBinding`], so the members
/// of the admin API's binding object, by the same names), plus the length
/// of its ID as a JSON string, as the resource server probe measures a
/// resource server. An estimate: it only bounds what is fetched (a
/// binding's `claim_match_policy` has no bound of its own in the database,
/// only the write's 64 KiB body bounds it). No row's `jsonb` reaches the
/// caller.
const BINDING_PROBE: &str = concat!(
    "SELECT s.id, (octet_length(row_to_json(s)::text) + octet_length(to_json(s.id)::text))::bigint \
     FROM (SELECT ",
    binding_columns!(),
    " FROM principal_binding WHERE tenant_id = $1",
    has_binding_parents!("principal_binding"),
    " AND ($2::text IS NULL OR id > $2 COLLATE \"C\") \
     ORDER BY id COLLATE \"C\" LIMIT $3) AS s ORDER BY s.id COLLATE \"C\""
);

/// The rows of [`list_principal_binding_page`]: every column of the
/// bindings of the tenant `$2` whose IDs are in `$1` and that have their
/// trust source and their workload principal, by ID byte-wise, read as
/// [`get_principal_binding`] reads one.
const BINDING_ROWS: &str = concat!(
    "SELECT ",
    binding_columns!(),
    " FROM principal_binding WHERE id = ANY($1) AND tenant_id = $2",
    has_binding_parents!("principal_binding"),
    " ORDER BY id COLLATE \"C\""
);

/// The leading principal bindings of the tenant `tenant_id` by ID
/// byte-wise that a page of the admin API may hold, each with its trust
/// source and its workload principal ([`has_binding_parents!`]: one
/// written past its foreign keys is not listed): at most `page.limit()`,
/// and while the running sum of their sizes as [`BINDING_PROBE`] estimates
/// them stays at most `fetch_budget`, but always the first, whatever its
/// size, as the admin API's other pages read theirs.
/// [`PrincipalBindingPage::more`] says whether one follows the last one
/// fetched. A tenant with none, or one that does not exist, is an empty
/// page: the caller checks the tenant. A stored `claim_match_policy` is an
/// object of strings (the `0004` check), so every row decodes.
///
/// Two statements on `connection`, which the caller runs in one
/// `REPEATABLE READ` transaction to read one snapshot (the admin API's
/// binding list does). Takes no lock and writes nothing.
pub(crate) async fn list_principal_binding_page(
    connection: &mut PgConnection,
    tenant_id: &str,
    page: Page<'_>,
    fetch_budget: i64,
) -> Result<PrincipalBindingPage, RegistryError> {
    let probe: Vec<(String, i64)> = sqlx::query_as(BINDING_PROBE)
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
        return Ok(PrincipalBindingPage {
            bindings: Vec::new(),
            more: false,
        });
    }
    let ids: Vec<&str> = probe[..taken].iter().map(|(id, _)| id.as_str()).collect();
    let bindings = sqlx::query_as(BINDING_ROWS)
        .bind(&ids)
        .bind(tenant_id)
        .fetch_all(&mut *connection)
        .await?;
    Ok(PrincipalBindingPage {
        bindings,
        more: taken < probe.len(),
    })
}

/// Replaces the mutable columns of a service identity of `tenant_id` at
/// `expected_revision` and advances its revision by one. Its audiences are
/// unchanged.
pub(crate) async fn update_service_identity<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    id: &str,
    expected_revision: i64,
    changes: &ServiceIdentityChanges,
) -> Result<ServiceIdentity, RegistryError> {
    let row = sqlx::query(tenant_compare_and_set!(
        "service_identity",
        "name = $4, max_scopes = $5, max_resource_constraints = $6, status = $7",
        service_columns!()
    ))
    .bind(id)
    .bind(expected_revision)
    .bind(tenant_id)
    .bind(&changes.name)
    .bind(Json(&changes.max_scopes))
    .bind(Json(&changes.max_resource_constraints))
    .bind(changes.status.as_str())
    .fetch_one(executor)
    .await?;
    updated(&row)
}

/// Adds `resource_server_id` to the audiences of the service identity of
/// `tenant_id` at `expected_revision` and advances its revision by one,
/// returning the new revision. The audience must be assigned to the tenant:
/// otherwise [`RegistryError::Invariant`] with
/// `service_identity_resource_server_assignment_fkey`. Since `0010` the
/// assignment must also be enabled: otherwise [`RegistryError::Invariant`]
/// with [`InvariantKind::AssignmentActive`] and
/// `service_identity_resource_server_assignment_active`. One already listed
/// is [`RegistryError::AlreadyExists`] with
/// `service_identity_resource_server_pkey`, also when its assignment has
/// been disabled since (the guard runs after the unique check). No error
/// changes the revision.
/// The statement locks the identity row, then the guard locks the
/// assignment `FOR SHARE`; a caller that audits the write appends its event
/// after this call (migrations README, "What 0010 adds").
///
/// [`InvariantKind::AssignmentActive`]: super::InvariantKind::AssignmentActive
pub(crate) async fn add_service_identity_resource_server<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    service_id: &str,
    expected_revision: i64,
    resource_server_id: &str,
) -> Result<i64, RegistryError> {
    change_list(
        executor,
        list_add!(
            "service_identity",
            "service_identity_resource_server",
            "service_id",
            "resource_server_id",
            ""
        ),
        tenant_id,
        service_id,
        expected_revision,
        resource_server_id,
    )
    .await
}

/// Removes `resource_server_id` from the audiences of the service identity
/// of `tenant_id` at `expected_revision` and advances its revision by one,
/// returning the new revision. An audience not listed is
/// [`RegistryError::NotFound`] and changes nothing.
pub(crate) async fn remove_service_identity_resource_server<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    service_id: &str,
    expected_revision: i64,
    resource_server_id: &str,
) -> Result<i64, RegistryError> {
    change_list(
        executor,
        list_remove!(
            "service_identity",
            "service_identity_resource_server",
            "service_id",
            "resource_server_id"
        ),
        tenant_id,
        service_id,
        expected_revision,
        resource_server_id,
    )
    .await
}

/// Creates a grant at revision 1 with its initial bindings and audiences,
/// in one statement, so a grant created with at least one binding passes
/// the commit-time binding check on any executor. With no binding, the
/// call fails with [`RegistryError::Guard`] on an executor that commits at
/// once; inside a caller transaction the commit fails the same way unless
/// [`add_service_grant_binding`] runs first. Each binding must be a
/// same-tenant binding of the grant's actor
/// (`service_grant_binding_binding_id_fkey`), and each audience assigned to
/// the tenant (`service_grant_resource_server_assignment_fkey`) by an
/// enabled assignment: since `0010` one that is disabled is
/// [`RegistryError::Invariant`] with [`InvariantKind::AssignmentActive`] and
/// `service_grant_resource_server_assignment_active`. A disabled resource
/// server behind an enabled assignment is accepted as a dormant reference
/// (the live check denies it, IR-081).
///
/// An impersonation grant must be created with all its bindings and
/// audiences in this call. Since `0009` it never changes afterwards:
/// [`add_service_grant_binding`] and the other list-set changes first
/// advance the grant's revision with an `UPDATE`, which the guard refuses,
/// so they fail with [`RegistryError::Guard`] even inside the creating
/// transaction.
///
/// [`InvariantKind::AssignmentActive`]: super::InvariantKind::AssignmentActive
pub(crate) async fn create_service_grant<'e>(
    executor: impl PgExecutor<'e>,
    new: &NewServiceGrant,
) -> Result<ServiceGrant, RegistryError> {
    let valid_until = optional_since_epoch(new.valid_until)?;
    Ok(sqlx::query_as(concat!(
        "WITH created AS (INSERT INTO service_grant \
         (id, tenant_id, name, actor_principal_id, target_service_id, mode, scopes, \
         default_scopes, resource_constraints, max_ttl, valid_until, status, activation_state) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, timestamptz 'epoch' + $11::interval, \
         $12, $13) RETURNING ",
        grant_base_columns!(),
        "), bound AS (INSERT INTO service_grant_binding \
         (grant_id, binding_id, tenant_id, actor_principal_id) \
         SELECT created.id, u.item, created.tenant_id, created.actor_principal_id \
         FROM created, unnest($14::text[]) AS u(item) RETURNING binding_id), \
         audiences AS (INSERT INTO service_grant_resource_server \
         (grant_id, tenant_id, resource_server_id) \
         SELECT created.id, created.tenant_id, u.item FROM created, unnest($15::text[]) AS u(item) \
         RETURNING resource_server_id) \
         SELECT created.*, \
         ARRAY(SELECT binding_id FROM bound ORDER BY binding_id COLLATE \"C\") \
         AS allowed_binding_ids, \
         ARRAY(SELECT resource_server_id FROM audiences ORDER BY resource_server_id COLLATE \"C\") \
         AS resource_server_ids FROM created"
    ))
    .bind(&new.id)
    .bind(&new.tenant_id)
    .bind(&new.name)
    .bind(&new.actor_principal_id)
    .bind(&new.target_service_id)
    .bind(new.mode.as_str())
    .bind(Json(&new.scopes))
    .bind(new.default_scopes.as_ref().map(Json))
    .bind(Json(&new.resource_constraints))
    .bind(new.max_ttl)
    .bind(valid_until)
    .bind(new.status.as_str())
    .bind(new.activation_state.as_str())
    .bind(&new.allowed_binding_ids)
    .bind(&new.resource_server_ids)
    .fetch_one(executor)
    .await?)
}

/// Reads a grant of `tenant_id`, with its bindings and audiences, by ID.
pub async fn get_service_grant<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    id: &str,
) -> Result<ServiceGrant, RegistryError> {
    sqlx::query_as(concat!(
        "SELECT ",
        grant_columns!(),
        " FROM service_grant WHERE tenant_id = $1 AND id = $2"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(executor)
    .await?
    .ok_or(RegistryError::NotFound)
}

/// Reads a grant of `tenant_id` as [`get_service_grant`] does, but its
/// `resource_constraints` rendered from its text ([`Rendered`]), so a
/// stored value that cannot be rendered fails no read: the re-read of a
/// grant's list-set change and of its short disable. The runtime selection
/// reads the grant strictly, as [`get_service_grant`] does.
pub async fn get_service_grant_rendered<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    id: &str,
) -> Result<Rendered<ServiceGrant>, RegistryError> {
    sqlx::query_as(concat!(
        "SELECT ",
        grant_columns!(
            "'{}'::jsonb AS resource_constraints, \
             resource_constraints::text AS resource_constraints_text"
        ),
        " FROM service_grant WHERE tenant_id = $1 AND id = $2"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(executor)
    .await?
    .ok_or(RegistryError::NotFound)
}

/// Lists the grants of `tenant_id`, with their bindings and audiences, by
/// ID.
pub async fn list_service_grants<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    page: Page<'_>,
) -> Result<Vec<ServiceGrant>, RegistryError> {
    Ok(
        sqlx::query_as(tenant_list_page!("service_grant", grant_columns!()))
            .bind(tenant_id)
            .bind(page.after_id())
            .bind(i64::from(page.limit()))
            .fetch_all(executor)
            .await?,
    )
}

/// The condition that the grant row named `$grant` (a table name or an
/// alias) has the rows it depends on besides its tenant: its actor (the
/// same tenant and ID, kind `workload`) and, when it names one, its target
/// service identity (the same tenant and ID) with that identity's service
/// principal (the same tenant and ID, kind `service`, as the service
/// identity's own check asks), each read, not inferred from the grant's
/// foreign keys, so that a grant written past them (a replica-mode session,
/// a restore) is not there for the admin API. The one text of the single
/// read's check ([`check_tenant_child`](super::check_tenant_child) for
/// [`TenantChild::Grant`](super::TenantChild::Grant)) and of
/// [`list_service_grant_page`]'s statements, so a grant the read answers
/// 404 is never listed, nor the other way round.
macro_rules! has_grant_parents {
    ($grant:literal) => {
        concat!(
            " AND EXISTS (SELECT 1 FROM principal AS p WHERE p.tenant_id = ",
            $grant,
            ".tenant_id AND p.id = ",
            $grant,
            ".actor_principal_id AND p.kind = 'workload') AND (",
            $grant,
            ".target_service_id IS NULL OR EXISTS (SELECT 1 FROM service_identity AS i \
             JOIN principal AS q ON q.tenant_id = i.tenant_id AND q.id = i.id \
             AND q.kind = 'service' WHERE i.tenant_id = ",
            $grant,
            ".tenant_id AND i.id = ",
            $grant,
            ".target_service_id))"
        )
    };
}
pub(super) use has_grant_parents;

/// The service grants of one tenant [`list_service_grant_page`] fetched, by
/// ID, each with its bindings and audiences and its `resource_constraints`
/// rendered ([`Rendered`]), and whether one follows the last of them.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct ServiceGrantPage {
    pub(crate) grants: Vec<Rendered<ServiceGrant>>,
    /// A further grant of the tenant, with its actor and its target
    /// ([`has_grant_parents!`]), exists after the last one fetched: the
    /// fetch was cut by its budget, or it is full and one follows. Never set
    /// on an empty fetch.
    pub(crate) more: bool,
}

/// The probe of [`list_service_grant_page`]: the grants of the tenant `$1`
/// that have their actor and their target ([`has_grant_parents!`]), after
/// the ID `$2` (`NULL`: from the first), at most `$3`, by ID byte-wise, each
/// row only its ID and its size: the length in bytes of the row as
/// PostgreSQL writes it as a JSON object (`row_to_json` of every column of
/// [`ServiceGrant`], its bindings and audiences included and `valid_until`
/// as integer microseconds, so the members of the admin API's grant object,
/// by the same names), plus the length of its ID as a JSON string, as the
/// resource server probe measures a resource server. An estimate: it only
/// bounds what is fetched. No row's `jsonb` reaches the caller.
const GRANT_PROBE: &str = concat!(
    "SELECT s.id, (octet_length(row_to_json(s)::text) + octet_length(to_json(s.id)::text))::bigint \
     FROM (SELECT ",
    grant_columns!(),
    " FROM service_grant WHERE tenant_id = $1",
    has_grant_parents!("service_grant"),
    " AND ($2::text IS NULL OR id > $2 COLLATE \"C\") \
     ORDER BY id COLLATE \"C\" LIMIT $3) AS s ORDER BY s.id COLLATE \"C\""
);

/// The rows of [`list_service_grant_page`]: every column of the grants of
/// the tenant `$2` whose IDs are in `$1` and that have their actor and their
/// target, by ID byte-wise, each with its bindings and audiences,
/// `resource_constraints` as its text ([`Rendered`], as
/// [`get_service_grant_rendered`] reads one).
const GRANT_ROWS: &str = concat!(
    "SELECT ",
    grant_columns!(
        "'{}'::jsonb AS resource_constraints, \
         resource_constraints::text AS resource_constraints_text"
    ),
    " FROM service_grant WHERE id = ANY($1) AND tenant_id = $2",
    has_grant_parents!("service_grant"),
    " ORDER BY id COLLATE \"C\""
);

/// The leading service grants of the tenant `tenant_id` by ID byte-wise
/// that a page of the admin API may hold, each with its actor and its target
/// ([`has_grant_parents!`]: one written past its foreign keys is not
/// listed), each row whole with its bindings and audiences, its
/// `resource_constraints` rendered ([`Rendered`], so a stored value that
/// cannot be rendered fails no page): at most `page.limit()`, and while the
/// running sum of their sizes as [`GRANT_PROBE`] estimates them stays at
/// most `fetch_budget`, but always the first, whatever its size, as the
/// admin API's other pages read theirs. [`ServiceGrantPage::more`] says
/// whether one follows the last one fetched. A tenant with none, or one that
/// does not exist, is an empty page: the caller checks the tenant. A member
/// other than `resource_constraints` that does not decode (a `valid_until`
/// out of the service's range, scopes written past the domain) fails the
/// page, as it fails the single read.
///
/// Two statements on `connection`, which the caller runs in one
/// `REPEATABLE READ` transaction to read one snapshot (the admin API's
/// grant list does). Takes no lock and writes nothing.
pub(crate) async fn list_service_grant_page(
    connection: &mut PgConnection,
    tenant_id: &str,
    page: Page<'_>,
    fetch_budget: i64,
) -> Result<ServiceGrantPage, RegistryError> {
    let probe: Vec<(String, i64)> = sqlx::query_as(GRANT_PROBE)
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
        return Ok(ServiceGrantPage {
            grants: Vec::new(),
            more: false,
        });
    }
    let ids: Vec<&str> = probe[..taken].iter().map(|(id, _)| id.as_str()).collect();
    let grants = sqlx::query_as(GRANT_ROWS)
        .bind(&ids)
        .bind(tenant_id)
        .fetch_all(&mut *connection)
        .await?;
    Ok(ServiceGrantPage {
        grants,
        more: taken < probe.len(),
    })
}

/// Replaces the mutable columns of a grant of `tenant_id` at
/// `expected_revision` and advances its revision by one. Its actor, target,
/// mode, bindings and audiences are unchanged.
pub(crate) async fn update_service_grant<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    id: &str,
    expected_revision: i64,
    changes: &ServiceGrantChanges,
) -> Result<ServiceGrant, RegistryError> {
    let valid_until = optional_since_epoch(changes.valid_until)?;
    let row = sqlx::query(tenant_compare_and_set!(
        "service_grant",
        "name = $4, scopes = $5, default_scopes = $6, resource_constraints = $7, max_ttl = $8, \
         valid_until = timestamptz 'epoch' + $9::interval, status = $10, activation_state = $11",
        grant_columns!()
    ))
    .bind(id)
    .bind(expected_revision)
    .bind(tenant_id)
    .bind(&changes.name)
    .bind(Json(&changes.scopes))
    .bind(changes.default_scopes.as_ref().map(Json))
    .bind(Json(&changes.resource_constraints))
    .bind(changes.max_ttl)
    .bind(valid_until)
    .bind(changes.status.as_str())
    .bind(changes.activation_state.as_str())
    .fetch_one(executor)
    .await?;
    updated(&row)
}

/// `object` as a `jsonb` column gives it back, decoded as the rows' `jsonb`
/// members are: PostgreSQL prints a number in full, so a `1e18` written as
/// a float is read as the integer of 19 digits, and renders longer than it
/// was submitted. It reads no table.
pub(crate) async fn read_back_jsonb<'e>(
    executor: impl PgExecutor<'e>,
    object: &JsonObject,
) -> Result<JsonObject, RegistryError> {
    let Json(read) = sqlx::query_scalar::<_, Json<JsonObject>>("SELECT $1::jsonb")
        .bind(Json(object))
        .fetch_one(executor)
        .await?;
    Ok(read)
}

/// Hard-deletes the grant of `tenant_id` at `expected_revision` with its
/// binding and audience rows, in one statement, so the delete is whole or
/// nothing on any executor (ADR-008 item 3; migrations README: "hard-delete
/// a binding or grant only under ADR-008 item 3, deleting a grant's list
/// rows first"). The grant row is locked `FOR UPDATE` at the expected
/// revision before its list rows are deleted, as a list-set change locks
/// it first. A grant of another tenant, or none, is
/// [`RegistryError::NotFound`]; another revision is
/// [`RegistryError::StaleRevision`]. The `0006` guard refuses an enabled
/// grant and every impersonation grant with `SK001`
/// ([`RegistryError::Guard`]), and nothing is deleted. Besides its own list
/// rows, only a `0017` policy snapshot references a grant (inferred: no
/// approval or audit-required record names a grant in M1a): a grant that
/// has issued is disable-only, and its delete is
/// [`RegistryError::Invariant`] with `policy_revision_grant_id_fkey`, the
/// list rows kept too.
pub(crate) async fn delete_service_grant<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    id: &str,
    expected_revision: i64,
) -> Result<(), RegistryError> {
    let row = sqlx::query(
        "WITH target AS (SELECT id FROM service_grant \
         WHERE id = $1 AND tenant_id = $3 AND revision = $2 FOR UPDATE), \
         bindings AS (DELETE FROM service_grant_binding \
         WHERE grant_id IN (SELECT id FROM target) RETURNING grant_id), \
         audiences AS (DELETE FROM service_grant_resource_server \
         WHERE grant_id IN (SELECT id FROM target) RETURNING grant_id), \
         deleted AS (DELETE FROM service_grant WHERE id IN (SELECT id FROM target) \
         RETURNING revision) \
         SELECT (SELECT revision FROM deleted) AS revision, \
         (SELECT revision FROM service_grant WHERE id = $1 AND tenant_id = $3) \
         AS current_revision, true AS listed",
    )
    .bind(id)
    .bind(expected_revision)
    .bind(tenant_id)
    .fetch_one(executor)
    .await?;
    list_change(&row, expected_revision).map(|_| ())
}

/// Adds `binding_id` to the allowed bindings of the grant of `tenant_id` at
/// `expected_revision` and advances its revision by one, returning the new
/// revision. The binding must be a same-tenant binding of the grant's
/// actor: otherwise [`RegistryError::Invariant`] with
/// `service_grant_binding_binding_id_fkey`. One already listed is
/// [`RegistryError::AlreadyExists`] with `service_grant_binding_pkey`.
/// Neither error changes the revision. On an impersonation grant the
/// change is [`RegistryError::Guard`] (`0009`).
///
/// Unauthorized and unaudited: its one caller in the crate is
/// `crate::admin::workload::apply_grant_binding_add`, the list statement of
/// the audited [`crate::admin::add_service_grant_binding`] applied at once
/// and of the approve of a `service_grant_binding_add`.
pub(crate) async fn add_service_grant_binding<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    grant_id: &str,
    expected_revision: i64,
    binding_id: &str,
) -> Result<i64, RegistryError> {
    change_list(
        executor,
        list_add!(
            "service_grant",
            "service_grant_binding",
            "grant_id",
            "binding_id",
            ", actor_principal_id"
        ),
        tenant_id,
        grant_id,
        expected_revision,
        binding_id,
    )
    .await
}

/// Removes `binding_id` from the allowed bindings of the grant of
/// `tenant_id` at `expected_revision` and advances its revision by one,
/// returning the new revision. A binding not listed is
/// [`RegistryError::NotFound`] and changes nothing.
///
/// Removing the grant's last binding fails at commit with `SK001`
/// ([`RegistryError::Guard`]): at once on an executor that commits at once,
/// at the caller's commit inside a transaction, unless a binding is added
/// before it.
///
/// Unauthorized and unaudited: its one caller in the crate is the audited
/// [`crate::admin::remove_service_grant_binding`].
pub(crate) async fn remove_service_grant_binding<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    grant_id: &str,
    expected_revision: i64,
    binding_id: &str,
) -> Result<i64, RegistryError> {
    change_list(
        executor,
        list_remove!(
            "service_grant",
            "service_grant_binding",
            "grant_id",
            "binding_id"
        ),
        tenant_id,
        grant_id,
        expected_revision,
        binding_id,
    )
    .await
}

/// Adds `resource_server_id` to the audiences of the grant of `tenant_id`
/// at `expected_revision` and advances its revision by one, returning the
/// new revision. The audience must be assigned to the tenant: otherwise
/// [`RegistryError::Invariant`] with
/// `service_grant_resource_server_assignment_fkey`. Since `0010` the
/// assignment must also be enabled: otherwise [`RegistryError::Invariant`]
/// with [`InvariantKind::AssignmentActive`] and
/// `service_grant_resource_server_assignment_active`. One already listed is
/// [`RegistryError::AlreadyExists`] with `service_grant_resource_server_pkey`,
/// also when its assignment has been disabled since. The lock order is that of [`add_service_identity_resource_server`]: the
/// grant row, then the assignment `FOR SHARE`, then the caller's audit
/// event.
///
/// Unauthorized and unaudited: its one caller in the crate is
/// `crate::admin::workload::apply_grant_audience_add`, the list statement
/// of the audited [`crate::admin::add_service_grant_resource_server`]
/// applied at once and of the approve of a `service_grant_audience_add`.
///
/// [`InvariantKind::AssignmentActive`]: super::InvariantKind::AssignmentActive
pub(crate) async fn add_service_grant_resource_server<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    grant_id: &str,
    expected_revision: i64,
    resource_server_id: &str,
) -> Result<i64, RegistryError> {
    change_list(
        executor,
        list_add!(
            "service_grant",
            "service_grant_resource_server",
            "grant_id",
            "resource_server_id",
            ""
        ),
        tenant_id,
        grant_id,
        expected_revision,
        resource_server_id,
    )
    .await
}

/// Removes `resource_server_id` from the audiences of the grant of
/// `tenant_id` at `expected_revision` and advances its revision by one,
/// returning the new revision. An audience not listed is
/// [`RegistryError::NotFound`] and changes nothing.
///
/// Unauthorized and unaudited: its one caller in the crate is the audited
/// [`crate::admin::remove_service_grant_resource_server`].
pub(crate) async fn remove_service_grant_resource_server<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    grant_id: &str,
    expected_revision: i64,
    resource_server_id: &str,
) -> Result<i64, RegistryError> {
    change_list(
        executor,
        list_remove!(
            "service_grant",
            "service_grant_resource_server",
            "grant_id",
            "resource_server_id"
        ),
        tenant_id,
        grant_id,
        expected_revision,
        resource_server_id,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::{
        BINDING_PROBE, BINDING_ROWS, GRANT_PROBE, GRANT_ROWS, SERVICE_IDENTITY_PROBE,
        SERVICE_IDENTITY_ROWS,
    };
    use crate::persistence::registry::micros;

    /// The grant probe measures each row as the resource server probe does,
    /// over every column of `ServiceGrant`, its bindings and audiences
    /// included, of the grants of the one tenant `$1` with their actor and
    /// their target after the cursor `$2` byte-wise, at most `$3`; the rows
    /// statement reads the probed IDs of that tenant, with the same
    /// condition, in the same order, `resource_constraints` as text.
    #[test]
    fn the_grant_page_statements_measure_then_read_the_probed_rows() {
        assert!(
            GRANT_PROBE.starts_with(
                "SELECT s.id, (octet_length(row_to_json(s)::text) \
                 + octet_length(to_json(s.id)::text))::bigint FROM (SELECT "
            ),
            "{GRANT_PROBE}"
        );
        assert!(
            GRANT_PROBE.contains(concat!(
                "(SELECT ",
                grant_columns!(),
                " FROM service_grant WHERE tenant_id = $1",
                has_grant_parents!("service_grant"),
                " AND ($2::text IS NULL OR id > $2 COLLATE \"C\") \
                 ORDER BY id COLLATE \"C\" LIMIT $3) AS s ORDER BY s.id COLLATE \"C\""
            )),
            "{GRANT_PROBE}"
        );
        assert!(GRANT_PROBE.contains(" AS resource_server_ids FROM "));
        assert!(GRANT_ROWS.contains("resource_constraints::text AS resource_constraints_text"));
        assert!(GRANT_ROWS.ends_with(concat!(
            " FROM service_grant WHERE id = ANY($1) AND tenant_id = $2",
            has_grant_parents!("service_grant"),
            " ORDER BY id COLLATE \"C\""
        )));
        // The condition reads the actor and, when named, the target with its
        // service principal.
        assert_eq!(
            has_grant_parents!("c"),
            " AND EXISTS (SELECT 1 FROM principal AS p WHERE p.tenant_id = c.tenant_id \
             AND p.id = c.actor_principal_id AND p.kind = 'workload') \
             AND (c.target_service_id IS NULL OR EXISTS (SELECT 1 FROM service_identity AS i \
             JOIN principal AS q ON q.tenant_id = i.tenant_id AND q.id = i.id \
             AND q.kind = 'service' WHERE i.tenant_id = c.tenant_id \
             AND i.id = c.target_service_id))"
        );
    }

    /// The binding probe measures each row as the resource server probe
    /// does, over every column of `PrincipalBinding`, of the bindings of the
    /// one tenant `$1` with their trust source and workload principal after
    /// the cursor `$2` byte-wise, at most `$3`; the rows statement reads the
    /// probed IDs of that tenant, with the same condition, every column as
    /// `get_principal_binding` reads one, in the same order.
    #[test]
    fn the_binding_page_statements_measure_then_read_the_probed_rows() {
        assert!(
            BINDING_PROBE.starts_with(
                "SELECT s.id, (octet_length(row_to_json(s)::text) \
                 + octet_length(to_json(s.id)::text))::bigint FROM (SELECT "
            ),
            "{BINDING_PROBE}"
        );
        assert!(
            BINDING_PROBE.contains(concat!(
                "(SELECT ",
                binding_columns!(),
                " FROM principal_binding WHERE tenant_id = $1",
                has_binding_parents!("principal_binding"),
                " AND ($2::text IS NULL OR id > $2 COLLATE \"C\") \
                 ORDER BY id COLLATE \"C\" LIMIT $3) AS s ORDER BY s.id COLLATE \"C\""
            )),
            "{BINDING_PROBE}"
        );
        assert_eq!(
            BINDING_ROWS,
            concat!(
                "SELECT ",
                binding_columns!(),
                " FROM principal_binding WHERE id = ANY($1) AND tenant_id = $2",
                has_binding_parents!("principal_binding"),
                " ORDER BY id COLLATE \"C\""
            )
        );
        // The condition reads both parents of the named row.
        assert_eq!(
            has_binding_parents!("c"),
            " AND EXISTS (SELECT 1 FROM trust_source AS s WHERE s.tenant_id = c.tenant_id \
             AND s.id = c.trust_source_id) AND EXISTS (SELECT 1 FROM principal AS p \
             WHERE p.tenant_id = c.tenant_id AND p.id = c.workload_principal_id \
             AND p.kind = 'workload')"
        );
    }

    /// The service identity probe measures each row as the resource server
    /// probe does, over every column of `ServiceIdentity`, its audiences
    /// included, of the one tenant `$1` after the cursor `$2` byte-wise, at
    /// most `$3`; the rows statement reads the probed IDs of that tenant in
    /// the same order, `max_resource_constraints` as text.
    #[test]
    fn the_service_identity_page_statements_measure_then_read_the_probed_rows() {
        assert!(
            SERVICE_IDENTITY_PROBE.starts_with(
                "SELECT s.id, (octet_length(row_to_json(s)::text) \
                 + octet_length(to_json(s.id)::text))::bigint FROM (SELECT "
            ),
            "{SERVICE_IDENTITY_PROBE}"
        );
        assert!(
            SERVICE_IDENTITY_PROBE.contains(concat!(
                "(SELECT ",
                service_columns!(),
                " FROM service_identity WHERE tenant_id = $1",
                has_service_principal!(),
                " AND ($2::text IS NULL OR id > $2 COLLATE \"C\") \
                 ORDER BY id COLLATE \"C\" LIMIT $3) AS s ORDER BY s.id COLLATE \"C\""
            )),
            "{SERVICE_IDENTITY_PROBE}"
        );
        assert!(SERVICE_IDENTITY_PROBE.contains(" AS resource_server_ids FROM "));
        assert!(
            SERVICE_IDENTITY_ROWS
                .contains("max_resource_constraints::text AS max_resource_constraints_text")
        );
        assert!(SERVICE_IDENTITY_ROWS.ends_with(concat!(
            " FROM service_identity WHERE id = ANY($1) AND tenant_id = $2",
            has_service_principal!(),
            " ORDER BY id COLLATE \"C\""
        )));
    }

    #[test]
    fn list_add_bumps_the_owner_revision_and_copies_its_columns() {
        assert_eq!(
            list_add!(
                "service_grant",
                "service_grant_binding",
                "grant_id",
                "binding_id",
                ", actor_principal_id"
            ),
            "WITH bumped AS (UPDATE service_grant SET revision = revision + 1 \
             WHERE id = $1 AND tenant_id = $3 AND revision = $2 \
             RETURNING id, tenant_id, actor_principal_id, revision), \
             added AS (INSERT INTO service_grant_binding \
             (grant_id, tenant_id, actor_principal_id, binding_id) \
             SELECT id, tenant_id, actor_principal_id, $4 FROM bumped) \
             SELECT (SELECT revision FROM bumped) AS revision, \
             (SELECT revision FROM service_grant WHERE id = $1 AND tenant_id = $3) \
             AS current_revision, true AS listed"
        );
    }

    #[test]
    fn list_remove_deletes_only_after_the_owner_revision_moved() {
        assert_eq!(
            list_remove!(
                "service_identity",
                "service_identity_resource_server",
                "service_id",
                "resource_server_id"
            ),
            "WITH bumped AS (UPDATE service_identity SET revision = revision + 1 \
             WHERE id = $1 AND tenant_id = $3 AND revision = $2 \
             AND EXISTS (SELECT FROM service_identity_resource_server \
             WHERE service_id = $1 AND resource_server_id = $4) RETURNING id, revision), \
             removed AS (DELETE FROM service_identity_resource_server \
             WHERE service_id IN (SELECT id FROM bumped) AND resource_server_id = $4) \
             SELECT (SELECT revision FROM bumped) AS revision, \
             (SELECT revision FROM service_identity WHERE id = $1 AND tenant_id = $3) \
             AS current_revision, EXISTS (SELECT FROM service_identity_resource_server \
             WHERE service_id = $1 AND resource_server_id = $4) AS listed"
        );
    }
}
