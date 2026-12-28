//! Resource servers, audience tenant assignments, checkers with their
//! tenant rows, and resource actions (`0003`).

use sqlx::{PgConnection, PgExecutor, types::Json};

use super::trust::within;
use super::{
    AudienceTenantAssignment, AudienceTenantAssignmentChanges, NewAudienceTenantAssignment,
    NewResourceAction, NewResourceServer, NewResourceServerChecker, Page, RegistryError, Rendered,
    ResourceAction, ResourceActionChanges, ResourceServer, ResourceServerChanges,
    ResourceServerChecker, ResourceServerCheckerChanges, compare_and_set, list_change, list_page,
    updated,
};

/// The free-form `constraint_versions` of a resource server or assignment
/// read as text for a [`Rendered`] row: a placeholder `[]` in the column the
/// row type decodes, and the stored value as text beside it.
macro_rules! constraint_versions_text {
    () => {
        "'[]'::jsonb AS constraint_versions, constraint_versions::text AS constraint_versions_text"
    };
}

/// The columns of a [`ResourceServer`]; with an argument, the select
/// expression in place of `constraint_versions` (for a [`Rendered`] row,
/// [`constraint_versions_text!`]), so the two lists cannot drift.
macro_rules! resource_server_columns {
    () => {
        resource_server_columns!("constraint_versions")
    };
    ($constraint_versions:expr) => {
        concat!(
            "id, audience, name, allowed_profiles, scopes, ",
            $constraint_versions,
            ", status, revision"
        )
    };
}

/// The columns of an [`AudienceTenantAssignment`]; with an argument, as
/// [`resource_server_columns!`].
macro_rules! assignment_columns {
    () => {
        assignment_columns!("constraint_versions")
    };
    ($constraint_versions:expr) => {
        concat!(
            "id, resource_server_id, tenant_id, allowed_profiles, allowed_scopes, ",
            $constraint_versions,
            ", status, revision"
        )
    };
}

/// `allowed_tenant_ids` is derived from the checker's tenant rows. The
/// subquery names the table, not an alias, so the same list serves
/// `SELECT … FROM resource_server_checker` and `RETURNING`.
macro_rules! checker_columns {
    () => {
        "id, resource_server_id, public_mtls_identity, key_algorithm, status, revision, \
         ARRAY(SELECT t.tenant_id FROM resource_server_checker_tenant t \
         WHERE t.checker_id = resource_server_checker.id \
         ORDER BY t.tenant_id COLLATE \"C\") AS allowed_tenant_ids"
    };
}

macro_rules! action_columns {
    () => {
        "id, resource_server_id, action_name, required_scopes, accepted_profiles, \
         required_resource_dimensions, live_check_required, stream_capable, \
         max_stream_duration_seconds, max_session_lease_seconds, status, revision"
    };
}

/// Creates a resource server at revision 1.
pub(crate) async fn create_resource_server<'e>(
    executor: impl PgExecutor<'e>,
    new: &NewResourceServer,
) -> Result<ResourceServer, RegistryError> {
    Ok(sqlx::query_as(concat!(
        "INSERT INTO resource_server \
         (id, audience, name, allowed_profiles, scopes, constraint_versions, status) \
         VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING ",
        resource_server_columns!()
    ))
    .bind(&new.id)
    .bind(&new.audience)
    .bind(&new.name)
    .bind(Json(&new.allowed_profiles))
    .bind(Json(&new.scopes))
    .bind(Json(&new.constraint_versions))
    .bind(new.status.as_str())
    .fetch_one(executor)
    .await?)
}

/// Reads a resource server by ID.
pub async fn get_resource_server<'e>(
    executor: impl PgExecutor<'e>,
    id: &str,
) -> Result<ResourceServer, RegistryError> {
    sqlx::query_as(concat!(
        "SELECT ",
        resource_server_columns!(),
        " FROM resource_server WHERE id = $1"
    ))
    .bind(id)
    .fetch_optional(executor)
    .await?
    .ok_or(RegistryError::NotFound)
}

/// The resource servers among `ids`, by ID byte-wise, in one statement:
/// `FOR SHARE` when `for_share` (the approve of a pending grant create,
/// which compares them with its plan), else without a lock (its request).
/// An ID of no resource server has no row; a repeated ID one.
pub(crate) async fn read_resource_servers<'e>(
    executor: impl PgExecutor<'e>,
    ids: &[String],
    for_share: bool,
) -> Result<Vec<ResourceServer>, RegistryError> {
    const READ: &str = concat!(
        "SELECT ",
        resource_server_columns!(),
        " FROM resource_server WHERE id = ANY($1) ORDER BY id COLLATE \"C\""
    );
    const LOCK: &str = concat!(
        "SELECT ",
        resource_server_columns!(),
        " FROM resource_server WHERE id = ANY($1) ORDER BY id COLLATE \"C\" FOR SHARE"
    );
    Ok(sqlx::query_as(if for_share { LOCK } else { READ })
        .bind(ids)
        .fetch_all(executor)
        .await?)
}

/// Checks that the resource server `id` exists ([`RegistryError::NotFound`]
/// otherwise), reading no column of its row, so neither the lists nor
/// `constraint_versions` are loaded, decoded or rendered. Takes no lock: the
/// admin API's routes under a resource server's path check it with this
/// before they read or write under it, and a resource server is never
/// deleted.
pub(crate) async fn check_resource_server<'e>(
    executor: impl PgExecutor<'e>,
    id: &str,
) -> Result<(), RegistryError> {
    let found: Option<i32> = sqlx::query_scalar("SELECT 1 FROM resource_server WHERE id = $1")
        .bind(id)
        .fetch_optional(executor)
        .await?;
    found.map(drop).ok_or(RegistryError::NotFound)
}

/// Checks that every resource server of `ids`, which name no server
/// twice, exists ([`RegistryError::NotFound`] otherwise): the batched form
/// of [`check_resource_server`], one statement that counts the matching
/// rows, whatever their status, reading no column of them, so a stored
/// `constraint_versions` that no strict reader decodes refuses nothing.
/// Takes no lock.
pub(crate) async fn check_resource_servers<'e>(
    executor: impl PgExecutor<'e>,
    ids: &[String],
) -> Result<(), RegistryError> {
    let found: i64 = sqlx::query_scalar("SELECT count(*) FROM resource_server WHERE id = ANY($1)")
        .bind(ids)
        .fetch_one(executor)
        .await?;
    if usize::try_from(found).is_ok_and(|found| found == ids.len()) {
        Ok(())
    } else {
        Err(RegistryError::NotFound)
    }
}

/// A row a resource server holds by its `resource_server_id`, as an admin
/// path names it under the resource server's path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ServerChild {
    /// An audience tenant assignment.
    Assignment,
    /// A resource action.
    Action,
    /// A checker.
    Checker,
}

impl ServerChild {
    /// The statement of [`check_server_child`]: one row of the child's table
    /// whose ID is `$1` and whose resource server is `$2`, joined with that
    /// resource server's row, no column of either.
    const fn statement(self) -> &'static str {
        match self {
            Self::Assignment => {
                "SELECT 1 FROM audience_tenant_assignment AS c \
                 JOIN resource_server AS s ON s.id = c.resource_server_id \
                 WHERE c.id = $1 AND c.resource_server_id = $2"
            }
            Self::Action => {
                "SELECT 1 FROM resource_action AS c \
                 JOIN resource_server AS s ON s.id = c.resource_server_id \
                 WHERE c.id = $1 AND c.resource_server_id = $2"
            }
            Self::Checker => {
                "SELECT 1 FROM resource_server_checker AS c \
                 JOIN resource_server AS s ON s.id = c.resource_server_id \
                 WHERE c.id = $1 AND c.resource_server_id = $2"
            }
        }
    }
}

/// Checks that the row `id` of `child`'s table exists, is of the resource
/// server `resource_server_id`, and that this resource server exists
/// ([`RegistryError::NotFound`] otherwise), reading no column of either row.
/// The server is joined, not inferred from the child's foreign key: a row
/// written past the key (a replica-mode session, a restore) names a server
/// that is not there. So it stands for [`check_resource_server`] too. Takes
/// no lock: a child's resource server is immutable (`0003`), and the writes
/// read the row again.
pub(crate) async fn check_server_child<'e>(
    executor: impl PgExecutor<'e>,
    child: ServerChild,
    resource_server_id: &str,
    id: &str,
) -> Result<(), RegistryError> {
    let found: Option<i32> = sqlx::query_scalar(child.statement())
        .bind(id)
        .bind(resource_server_id)
        .fetch_optional(executor)
        .await?;
    found.map(drop).ok_or(RegistryError::NotFound)
}

/// Reads a resource server by ID as [`get_resource_server`] does, but its
/// `constraint_versions` rendered from its text ([`Rendered`]), so a stored
/// value that cannot be rendered fails no read.
pub async fn get_resource_server_rendered<'e>(
    executor: impl PgExecutor<'e>,
    id: &str,
) -> Result<Rendered<ResourceServer>, RegistryError> {
    sqlx::query_as(concat!(
        "SELECT ",
        resource_server_columns!(constraint_versions_text!()),
        " FROM resource_server WHERE id = $1"
    ))
    .bind(id)
    .fetch_optional(executor)
    .await?
    .ok_or(RegistryError::NotFound)
}

/// Lists resource servers by ID.
pub async fn list_resource_servers<'e>(
    executor: impl PgExecutor<'e>,
    page: Page<'_>,
) -> Result<Vec<ResourceServer>, RegistryError> {
    Ok(
        sqlx::query_as(list_page!("resource_server", resource_server_columns!()))
            .bind(page.after_id())
            .bind(i64::from(page.limit()))
            .fetch_all(executor)
            .await?,
    )
}

/// The resource servers [`list_resource_server_page`] fetched, by ID, each
/// with its `constraint_versions` rendered ([`Rendered`]), and whether a
/// resource server follows the last of them.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct ResourceServerPage {
    pub(crate) servers: Vec<Rendered<ResourceServer>>,
    /// A further resource server exists after the last one fetched: the
    /// fetch was cut by its budget, or it is full and one follows. Never set
    /// on an empty fetch.
    pub(crate) more: bool,
}

/// The probe of [`list_resource_server_page`]: the resource servers after
/// the ID `$1` (`NULL`: from the first), at most `$2`, by ID byte-wise,
/// each row only its ID and its size: the length in bytes of the row as
/// PostgreSQL writes it as a JSON object (`row_to_json` of every column of
/// [`ResourceServer`], so the members of the admin API's resource server
/// object, by the same names), plus the length of its ID as a JSON string.
/// An estimate, as the trust source probe's is: it only bounds what is
/// fetched. No row's `jsonb` reaches the caller.
const RESOURCE_SERVER_PROBE: &str = concat!(
    "SELECT s.id, (octet_length(row_to_json(s)::text) + octet_length(to_json(s.id)::text))::bigint \
     FROM (SELECT ",
    resource_server_columns!(),
    " FROM resource_server WHERE ($1::text IS NULL OR id > $1 COLLATE \"C\") \
     ORDER BY id COLLATE \"C\" LIMIT $2) AS s ORDER BY s.id COLLATE \"C\""
);

/// The rows of [`list_resource_server_page`]: every column of the resource
/// servers whose IDs are in `$1`, by ID byte-wise, `constraint_versions` as
/// its text ([`Rendered`]).
const RESOURCE_SERVER_ROWS: &str = concat!(
    "SELECT ",
    resource_server_columns!(constraint_versions_text!()),
    " FROM resource_server WHERE id = ANY($1) ORDER BY id COLLATE \"C\""
);

/// The leading resource servers by ID byte-wise (the order and cursor of
/// [`list_resource_servers`]) that a page of the admin API may hold, each
/// row whole, its `constraint_versions` rendered ([`Rendered`], so a stored
/// value that cannot be rendered fails no page): at most `page.limit()`,
/// and while the running sum of their sizes as [`RESOURCE_SERVER_PROBE`]
/// estimates them stays at most `fetch_budget`, but always the first,
/// whatever its size. [`ResourceServerPage::more`] says whether a resource
/// server follows the last one fetched. The estimate only bounds what is
/// fetched; the admin API measures each object as it writes it and leaves
/// out the trailing ones that would take the page body over its budget.
///
/// Two statements on `connection`: [`RESOURCE_SERVER_PROBE`] reads the IDs
/// and sizes of up to `page.limit() + 1` resource servers (the extra one
/// only says whether more follow), and [`RESOURCE_SERVER_ROWS`] then the
/// fetched ones by ID. The caller runs both in one `REPEATABLE READ`
/// transaction to read one snapshot (the admin API's resource server list
/// does). Takes no lock and writes nothing.
pub(crate) async fn list_resource_server_page(
    connection: &mut PgConnection,
    page: Page<'_>,
    fetch_budget: i64,
) -> Result<ResourceServerPage, RegistryError> {
    let probe: Vec<(String, i64)> = sqlx::query_as(RESOURCE_SERVER_PROBE)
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
        return Ok(ResourceServerPage {
            servers: Vec::new(),
            more: false,
        });
    }
    let ids: Vec<&str> = probe[..taken].iter().map(|(id, _)| id.as_str()).collect();
    let servers = sqlx::query_as(RESOURCE_SERVER_ROWS)
        .bind(&ids)
        .fetch_all(&mut *connection)
        .await?;
    Ok(ResourceServerPage {
        servers,
        more: taken < probe.len(),
    })
}

/// Replaces the mutable columns of a resource server at
/// `expected_revision` and advances its revision by one.
pub(crate) async fn update_resource_server<'e>(
    executor: impl PgExecutor<'e>,
    id: &str,
    expected_revision: i64,
    changes: &ResourceServerChanges,
) -> Result<ResourceServer, RegistryError> {
    let row = sqlx::query(compare_and_set!(
        "resource_server",
        "name = $3, allowed_profiles = $4, scopes = $5, constraint_versions = $6, status = $7",
        resource_server_columns!()
    ))
    .bind(id)
    .bind(expected_revision)
    .bind(&changes.name)
    .bind(Json(&changes.allowed_profiles))
    .bind(Json(&changes.scopes))
    .bind(Json(&changes.constraint_versions))
    .bind(changes.status.as_str())
    .fetch_one(executor)
    .await?;
    updated(&row)
}

/// Creates an audience assignment of a tenant at revision 1.
pub(crate) async fn create_audience_tenant_assignment<'e>(
    executor: impl PgExecutor<'e>,
    new: &NewAudienceTenantAssignment,
) -> Result<AudienceTenantAssignment, RegistryError> {
    Ok(sqlx::query_as(concat!(
        "INSERT INTO audience_tenant_assignment \
         (id, resource_server_id, tenant_id, allowed_profiles, allowed_scopes, \
         constraint_versions, status) VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING ",
        assignment_columns!()
    ))
    .bind(&new.id)
    .bind(&new.resource_server_id)
    .bind(&new.tenant_id)
    .bind(Json(&new.allowed_profiles))
    .bind(Json(&new.allowed_scopes))
    .bind(Json(&new.constraint_versions))
    .bind(new.status.as_str())
    .fetch_one(executor)
    .await?)
}

/// Reads an assignment by ID.
pub async fn get_audience_tenant_assignment<'e>(
    executor: impl PgExecutor<'e>,
    id: &str,
) -> Result<AudienceTenantAssignment, RegistryError> {
    sqlx::query_as(concat!(
        "SELECT ",
        assignment_columns!(),
        " FROM audience_tenant_assignment WHERE id = $1"
    ))
    .bind(id)
    .fetch_optional(executor)
    .await?
    .ok_or(RegistryError::NotFound)
}

/// The assignment of `resource_server_id` to `tenant_id` (one at most: the
/// pair is unique, `0003`), `FOR SHARE`, the mode of the `0010` guard, read
/// strictly; none when no such assignment exists. The request and the
/// approve of a pending `service_grant_audience_add`, whose plan carries it.
pub(crate) async fn lock_audience_tenant_assignment_shared<'e>(
    executor: impl PgExecutor<'e>,
    tenant_id: &str,
    resource_server_id: &str,
) -> Result<Option<AudienceTenantAssignment>, RegistryError> {
    Ok(sqlx::query_as(concat!(
        "SELECT ",
        assignment_columns!(),
        " FROM audience_tenant_assignment WHERE tenant_id = $1 AND resource_server_id = $2 \
         FOR SHARE"
    ))
    .bind(tenant_id)
    .bind(resource_server_id)
    .fetch_optional(executor)
    .await?)
}

/// Reads an assignment by ID as [`get_audience_tenant_assignment`] does,
/// but its `constraint_versions` rendered from its text ([`Rendered`]), so
/// a stored value that cannot be rendered fails no read.
pub async fn get_audience_tenant_assignment_rendered<'e>(
    executor: impl PgExecutor<'e>,
    id: &str,
) -> Result<Rendered<AudienceTenantAssignment>, RegistryError> {
    sqlx::query_as(concat!(
        "SELECT ",
        assignment_columns!(constraint_versions_text!()),
        " FROM audience_tenant_assignment WHERE id = $1"
    ))
    .bind(id)
    .fetch_optional(executor)
    .await?
    .ok_or(RegistryError::NotFound)
}

/// Lists assignments by ID.
pub async fn list_audience_tenant_assignments<'e>(
    executor: impl PgExecutor<'e>,
    page: Page<'_>,
) -> Result<Vec<AudienceTenantAssignment>, RegistryError> {
    Ok(sqlx::query_as(list_page!(
        "audience_tenant_assignment",
        assignment_columns!()
    ))
    .bind(page.after_id())
    .bind(i64::from(page.limit()))
    .fetch_all(executor)
    .await?)
}

/// The assignments of one resource server [`list_assignment_page`] fetched,
/// by ID, each with its `constraint_versions` rendered ([`Rendered`]), and
/// whether an assignment of that server follows the last of them.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct AssignmentPage {
    pub(crate) assignments: Vec<Rendered<AudienceTenantAssignment>>,
    /// A further assignment of the server exists after the last one
    /// fetched: the fetch was cut by its budget, or it is full and one
    /// follows. Never set on an empty fetch.
    pub(crate) more: bool,
}

/// The probe of [`list_assignment_page`]: the assignments of the resource
/// server `$1` after the ID `$2` (`NULL`: from the first), at most `$3`, by
/// ID byte-wise, each row only its ID and its size, measured as
/// [`RESOURCE_SERVER_PROBE`] measures a resource server (`row_to_json` of
/// every column of [`AudienceTenantAssignment`], plus its ID as a JSON
/// string). An estimate: it only bounds what is fetched.
const ASSIGNMENT_PROBE: &str = concat!(
    "SELECT s.id, (octet_length(row_to_json(s)::text) + octet_length(to_json(s.id)::text))::bigint \
     FROM (SELECT ",
    assignment_columns!(),
    " FROM audience_tenant_assignment WHERE resource_server_id = $1 \
     AND ($2::text IS NULL OR id > $2 COLLATE \"C\") \
     ORDER BY id COLLATE \"C\" LIMIT $3) AS s ORDER BY s.id COLLATE \"C\""
);

/// The rows of [`list_assignment_page`]: every column of the assignments of
/// the resource server `$2` whose IDs are in `$1`, by ID byte-wise,
/// `constraint_versions` as its text ([`Rendered`]).
const ASSIGNMENT_ROWS: &str = concat!(
    "SELECT ",
    assignment_columns!(constraint_versions_text!()),
    " FROM audience_tenant_assignment WHERE id = ANY($1) AND resource_server_id = $2 \
     ORDER BY id COLLATE \"C\""
);

/// The leading assignments of the resource server `resource_server_id` by
/// ID byte-wise that a page of the admin API may hold, each row whole, its
/// `constraint_versions` rendered ([`Rendered`], so a stored value that
/// cannot be rendered fails no page): at most `page.limit()`, and while the
/// running sum of their sizes as [`ASSIGNMENT_PROBE`] estimates them stays
/// at most `fetch_budget`, but always the first, whatever its size, as
/// [`list_resource_server_page`] reads resource servers.
/// [`AssignmentPage::more`] says whether an assignment of the server
/// follows the last one fetched. A server with no assignment, or none that
/// exists, is an empty page: the caller checks the server.
///
/// Two statements on `connection`, which the caller runs in one
/// `REPEATABLE READ` transaction to read one snapshot (the admin API's
/// assignment list does). Takes no lock and writes nothing.
pub(crate) async fn list_assignment_page(
    connection: &mut PgConnection,
    resource_server_id: &str,
    page: Page<'_>,
    fetch_budget: i64,
) -> Result<AssignmentPage, RegistryError> {
    let probe: Vec<(String, i64)> = sqlx::query_as(ASSIGNMENT_PROBE)
        .bind(resource_server_id)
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
        return Ok(AssignmentPage {
            assignments: Vec::new(),
            more: false,
        });
    }
    let ids: Vec<&str> = probe[..taken].iter().map(|(id, _)| id.as_str()).collect();
    let assignments = sqlx::query_as(ASSIGNMENT_ROWS)
        .bind(&ids)
        .bind(resource_server_id)
        .fetch_all(&mut *connection)
        .await?;
    Ok(AssignmentPage {
        assignments,
        more: taken < probe.len(),
    })
}

/// Replaces the mutable columns of an assignment at `expected_revision` and
/// advances its revision by one.
///
/// Since `0010` a service identity's or grant's audience insert locks the
/// assignment `FOR SHARE` until its transaction ends, so this update, a
/// disable included, waits for such an insert to commit or roll back, and
/// an insert waits for this update. Disabling an assignment that rows
/// already reference is not refused (lead ruling, 2026-11-21, decision 4 of
/// docs/proposals/ir-080-assignment-write-guard.md: the live check denies
/// them), and enabling one revalidates nothing. A caller
/// that audits the update appends its event after this call, so it locks
/// the assignment before the audit head (migrations README, "What 0010
/// adds").
pub(crate) async fn update_audience_tenant_assignment<'e>(
    executor: impl PgExecutor<'e>,
    id: &str,
    expected_revision: i64,
    changes: &AudienceTenantAssignmentChanges,
) -> Result<AudienceTenantAssignment, RegistryError> {
    let row = sqlx::query(compare_and_set!(
        "audience_tenant_assignment",
        "allowed_profiles = $3, allowed_scopes = $4, constraint_versions = $5, status = $6",
        assignment_columns!()
    ))
    .bind(id)
    .bind(expected_revision)
    .bind(Json(&changes.allowed_profiles))
    .bind(Json(&changes.allowed_scopes))
    .bind(Json(&changes.constraint_versions))
    .bind(changes.status.as_str())
    .fetch_one(executor)
    .await?;
    updated(&row)
}

/// Creates a checker at revision 1, with no tenants.
pub(crate) async fn create_resource_server_checker<'e>(
    executor: impl PgExecutor<'e>,
    new: &NewResourceServerChecker,
) -> Result<ResourceServerChecker, RegistryError> {
    Ok(sqlx::query_as(concat!(
        "INSERT INTO resource_server_checker \
         (id, resource_server_id, public_mtls_identity, key_algorithm, status) \
         VALUES ($1, $2, $3, $4, $5) RETURNING ",
        checker_columns!()
    ))
    .bind(&new.id)
    .bind(&new.resource_server_id)
    .bind(&new.public_mtls_identity)
    .bind(new.key_algorithm.as_str())
    .bind(new.status.as_str())
    .fetch_one(executor)
    .await?)
}

/// Reads a checker, with its tenant set, by ID.
pub async fn get_resource_server_checker<'e>(
    executor: impl PgExecutor<'e>,
    id: &str,
) -> Result<ResourceServerChecker, RegistryError> {
    sqlx::query_as(concat!(
        "SELECT ",
        checker_columns!(),
        " FROM resource_server_checker WHERE id = $1"
    ))
    .bind(id)
    .fetch_optional(executor)
    .await?
    .ok_or(RegistryError::NotFound)
}

/// Lists checkers, with their tenant sets, by ID.
pub async fn list_resource_server_checkers<'e>(
    executor: impl PgExecutor<'e>,
    page: Page<'_>,
) -> Result<Vec<ResourceServerChecker>, RegistryError> {
    Ok(
        sqlx::query_as(list_page!("resource_server_checker", checker_columns!()))
            .bind(page.after_id())
            .bind(i64::from(page.limit()))
            .fetch_all(executor)
            .await?,
    )
}

/// The checkers of one resource server [`list_checker_page`] fetched, by
/// ID, each with its tenant set, and whether a checker of that server
/// follows the last of them.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct CheckerPage {
    pub(crate) checkers: Vec<ResourceServerChecker>,
    /// A further checker of the server exists after the last one fetched:
    /// the fetch was cut by its budget, or it is full and one follows.
    /// Never set on an empty fetch.
    pub(crate) more: bool,
}

/// The probe of [`list_checker_page`]: the checkers of the resource server
/// `$1` after the ID `$2` (`NULL`: from the first), at most `$3`, by ID
/// byte-wise, each row only its ID and its size, measured as
/// [`RESOURCE_SERVER_PROBE`] measures a resource server (`row_to_json` of
/// every column of [`ResourceServerChecker`], its tenant set included,
/// plus its ID as a JSON string). An estimate: it only bounds what is
/// fetched.
const CHECKER_PROBE: &str = concat!(
    "SELECT s.id, (octet_length(row_to_json(s)::text) + octet_length(to_json(s.id)::text))::bigint \
     FROM (SELECT ",
    checker_columns!(),
    " FROM resource_server_checker WHERE resource_server_id = $1 \
     AND ($2::text IS NULL OR id > $2 COLLATE \"C\") \
     ORDER BY id COLLATE \"C\" LIMIT $3) AS s ORDER BY s.id COLLATE \"C\""
);

/// The rows of [`list_checker_page`]: every column of the checkers of the
/// resource server `$2` whose IDs are in `$1`, by ID byte-wise, each with
/// its tenant set. Read strictly: a checker's columns are text (its key
/// algorithm and status within their `CHECK`s, `0003`) and its tenant set
/// text rows, so every stored row decodes.
const CHECKER_ROWS: &str = concat!(
    "SELECT ",
    checker_columns!(),
    " FROM resource_server_checker WHERE id = ANY($1) AND resource_server_id = $2 \
     ORDER BY id COLLATE \"C\""
);

/// The leading checkers of the resource server `resource_server_id` by ID
/// byte-wise that a page of the admin API may hold, each row whole with its
/// tenant set: at most `page.limit()`, and while the running sum of their
/// sizes as [`CHECKER_PROBE`] estimates them stays at most `fetch_budget`,
/// but always the first, whatever its size, as [`list_assignment_page`]
/// reads assignments. [`CheckerPage::more`] says whether a checker of the
/// server follows the last one fetched. A server with no checker, or none
/// that exists, is an empty page: the caller checks the server.
///
/// Two statements on `connection`, which the caller runs in one
/// `REPEATABLE READ` transaction to read one snapshot (the admin API's
/// checker list does). Takes no lock and writes nothing.
pub(crate) async fn list_checker_page(
    connection: &mut PgConnection,
    resource_server_id: &str,
    page: Page<'_>,
    fetch_budget: i64,
) -> Result<CheckerPage, RegistryError> {
    let probe: Vec<(String, i64)> = sqlx::query_as(CHECKER_PROBE)
        .bind(resource_server_id)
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
        return Ok(CheckerPage {
            checkers: Vec::new(),
            more: false,
        });
    }
    let ids: Vec<&str> = probe[..taken].iter().map(|(id, _)| id.as_str()).collect();
    let checkers = sqlx::query_as(CHECKER_ROWS)
        .bind(&ids)
        .bind(resource_server_id)
        .fetch_all(&mut *connection)
        .await?;
    Ok(CheckerPage {
        checkers,
        more: taken < probe.len(),
    })
}

/// Replaces the mutable columns of a checker at `expected_revision` and
/// advances its revision by one. Its tenant set is unchanged.
pub(crate) async fn update_resource_server_checker<'e>(
    executor: impl PgExecutor<'e>,
    id: &str,
    expected_revision: i64,
    changes: &ResourceServerCheckerChanges,
) -> Result<ResourceServerChecker, RegistryError> {
    let row = sqlx::query(compare_and_set!(
        "resource_server_checker",
        "public_mtls_identity = $3, key_algorithm = $4, status = $5",
        checker_columns!()
    ))
    .bind(id)
    .bind(expected_revision)
    .bind(&changes.public_mtls_identity)
    .bind(changes.key_algorithm.as_str())
    .bind(changes.status.as_str())
    .fetch_one(executor)
    .await?;
    updated(&row)
}

/// Adds `tenant_id` to the tenant set of the checker at `expected_revision`
/// and advances the checker's revision by one, returning the new revision.
///
/// The tenant must have an assignment of the checker's resource server,
/// whatever its status: otherwise [`RegistryError::Invariant`] with
/// `resource_server_checker_tenant_assignment_fkey`. A tenant already in the
/// set is [`RegistryError::AlreadyExists`] with
/// `resource_server_checker_tenant_pkey`. Neither error changes the
/// revision.
pub(crate) async fn add_resource_server_checker_tenant<'e>(
    executor: impl PgExecutor<'e>,
    checker_id: &str,
    expected_revision: i64,
    tenant_id: &str,
) -> Result<i64, RegistryError> {
    let row = sqlx::query(
        "WITH bumped AS (
             UPDATE resource_server_checker SET revision = revision + 1
             WHERE id = $1 AND revision = $2
             RETURNING id, resource_server_id, revision
         ), added AS (
             INSERT INTO resource_server_checker_tenant (checker_id, resource_server_id, tenant_id)
             SELECT id, resource_server_id, $3 FROM bumped
         )
         SELECT (SELECT revision FROM bumped) AS revision,
                (SELECT revision FROM resource_server_checker WHERE id = $1) AS current_revision,
                true AS listed",
    )
    .bind(checker_id)
    .bind(expected_revision)
    .bind(tenant_id)
    .fetch_one(executor)
    .await?;
    list_change(&row, expected_revision)
}

/// Removes `tenant_id` from the tenant set of the checker at
/// `expected_revision` and advances the checker's revision by one, returning
/// the new revision. A tenant not in the set is [`RegistryError::NotFound`]
/// and changes nothing.
pub(crate) async fn remove_resource_server_checker_tenant<'e>(
    executor: impl PgExecutor<'e>,
    checker_id: &str,
    expected_revision: i64,
    tenant_id: &str,
) -> Result<i64, RegistryError> {
    // The checker row is locked before the tenant row is deleted, so two
    // set changes from one revision serialize on it and the second finds the
    // revision moved.
    let row = sqlx::query(
        "WITH bumped AS (
             UPDATE resource_server_checker SET revision = revision + 1
             WHERE id = $1 AND revision = $2 AND EXISTS (
                 SELECT FROM resource_server_checker_tenant
                 WHERE checker_id = $1 AND tenant_id = $3)
             RETURNING id, revision
         ), removed AS (
             DELETE FROM resource_server_checker_tenant
             WHERE checker_id IN (SELECT id FROM bumped) AND tenant_id = $3
         )
         SELECT (SELECT revision FROM bumped) AS revision,
                (SELECT revision FROM resource_server_checker WHERE id = $1) AS current_revision,
                EXISTS (SELECT FROM resource_server_checker_tenant
                        WHERE checker_id = $1 AND tenant_id = $3) AS listed",
    )
    .bind(checker_id)
    .bind(expected_revision)
    .bind(tenant_id)
    .fetch_one(executor)
    .await?;
    list_change(&row, expected_revision)
}

/// Creates an action rule at revision 1.
pub(crate) async fn create_resource_action<'e>(
    executor: impl PgExecutor<'e>,
    new: &NewResourceAction,
) -> Result<ResourceAction, RegistryError> {
    Ok(sqlx::query_as(concat!(
        "INSERT INTO resource_action \
         (id, resource_server_id, action_name, required_scopes, accepted_profiles, \
         required_resource_dimensions, live_check_required, stream_capable, \
         max_stream_duration_seconds, max_session_lease_seconds, status) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) RETURNING ",
        action_columns!()
    ))
    .bind(&new.id)
    .bind(&new.resource_server_id)
    .bind(&new.action_name)
    .bind(Json(&new.required_scopes))
    .bind(Json(&new.accepted_profiles))
    .bind(Json(&new.required_resource_dimensions))
    .bind(new.live_check_required)
    .bind(new.stream_capable)
    .bind(new.max_stream_duration_seconds)
    .bind(new.max_session_lease_seconds)
    .bind(new.status.as_str())
    .fetch_one(executor)
    .await?)
}

/// Reads an action rule by ID.
pub async fn get_resource_action<'e>(
    executor: impl PgExecutor<'e>,
    id: &str,
) -> Result<ResourceAction, RegistryError> {
    sqlx::query_as(concat!(
        "SELECT ",
        action_columns!(),
        " FROM resource_action WHERE id = $1"
    ))
    .bind(id)
    .fetch_optional(executor)
    .await?
    .ok_or(RegistryError::NotFound)
}

/// Lists action rules by ID.
pub async fn list_resource_actions<'e>(
    executor: impl PgExecutor<'e>,
    page: Page<'_>,
) -> Result<Vec<ResourceAction>, RegistryError> {
    Ok(
        sqlx::query_as(list_page!("resource_action", action_columns!()))
            .bind(page.after_id())
            .bind(i64::from(page.limit()))
            .fetch_all(executor)
            .await?,
    )
}

/// The actions of one resource server [`list_action_page`] fetched, by ID,
/// and whether an action of that server follows the last of them.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct ActionPage {
    pub(crate) actions: Vec<ResourceAction>,
    /// A further action of the server exists after the last one fetched:
    /// the fetch was cut by its budget, or it is full and one follows.
    /// Never set on an empty fetch.
    pub(crate) more: bool,
}

/// The probe of [`list_action_page`]: the actions of the resource server
/// `$1` after the ID `$2` (`NULL`: from the first), at most `$3`, by ID
/// byte-wise, each row only its ID and its size, measured as
/// [`RESOURCE_SERVER_PROBE`] measures a resource server (`row_to_json` of
/// every column of [`ResourceAction`], plus its ID as a JSON string). An
/// estimate: it only bounds what is fetched.
const ACTION_PROBE: &str = concat!(
    "SELECT s.id, (octet_length(row_to_json(s)::text) + octet_length(to_json(s.id)::text))::bigint \
     FROM (SELECT ",
    action_columns!(),
    " FROM resource_action WHERE resource_server_id = $1 \
     AND ($2::text IS NULL OR id > $2 COLLATE \"C\") \
     ORDER BY id COLLATE \"C\" LIMIT $3) AS s ORDER BY s.id COLLATE \"C\""
);

/// The rows of [`list_action_page`]: every column of the actions of the
/// resource server `$2` whose IDs are in `$1`, by ID byte-wise. Read
/// strictly: an action's lists are strings only (their domains, `0003`),
/// so every stored row decodes.
const ACTION_ROWS: &str = concat!(
    "SELECT ",
    action_columns!(),
    " FROM resource_action WHERE id = ANY($1) AND resource_server_id = $2 \
     ORDER BY id COLLATE \"C\""
);

/// The leading actions of the resource server `resource_server_id` by ID
/// byte-wise that a page of the admin API may hold, each row whole: at most
/// `page.limit()`, and while the running sum of their sizes as
/// [`ACTION_PROBE`] estimates them stays at most `fetch_budget`, but always
/// the first, whatever its size, as [`list_assignment_page`] reads
/// assignments. [`ActionPage::more`] says whether an action of the server
/// follows the last one fetched. A server with no action, or none that
/// exists, is an empty page: the caller checks the server.
///
/// Two statements on `connection`, which the caller runs in one
/// `REPEATABLE READ` transaction to read one snapshot (the admin API's
/// action list does). Takes no lock and writes nothing.
pub(crate) async fn list_action_page(
    connection: &mut PgConnection,
    resource_server_id: &str,
    page: Page<'_>,
    fetch_budget: i64,
) -> Result<ActionPage, RegistryError> {
    let probe: Vec<(String, i64)> = sqlx::query_as(ACTION_PROBE)
        .bind(resource_server_id)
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
        return Ok(ActionPage {
            actions: Vec::new(),
            more: false,
        });
    }
    let ids: Vec<&str> = probe[..taken].iter().map(|(id, _)| id.as_str()).collect();
    let actions = sqlx::query_as(ACTION_ROWS)
        .bind(&ids)
        .bind(resource_server_id)
        .fetch_all(&mut *connection)
        .await?;
    Ok(ActionPage {
        actions,
        more: taken < probe.len(),
    })
}

/// Replaces the mutable columns of an action rule at `expected_revision`
/// and advances its revision by one.
pub(crate) async fn update_resource_action<'e>(
    executor: impl PgExecutor<'e>,
    id: &str,
    expected_revision: i64,
    changes: &ResourceActionChanges,
) -> Result<ResourceAction, RegistryError> {
    let row = sqlx::query(compare_and_set!(
        "resource_action",
        "required_scopes = $3, accepted_profiles = $4, required_resource_dimensions = $5, \
         live_check_required = $6, stream_capable = $7, max_stream_duration_seconds = $8, \
         max_session_lease_seconds = $9, status = $10",
        action_columns!()
    ))
    .bind(id)
    .bind(expected_revision)
    .bind(Json(&changes.required_scopes))
    .bind(Json(&changes.accepted_profiles))
    .bind(Json(&changes.required_resource_dimensions))
    .bind(changes.live_check_required)
    .bind(changes.stream_capable)
    .bind(changes.max_stream_duration_seconds)
    .bind(changes.max_session_lease_seconds)
    .bind(changes.status.as_str())
    .fetch_one(executor)
    .await?;
    updated(&row)
}

#[cfg(test)]
mod tests {
    use super::{
        ACTION_PROBE, ACTION_ROWS, ASSIGNMENT_PROBE, ASSIGNMENT_ROWS, CHECKER_PROBE, CHECKER_ROWS,
        RESOURCE_SERVER_PROBE, RESOURCE_SERVER_ROWS, ServerChild,
    };

    /// The checker probe measures each row as the resource server probe
    /// does, over every column of `ResourceServerChecker`, its tenant set
    /// included, of the one resource server `$1` after the cursor `$2`
    /// byte-wise, at most `$3`; the rows statement reads the probed IDs of
    /// that server, every column as stored, in the same order.
    #[test]
    fn the_checker_page_statements_measure_then_read_the_probed_rows() {
        assert!(
            CHECKER_PROBE.starts_with(
                "SELECT s.id, (octet_length(row_to_json(s)::text) \
                 + octet_length(to_json(s.id)::text))::bigint FROM (SELECT "
            ),
            "{CHECKER_PROBE}"
        );
        assert!(
            CHECKER_PROBE.contains(concat!(
                "(SELECT ",
                checker_columns!(),
                " FROM resource_server_checker WHERE resource_server_id = $1 \
                 AND ($2::text IS NULL OR id > $2 COLLATE \"C\") \
                 ORDER BY id COLLATE \"C\" LIMIT $3) AS s ORDER BY s.id COLLATE \"C\""
            )),
            "{CHECKER_PROBE}"
        );
        assert!(CHECKER_PROBE.contains(" AS allowed_tenant_ids FROM "));
        assert_eq!(
            CHECKER_ROWS,
            concat!(
                "SELECT ",
                checker_columns!(),
                " FROM resource_server_checker WHERE id = ANY($1) AND resource_server_id = $2 \
                 ORDER BY id COLLATE \"C\""
            )
        );
    }

    /// The action probe measures each row as the resource server probe
    /// does, over every column of `ResourceAction`, of the one resource
    /// server `$1` after the cursor `$2` byte-wise, at most `$3`; the rows
    /// statement reads the probed IDs of that server, every column as
    /// stored, in the same order.
    #[test]
    fn the_action_page_statements_measure_then_read_the_probed_rows() {
        assert!(
            ACTION_PROBE.starts_with(
                "SELECT s.id, (octet_length(row_to_json(s)::text) \
                 + octet_length(to_json(s.id)::text))::bigint FROM (SELECT "
            ),
            "{ACTION_PROBE}"
        );
        assert!(
            ACTION_PROBE.contains(concat!(
                "(SELECT ",
                action_columns!(),
                " FROM resource_action WHERE resource_server_id = $1 \
                 AND ($2::text IS NULL OR id > $2 COLLATE \"C\") \
                 ORDER BY id COLLATE \"C\" LIMIT $3) AS s ORDER BY s.id COLLATE \"C\""
            )),
            "{ACTION_PROBE}"
        );
        assert_eq!(
            ACTION_ROWS,
            concat!(
                "SELECT ",
                action_columns!(),
                " FROM resource_action WHERE id = ANY($1) AND resource_server_id = $2 \
                 ORDER BY id COLLATE \"C\""
            )
        );
    }

    /// The parent checks read no column: one row of the child's own table by
    /// its ID and its resource server, which the caller binds in that order,
    /// joined with that server's row.
    #[test]
    fn a_child_check_reads_one_row_by_its_id_and_its_resource_server() {
        assert_eq!(
            ServerChild::Assignment.statement(),
            "SELECT 1 FROM audience_tenant_assignment AS c \
             JOIN resource_server AS s ON s.id = c.resource_server_id \
             WHERE c.id = $1 AND c.resource_server_id = $2"
        );
        assert_eq!(
            ServerChild::Action.statement(),
            "SELECT 1 FROM resource_action AS c \
             JOIN resource_server AS s ON s.id = c.resource_server_id \
             WHERE c.id = $1 AND c.resource_server_id = $2"
        );
        assert_eq!(
            ServerChild::Checker.statement(),
            "SELECT 1 FROM resource_server_checker AS c \
             JOIN resource_server AS s ON s.id = c.resource_server_id \
             WHERE c.id = $1 AND c.resource_server_id = $2"
        );
    }

    /// The assignment probe measures each row as the resource server probe
    /// does, over every column of `AudienceTenantAssignment`, of the one
    /// resource server `$1` after the cursor `$2` byte-wise, at most `$3`;
    /// the rows statement reads the probed IDs of that server,
    /// `constraint_versions` as text, in the same order.
    #[test]
    fn the_assignment_page_statements_measure_then_read_the_probed_rows() {
        assert!(
            ASSIGNMENT_PROBE.starts_with(
                "SELECT s.id, (octet_length(row_to_json(s)::text) \
                 + octet_length(to_json(s.id)::text))::bigint FROM (SELECT "
            ),
            "{ASSIGNMENT_PROBE}"
        );
        assert!(
            ASSIGNMENT_PROBE.contains(concat!(
                "(SELECT ",
                assignment_columns!(),
                " FROM audience_tenant_assignment WHERE resource_server_id = $1 \
                 AND ($2::text IS NULL OR id > $2 COLLATE \"C\") \
                 ORDER BY id COLLATE \"C\" LIMIT $3) AS s ORDER BY s.id COLLATE \"C\""
            )),
            "{ASSIGNMENT_PROBE}"
        );
        assert_eq!(
            ASSIGNMENT_ROWS,
            concat!(
                "SELECT ",
                assignment_columns!(constraint_versions_text!()),
                " FROM audience_tenant_assignment WHERE id = ANY($1) AND resource_server_id = $2 \
                 ORDER BY id COLLATE \"C\""
            )
        );
    }

    /// The resource server probe measures each row by its `row_to_json`
    /// text and its ID's JSON string, over every column of
    /// `ResourceServer`, after the cursor `$1` byte-wise, at most `$2`, and
    /// returns only the ID and that size; the rows statement reads the
    /// probed IDs, `constraint_versions` as text, in the same order.
    #[test]
    fn the_resource_server_page_statements_measure_then_read_the_probed_rows() {
        assert!(
            RESOURCE_SERVER_PROBE.starts_with(
                "SELECT s.id, (octet_length(row_to_json(s)::text) \
                 + octet_length(to_json(s.id)::text))::bigint FROM (SELECT "
            ),
            "{RESOURCE_SERVER_PROBE}"
        );
        assert!(
            RESOURCE_SERVER_PROBE.contains(concat!(
                "(SELECT ",
                resource_server_columns!(),
                " FROM resource_server WHERE ($1::text IS NULL OR id > $1 COLLATE \"C\") \
                 ORDER BY id COLLATE \"C\" LIMIT $2) AS s ORDER BY s.id COLLATE \"C\""
            )),
            "{RESOURCE_SERVER_PROBE}"
        );
        assert_eq!(
            RESOURCE_SERVER_ROWS,
            concat!(
                "SELECT ",
                resource_server_columns!(constraint_versions_text!()),
                " FROM resource_server WHERE id = ANY($1) ORDER BY id COLLATE \"C\""
            )
        );
    }
}
