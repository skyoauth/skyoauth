//! The operation reads of D4: one operation by ID and one page of the open
//! ones, on the instance path and on a tenant's (see the module docs of
//! [`crate::admin_http`], "Routes"), and what the other lists (the operator
//! lists of `operators`, the keyset versions read of `keysets`, the trust
//! source reads of `sources`, the instance security policy's read of
//! `policy`, the instance-identity read of `identity`) share with
//! them: the query, and the one read transaction, authorization and cursor
//! of a list of registry rows.

use axum::{
    Json,
    extract::{
        Path, Query, State,
        rejection::{PathRejection, QueryRejection},
    },
};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, Postgres, Transaction};

use super::{
    AdminHttpError, AdminPeer, AdminState, error::from_operation_read, write::begin_bounded,
};
use crate::jwk::base64url;
use crate::operation::{
    ApprovalScope, OperationReadError, OperationRecord, PendingOperation, canonical_plan,
    list_operations_in, microseconds_since_epoch, read_operation_in,
};
use crate::persistence::registry::{
    AdminRole, OperatorRequest, OperatorScope, Page, RegistryError, authenticate_operator,
    authorize_any_binding, authorize_operator, get_administrative_operation,
};

/// The page size of a list that names no `limit` (inferred).
pub const DEFAULT_PAGE_SIZE: u32 = 100;

/// One operation on the wire: the digest envelope (D29) with the stored
/// digest, the outcome and the row's revision.
#[derive(Debug, Serialize)]
pub(super) struct OperationBody {
    id: String,
    tenant_id: Option<String>,
    actor_id: String,
    kind: &'static str,
    /// Unpadded base64url of the 32 bytes (inferred, as the
    /// second-approver proposal, section 2).
    request_digest: String,
    expected_revision: i64,
    /// Whole microseconds since the Unix epoch: the preimage's integer.
    expires_at: i64,
    /// The plan's canonical text, verbatim: a JSON string, not an object.
    plan: String,
    outcome: String,
    revision: i64,
}

impl From<OperationRecord> for OperationBody {
    fn from(record: OperationRecord) -> Self {
        Self {
            request_digest: base64url::encode(record.request_digest.as_bytes()),
            kind: record.kind.as_str(),
            id: record.id,
            tenant_id: record.tenant_id,
            actor_id: record.actor_id,
            expected_revision: record.expected_revision,
            expires_at: record.expires_at_us,
            plan: record.plan,
            outcome: record.outcome,
            revision: record.revision,
        }
    }
}

impl OperationBody {
    /// The `operation` of a write's 202 (public-api API-159): the pending
    /// operation the write just inserted, read back in the write's own
    /// transaction (`connection`), so its requester and its plan's canonical
    /// text are the stored ones, as the operation reads return them. An
    /// expiry an `i64` of microseconds cannot hold, or a plan with no
    /// canonical text, is a server error (500), before the write commits.
    pub(super) async fn pending(
        connection: &mut PgConnection,
        tenant_id: Option<&str>,
        pending: &PendingOperation,
    ) -> Result<Self, RegistryError> {
        let kind = pending.kind.as_str();
        let row =
            get_administrative_operation(&mut *connection, tenant_id, &pending.id, &[kind], None)
                .await?;
        let expires_at = microseconds_since_epoch(pending.expires_at).ok_or_else(|| {
            RegistryError::UnreadableTimestamp {
                table: "administrative_operation",
                column: "expires_at",
                id: pending.id.clone(),
            }
        })?;
        let plan = canonical_plan(&row.immutable_plan).map_err(|_| {
            RegistryError::Other(sqlx::Error::Decode(
                "the pending operation's plan has no canonical text".into(),
            ))
        })?;
        Ok(Self {
            id: row.id,
            tenant_id: row.tenant_id,
            actor_id: row.actor_id,
            kind,
            request_digest: base64url::encode(pending.request_digest.as_bytes()),
            expected_revision: row.expected_revision,
            expires_at,
            plan,
            outcome: row.outcome,
            revision: row.revision,
        })
    }
}

/// One page of a list: the operations, and the cursor of the next page
/// (the last ID) when this one is full, else `null`.
#[derive(Debug, Serialize)]
pub(super) struct PageBody {
    operations: Vec<OperationBody>,
    next: Option<String>,
}

/// The query of a list: `limit` (clamped to `1..=500`, [`Page`]) and the
/// cursor `after`, the last ID of the previous page. Any other parameter,
/// a repeated one, a `limit` that is not a `u32` and a cursor with a NUL
/// character are 400 `invalid_request`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ListQuery {
    limit: Option<u32>,
    after: Option<String>,
}

impl ListQuery {
    /// The page the query names: `limit` (default [`DEFAULT_PAGE_SIZE`]),
    /// after the cursor `after` when it is set.
    pub(super) fn page(&self) -> Page<'_> {
        let limit = self.limit.unwrap_or(DEFAULT_PAGE_SIZE);
        match self.after.as_deref() {
            Some(after) => Page::after(after, limit),
            None => Page::first(limit),
        }
    }
}

/// The query, or 400 `invalid_request`. The operator lists (`operators`),
/// the keyset versions read (`keysets`) and the trust sources list
/// (`sources`) take the same query.
pub(super) fn list_query(
    query: Result<Query<ListQuery>, QueryRejection>,
) -> Result<ListQuery, AdminHttpError> {
    let Ok(Query(query)) = query else {
        return Err(AdminHttpError::INVALID_REQUEST);
    };
    if query
        .after
        .as_deref()
        .is_some_and(|after| after.contains('\0'))
    {
        return Err(AdminHttpError::INVALID_REQUEST);
    }
    Ok(query)
}

/// The `BEGIN` of every read's one transaction (the operation reads, the
/// operator lists and the keyset versions read, the trust source reads,
/// the instance security policy's read, the instance-identity read): the
/// caller's binding, then the
/// page (or the one row), so both see one snapshot. Stated in `BEGIN`
/// itself: the timeouts' statement that follows is the transaction's first
/// query, after which PostgreSQL refuses a `SET TRANSACTION`.
const BEGIN_READ: &str = "BEGIN ISOLATION LEVEL REPEATABLE READ, READ ONLY";

/// Begins a read's transaction ([`BEGIN_READ`]) with the state's
/// `lock_timeout` and `statement_timeout` set as its first statement, each
/// the minimum of the session's own setting and the state's bound, as a
/// write's ([`begin_bounded`]; see the module docs of
/// [`crate::admin_http`], "The transaction"): a read waits for no row lock,
/// but it waits behind a table lock that conflicts with it (an `ACCESS
/// EXCLUSIVE` one, a migration's or a `LOCK TABLE`), and then no longer
/// than the bound: `55P03` or `57014`, 503 `auth_unavailable` with
/// `Retry-After: 1` (a read writes nothing, so a retry is safe). Neither
/// setting outlives the transaction. A failure to begin, or of the
/// statement, maps as [`store`] maps it.
///
/// Then, in that transaction and under those bounds, the anchored check of
/// `peer` ([`AdminPeer::check_anchor`]): 401 `unauthenticated` for a peer
/// whose credential's `trust_anchor_ref` is not one of its references or
/// that has no credential row, before the caller reads anything, so a
/// binding that would answer 200 or 403, and a row that would answer 404,
/// is never reached. Every read path takes its transaction here (the
/// reads, the approval reads, [`authenticate`](super::write::authenticate)),
/// so none runs a statement before the check and none checks on its own.
/// On a refusal the transaction rolls back as it drops: it wrote nothing.
pub(super) async fn bounded_read(
    state: &AdminState,
    peer: &AdminPeer,
) -> Result<Transaction<'static, Postgres>, AdminHttpError> {
    let mut transaction = begin_bounded(state, BEGIN_READ).await.map_err(store)?;
    peer.check_anchor(&mut transaction).await?;
    Ok(transaction)
}

/// A list's store failure, mapped as [`RegistryError`]: a
/// [`RegistryError::Retry`] the retryable 503 with `Retry-After`, any other
/// a 404, 500 or 503 as its family says. A `Retry` is unreachable in
/// practice here (a `READ ONLY`, `REPEATABLE READ` transaction that takes
/// no row lock); it is mapped as on every other route all the same. A
/// wait past a read's timeouts ([`bounded_read`]: `55P03`, `57014`) is
/// that retryable 503 too.
pub(super) fn store(err: RegistryError) -> AdminHttpError {
    super::write::failed(&err)
}

/// The transaction of a list of registry rows ([`bounded_read`]: its
/// timeouts set first, then the anchored check), once the caller holds an
/// enabled `role` binding on `scope` in it: 401 for a peer whose
/// credential's `trust_anchor_ref` is not one of its references (the
/// anchored check, [`AdminPeer::check_anchor`], in [`bounded_read`], so a
/// binding that would answer 200 or 403 is never read) and for a
/// credential that authenticates no one, 403 for a usable one without that
/// binding, all before any row is read.
pub(super) async fn read_as(
    state: &AdminState,
    peer: &AdminPeer,
    scope: OperatorScope<'_>,
    role: AdminRole,
) -> Result<Transaction<'static, Postgres>, AdminHttpError> {
    // The anchor (in `bounded_read`) before the binding, which could answer
    // 200 or 403.
    let mut transaction = bounded_read(state, peer).await?;
    let request = OperatorRequest {
        public_identity: peer.public_identity(),
        scope,
        role,
    };
    if authorize_operator(&mut *transaction, &request)
        .await
        .map_err(store)?
        .is_some()
    {
        return Ok(transaction);
    }
    Err(refusal(&mut transaction, peer).await)
}

/// The transaction of the instance-identity read (`identity`), as
/// [`read_as`] with its one difference: the caller holds an enabled binding
/// of any role, an instance one or one on an enabled tenant
/// ([`authorize_any_binding`]; public-api OQ-API-16), instead of one role
/// in one scope. The anchored check first ([`bounded_read`]), then 401 for
/// a credential that authenticates no one and 403 for a usable one without
/// such a binding, all before any row is read.
pub(super) async fn read_as_any_binding(
    state: &AdminState,
    peer: &AdminPeer,
) -> Result<Transaction<'static, Postgres>, AdminHttpError> {
    // The anchor (in `bounded_read`) before the binding, which could answer
    // 200 or 403.
    let mut transaction = bounded_read(state, peer).await?;
    if authorize_any_binding(&mut *transaction, peer.public_identity())
        .await
        .map_err(store)?
    {
        return Ok(transaction);
    }
    Err(refusal(&mut transaction, peer).await)
}

/// The answer to a caller the read's authorization refused, in the read's
/// transaction: 403 for a usable credential, 401 for one that
/// authenticates no one ([`authenticate_operator`]); a store failure maps
/// as [`store`] maps it.
async fn refusal(
    transaction: &mut Transaction<'static, Postgres>,
    peer: &AdminPeer,
) -> AdminHttpError {
    match authenticate_operator(&mut **transaction, peer.public_identity()).await {
        Ok(true) => AdminHttpError::FORBIDDEN,
        Ok(false) => AdminHttpError::UNAUTHENTICATED,
        Err(err) => store(err),
    }
}

/// Ends a list's transaction, which wrote nothing: the commit only ends the
/// snapshot.
pub(super) async fn end_read(
    transaction: Transaction<'static, Postgres>,
) -> Result<(), AdminHttpError> {
    transaction.commit().await.map_err(|err| store(err.into()))
}

/// The cursor of the next page: the last ID when the page of `ids` is full,
/// else `None` (as the operation lists).
pub(super) fn next(page: Page<'_>, ids: &[&str]) -> Option<String> {
    let full = ids.len() == usize::try_from(page.limit()).unwrap_or(usize::MAX);
    ids.last().filter(|_| full).map(|last| (*last).to_owned())
}

/// The response of a read error, logged first when it is a server-side
/// one (the error's `Debug`, which holds no value of the request).
fn failed(err: &OperationReadError) -> AdminHttpError {
    let mapped = from_operation_read(err);
    if mapped.status().is_server_error() {
        tracing::warn!(error = ?err, "admin operation read failed");
    }
    mapped
}

/// One operation, in one bounded read transaction ([`bounded_read`], whose
/// anchored check, [`AdminPeer::check_anchor`], 401 on a mismatch, comes
/// before the library's authorization and read, [`read_operation_in`]); the
/// transaction ends before the record is built. [`list`] is the same for a
/// page ([`list_operations_in`]).
async fn read(
    state: &AdminState,
    peer: &AdminPeer,
    scope: ApprovalScope<'_>,
    operation_id: &str,
) -> Result<Json<OperationBody>, AdminHttpError> {
    let mut transaction = bounded_read(state, peer).await?;
    let fetched = read_operation_in(
        &mut transaction,
        peer.public_identity(),
        scope,
        operation_id,
    )
    .await
    .map_err(|err| failed(&err))?;
    end_read(transaction).await?;
    let record = fetched.record().map_err(|err| failed(&err))?;
    Ok(Json(OperationBody::from(record)))
}

async fn list(
    state: &AdminState,
    peer: &AdminPeer,
    scope: ApprovalScope<'_>,
    query: Result<Query<ListQuery>, QueryRejection>,
) -> Result<Json<PageBody>, AdminHttpError> {
    let query = list_query(query)?;
    let page = query.page();
    let mut transaction = bounded_read(state, peer).await?;
    let fetched = list_operations_in(
        &mut transaction,
        peer.public_identity(),
        scope,
        state.clock.now(),
        page,
    )
    .await
    .map_err(|err| failed(&err))?;
    end_read(transaction).await?;
    let records = fetched.records().map_err(|err| failed(&err))?;
    let full = records.len() == usize::try_from(page.limit()).unwrap_or(usize::MAX);
    let next = records.last().filter(|_| full).map(|last| last.id.clone());
    Ok(Json(PageBody {
        operations: records.into_iter().map(OperationBody::from).collect(),
        next,
    }))
}

/// `GET /admin/v1/operations/{operation}`.
pub(super) async fn read_instance(
    peer: AdminPeer,
    State(state): State<AdminState>,
    path: Result<Path<String>, PathRejection>,
) -> Result<Json<OperationBody>, AdminHttpError> {
    let Ok(Path(operation_id)) = path else {
        return Err(AdminHttpError::INVALID_REQUEST);
    };
    read(&state, &peer, ApprovalScope::Instance, &operation_id).await
}

/// `GET /admin/v1/operations`.
pub(super) async fn list_instance(
    peer: AdminPeer,
    State(state): State<AdminState>,
    query: Result<Query<ListQuery>, QueryRejection>,
) -> Result<Json<PageBody>, AdminHttpError> {
    list(&state, &peer, ApprovalScope::Instance, query).await
}

/// `GET /admin/v1/tenants/{tenant}/operations/{operation}`.
pub(super) async fn read_tenant(
    peer: AdminPeer,
    State(state): State<AdminState>,
    path: Result<Path<(String, String)>, PathRejection>,
) -> Result<Json<OperationBody>, AdminHttpError> {
    let Ok(Path((tenant_id, operation_id))) = path else {
        return Err(AdminHttpError::INVALID_REQUEST);
    };
    read(
        &state,
        &peer,
        ApprovalScope::Tenant(&tenant_id),
        &operation_id,
    )
    .await
}

/// `GET /admin/v1/tenants/{tenant}/operations`.
pub(super) async fn list_tenant(
    peer: AdminPeer,
    State(state): State<AdminState>,
    path: Result<Path<String>, PathRejection>,
    query: Result<Query<ListQuery>, QueryRejection>,
) -> Result<Json<PageBody>, AdminHttpError> {
    let Ok(Path(tenant_id)) = path else {
        return Err(AdminHttpError::INVALID_REQUEST);
    };
    list(&state, &peer, ApprovalScope::Tenant(&tenant_id), query).await
}
