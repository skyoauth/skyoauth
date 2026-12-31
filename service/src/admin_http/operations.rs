//! The operation reads of D4: one operation by ID and one page of the open
//! ones, on the instance path and on a tenant's (see the module docs of
//! [`crate::admin_http`], "Routes"), and what the other lists (the operator
//! lists of `operators`, the keyset versions read of `keysets`, the trust
//! source reads of `sources`, the instance security policy's read of
//! `policy`, the instance-identity read of `identity`) share with
//! them: the query, and the one read transaction, authorization and cursor
//! of a list of registry rows.

use std::convert::Infallible;

use axum::{
    Json,
    extract::{
        FromRequestParts, Path, Query, RawQuery, State,
        rejection::{PathRejection, QueryRejection},
    },
    http::request::Parts,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::{PgConnection, Postgres, Transaction};

use super::page_body::{trim, unwritable};
use super::{
    AdminHttpError, AdminPeer, AdminState, error::from_operation_read, write::begin_bounded,
};
use crate::jwk::base64url;
use crate::operation::{
    ApprovalScope, OperationReadError, OperationRecord, PendingOperation, canonical_plan,
    list_operations_in, microseconds_since_epoch, read_operation_in,
};
use crate::persistence::registry::{
    AdminRole, JsonObject, OperatorRequest, OperatorScope, Page, RegistryError,
    authenticate_operator, authorize_any_binding, authorize_operator, get_administrative_operation,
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
    /// The operation's ID, the cursor of a page that ends with it.
    fn id(&self) -> &str {
        &self.id
    }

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

/// The answer of a dry run of a write that would go pending (T13.3;
/// docs/proposals/dry-run-and-diff.md, section 2): the operation the write
/// would store, without what names the run itself, its ID and digest.
#[derive(Debug, Serialize)]
pub(super) struct PendingPreview {
    dry_run: bool,
    mode: &'static str,
    acknowledgement_required: bool,
    operation: PreviewedOperation,
    /// The plan's members that held an ID generated by the run, each a
    /// dotted path, sorted; they are `null` in `operation.plan`.
    generated: Vec<String>,
}

#[derive(Debug, Serialize)]
struct PreviewedOperation {
    tenant_id: Option<String>,
    kind: &'static str,
    expected_revision: i64,
    expires_at: i64,
    /// Canonical plan text, as [`OperationBody`]'s, but for the `null`s.
    plan: String,
}

impl OperationBody {
    /// The preview of this operation, which a dry run read before it was
    /// rolled back: each string of the plan that is one of `ids`, the IDs the
    /// run generated, becomes `null`. `acknowledgement_required` is the
    /// handler's: whether the write is refused without
    /// `acknowledge_widening`. A plan that cannot be read back or written
    /// again is a server error.
    pub(super) fn preview(
        self,
        ids: &[String],
        acknowledgement_required: bool,
    ) -> Result<PendingPreview, RegistryError> {
        let unreadable = || {
            RegistryError::Other(sqlx::Error::Decode(
                "the previewed operation's plan has no canonical text".into(),
            ))
        };
        let mut plan: JsonObject = serde_json::from_str(&self.plan).map_err(|_| unreadable())?;
        let mut generated = Vec::new();
        for (name, value) in &mut plan {
            without_ids(value, name, ids, &mut generated);
        }
        generated.sort();
        Ok(PendingPreview {
            dry_run: true,
            mode: "pending",
            acknowledgement_required,
            operation: PreviewedOperation {
                tenant_id: self.tenant_id,
                kind: self.kind,
                expected_revision: self.expected_revision,
                expires_at: self.expires_at,
                plan: canonical_plan(&plan).map_err(|_| unreadable())?,
            },
            generated,
        })
    }
}

/// Replaces every string of `value` (at `path`) that is one of `ids` with
/// `null`, and records its path in `replaced` (a pending operation's plan
/// here, an applied write's changes in `dry_run`).
pub(super) fn without_ids(
    value: &mut Value,
    path: &str,
    ids: &[String],
    replaced: &mut Vec<String>,
) {
    match value {
        Value::String(text) if ids.contains(text) => {
            *value = Value::Null;
            replaced.push(path.to_owned());
        }
        Value::Array(items) => {
            for (index, item) in items.iter_mut().enumerate() {
                without_ids(item, &format!("{path}.{index}"), ids, replaced);
            }
        }
        Value::Object(members) => {
            for (name, member) in members {
                without_ids(member, &format!("{path}.{name}"), ids, replaced);
            }
        }
        _ => {}
    }
}

/// One page of a list: the operations, and the cursor of the next page
/// (the last ID) when an open operation the caller may read follows the
/// last one listed, else `null`. As the keyset versions read and the trust
/// sources list, a full page with nothing behind it has `next` `null`, and
/// a short page is not the last unless `next` is `null` (the page is also
/// cut by [`OPERATIONS_PAGE_BUDGET`]).
#[derive(Debug, Serialize)]
pub(super) struct PageBody {
    operations: Vec<OperationBody>,
    next: Option<String>,
}

/// The page budget of the operation lists: 1 MiB, the most bytes a page
/// body holds, measured as [`trimmed`] writes it, except a page of one
/// operation, listed alone whatever its size. The same number
/// bounds what [`list_operations_in`] fetches, by PostgreSQL's estimate of
/// each operation. A plan has no bound of its own in the database (only
/// the write bodies bound it, up to 128 KiB for a keyset version create,
/// whose plan holds the key set's projection), so 500 operations could
/// otherwise make a page of tens of MiB.
pub(super) const OPERATIONS_PAGE_BUDGET: usize = 1_048_576;

/// The bytes of a page body besides its operations, the commas between
/// them and its `next`: `{"operations":[` (15), `],"next":` (9) and `}`
/// (1).
const PAGE_ENVELOPE: usize = 25;

/// The page of `operations`, the fetched operations by ID, where `more`
/// says whether an operation follows the last of them: the leading
/// operations whose page body, `{"operations":[<e1>,...],"next":<n>}` with
/// each element and `<n>` measured as written, is at most `budget` bytes,
/// but always the first, and `next` the last listed ID exactly when an
/// operation follows it ([`trim`]).
fn trimmed(
    operations: Vec<OperationBody>,
    more: bool,
    budget: usize,
) -> Result<PageBody, serde_json::Error> {
    let (operations, next) = trim(operations, more, (budget, PAGE_ENVELOPE), OperationBody::id)?;
    Ok(PageBody { operations, next })
}

/// The query of a list: `limit` (clamped to `1..=500`, [`Page`]) and the
/// cursor `after`, the last ID of the previous page. Any other parameter,
/// a repeated one, a `limit` that is not a `u32`, percent-encoded bytes that
/// are not UTF-8 and a cursor with a NUL character are 400
/// `invalid_request`.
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

/// A list handler's query, the argument of [`list_query`]: the parsed
/// [`Query`] and the query string as sent ([`RawQuery`]), since the parser
/// decodes percent-encoded bytes that are not UTF-8 lossily, to U+FFFD.
/// Taking it never fails; [`list_query`] refuses.
pub(super) struct ListParams {
    raw: Option<String>,
    parsed: Result<Query<ListQuery>, QueryRejection>,
}

impl<S: Send + Sync> FromRequestParts<S> for ListParams {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let RawQuery(raw) = RawQuery::from_request_parts(parts, state).await?;
        let parsed = Query::from_request_parts(parts, state).await;
        Ok(Self { raw, parsed })
    }
}

/// Whether `query`, its `%XX` escapes decoded to their bytes (any other `%`
/// kept as it is, as the query parser keeps it), is UTF-8. The delimiters
/// between parameters are ASCII, which completes no byte sequence, so the
/// whole string is UTF-8 exactly when every name and value is.
fn decodes_to_utf8(query: &str) -> bool {
    let digit = |byte: u8| char::from(byte).to_digit(16);
    let mut rest = query.as_bytes();
    let mut decoded = Vec::with_capacity(rest.len());
    while let Some((&first, tail)) = rest.split_first() {
        let escaped = match (first, tail) {
            (b'%', &[high, low, ..]) => digit(high)
                .zip(digit(low))
                .and_then(|(high, low)| u8::try_from(high * 16 + low).ok()),
            _ => None,
        };
        rest = match escaped {
            Some(byte) => {
                decoded.push(byte);
                &tail[2..]
            }
            None => {
                decoded.push(first);
                tail
            }
        };
    }
    std::str::from_utf8(&decoded).is_ok()
}

/// The query, or 400 `invalid_request`: every list takes this one, the
/// operation lists, the operator lists (`operators`), the keyset versions
/// read (`keysets`), the trust sources list (`sources`), the egress
/// allowlist list (`egress`), the resource server list
/// (`resource_servers`), the tenant assignment list (`assignments`), the
/// resource action list (`actions`), the checker list (`checkers`), the
/// tenant list (`tenants`), the principal list (`principals`), the
/// service identity list (`services`), the principal binding list
/// (`bindings`) and the service grant list (`grants`).
pub(super) fn list_query(params: ListParams) -> Result<ListQuery, AdminHttpError> {
    let ListParams { raw, parsed } = params;
    if !raw.as_deref().is_none_or(decodes_to_utf8) {
        return Err(AdminHttpError::INVALID_REQUEST);
    }
    let Ok(Query(query)) = parsed else {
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
    read_as_one_of(state, peer, &[(scope, role)]).await
}

/// [`read_as`] over a set of roles, the read class of a route that more
/// than one role may read (the tenant read, `tenants`; proposal
/// `docs/proposals/workload-admin-routes.md`, "The tenant read class",
/// OQ-WR-6): the caller holds an enabled binding of one of `roles`, each a
/// role in its scope, as [`authorize_operator`] finds it (a binding on a
/// disabled tenant counts: it reads no tenant row). The anchored check
/// first ([`bounded_read`]), then the bindings in the order given, the
/// first hit ending the lookup, then 401 for a credential that
/// authenticates no one and 403 for a usable one with none of them, all
/// before any row is read.
pub(super) async fn read_as_one_of(
    state: &AdminState,
    peer: &AdminPeer,
    roles: &[(OperatorScope<'_>, AdminRole)],
) -> Result<Transaction<'static, Postgres>, AdminHttpError> {
    // The anchor (in `bounded_read`) before the binding, which could answer
    // 200 or 403.
    let mut transaction = bounded_read(state, peer).await?;
    authorized(&mut transaction, peer.public_identity(), roles).await?;
    Ok(transaction)
}

/// [`read_as_one_of`]'s authorization, on `connection`: the bindings of
/// `public_identity` in the order given, the first hit ending the lookup,
/// then 401 for a credential that authenticates no one and 403 for a usable
/// one with none of them. A dry run (`dry_run`) authorizes the reads of the
/// rows it shows with it, in the write's transaction.
pub(super) async fn authorized(
    connection: &mut PgConnection,
    public_identity: &str,
    roles: &[(OperatorScope<'_>, AdminRole)],
) -> Result<(), AdminHttpError> {
    for (scope, role) in roles {
        let request = OperatorRequest {
            public_identity,
            scope: *scope,
            role: *role,
        };
        if authorize_operator(&mut *connection, &request)
            .await
            .map_err(store)?
            .is_some()
        {
            return Ok(());
        }
    }
    Err(refusal(connection, public_identity).await)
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
    Err(refusal(&mut transaction, peer.public_identity()).await)
}

/// The answer to a caller the read's authorization refused, in the read's
/// transaction: 403 for a usable credential, 401 for one that
/// authenticates no one ([`authenticate_operator`]); a store failure maps
/// as [`store`] maps it.
async fn refusal(connection: &mut PgConnection, public_identity: &str) -> AdminHttpError {
    match authenticate_operator(&mut *connection, public_identity).await {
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
/// else `None` (the operator and egress lists; the operation lists, the
/// keyset versions read and the trust sources list set it only when a row
/// follows, [`trim`]).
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
/// page ([`list_operations_in`]), bounded by [`OPERATIONS_PAGE_BUDGET`].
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

/// One page of the open operations of the path, bounded by `limit` and by
/// [`OPERATIONS_PAGE_BUDGET`]: [`list_operations_in`] fetches the
/// operations that PostgreSQL's estimate fits in it, then [`trimmed`]
/// leaves out the trailing ones the page body as written does not fit;
/// `next` is set exactly when an operation follows the page's last.
async fn list(
    state: &AdminState,
    peer: &AdminPeer,
    scope: ApprovalScope<'_>,
    query: ListParams,
) -> Result<Json<PageBody>, AdminHttpError> {
    let query = list_query(query)?;
    let page = query.page();
    let mut transaction = bounded_read(state, peer).await?;
    let fetch_budget = i64::try_from(OPERATIONS_PAGE_BUDGET).unwrap_or(i64::MAX);
    let fetched = list_operations_in(
        &mut transaction,
        peer.public_identity(),
        scope,
        state.clock.now(),
        page,
        fetch_budget,
    )
    .await
    .map_err(|err| failed(&err))?;
    end_read(transaction).await?;
    let (records, more) = fetched.records().map_err(|err| failed(&err))?;
    let operations = records.into_iter().map(OperationBody::from).collect();
    let page = trimmed(operations, more, OPERATIONS_PAGE_BUDGET).map_err(unwritable)?;
    Ok(Json(page))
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
    query: ListParams,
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
    query: ListParams,
) -> Result<Json<PageBody>, AdminHttpError> {
    let Ok(Path(tenant_id)) = path else {
        return Err(AdminHttpError::INVALID_REQUEST);
    };
    list(&state, &peer, ApprovalScope::Tenant(&tenant_id), query).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::operation::RenderedOperation;

    /// A query is refused when its escapes decode to bytes that are not
    /// UTF-8, U+FFFD sent as itself is not, and a `%` that starts no escape
    /// is kept.
    #[test]
    fn a_query_must_decode_to_utf8() {
        for query in [
            "",
            "after=a",
            "after=%EF%BF%BD",
            "after=%C3%A9",
            "a=%",
            "a=%F",
            "a=%zz",
        ] {
            assert!(decodes_to_utf8(query), "{query}");
        }
        for query in [
            "after=%FF",
            "after=%ff",
            "after=a%C3",
            "after=%C3&limit=%A9",
            "%80=1",
        ] {
            assert!(!decodes_to_utf8(query), "{query}");
        }
    }

    /// The operation `n` of a page: an ID with a character JSON escapes
    /// that grows with `n`, and a plan whose text holds a pad of `pad`
    /// bytes and quotes, which the page writes escaped.
    fn page_operation(n: usize, pad: usize) -> OperationBody {
        OperationBody {
            id: format!("op_\\{}{n}", "a".repeat(n)),
            tenant_id: Some("ten_a".into()),
            actor_id: "adm_trust_a".into(),
            kind: "trust_source_create",
            request_digest: "A".repeat(43),
            expected_revision: 3,
            expires_at: 1_790_086_400_123_456,
            plan: format!(
                "{{\"pad\":\"{}\",\"requester_credential_id\":\"crd_1\"}}",
                "x".repeat(pad)
            ),
            outcome: "pending".into(),
            revision: 1,
        }
    }

    /// A preview drops the ID, the digest, the requester, the outcome and the
    /// revision, and nulls in the plan each string that is a generated ID, at
    /// any depth, and no other.
    #[test]
    fn a_preview_holds_no_generated_id() {
        let mut operation = page_operation(0, 0);
        operation.plan = concat!(
            r#"{"binding_id":"bnd_new","list":["bnd_old","bnd_new"],"#,
            r#""note":"bnd_new-x","object":{"id":"bnd_new","n":3}}"#
        )
        .into();
        let ids = ["bnd_new".to_owned(), "evt_1".to_owned()];
        let preview = serde_json::to_value(operation.preview(&ids, true).unwrap()).unwrap();
        assert_eq!(
            preview,
            serde_json::json!({
                "dry_run": true,
                "mode": "pending",
                "acknowledgement_required": true,
                "operation": {
                    "tenant_id": "ten_a",
                    "kind": "trust_source_create",
                    "expected_revision": 3,
                    "expires_at": 1_790_086_400_123_456_i64,
                    "plan": concat!(
                        r#"{"binding_id":null,"list":["bnd_old",null],"#,
                        r#""note":"bnd_new-x","object":{"id":null,"n":3}}"#
                    ),
                },
                "generated": ["binding_id", "list.1", "object.id"],
            })
        );
        // The handler says whether the write needs the acknowledgement (a
        // policy toggle to `true` does not).
        let mut operation = page_operation(0, 0);
        operation.plan = r#"{"widening_second_approver":true}"#.into();
        let preview = operation.preview(&ids, false).unwrap();
        assert!(!preview.acknowledgement_required);
    }

    /// The size bound of a pending operation measures the operation as this
    /// read writes it: the same members, so the same bytes, the escaping of
    /// the plan's canonical text included.
    #[test]
    fn the_size_bound_measures_the_operation_as_written() {
        let operation = page_operation(3, 40);
        let plan = "{\"a\":\"\\\"\\\\\\u0001\u{e9}\",\"pad\":\"x\"}".to_owned();
        let operation = OperationBody { plan, ..operation };
        let rendered = RenderedOperation {
            id: &operation.id,
            tenant_id: operation.tenant_id.as_deref(),
            actor_id: &operation.actor_id,
            kind: operation.kind,
            request_digest: operation.request_digest.clone(),
            expected_revision: operation.expected_revision,
            expires_at: operation.expires_at,
            plan: &operation.plan,
            outcome: &operation.outcome,
            revision: operation.revision,
        };
        assert_eq!(
            rendered.encoded_len(),
            serde_json::to_vec(&operation).unwrap().len()
        );
        assert_eq!(
            serde_json::to_value(&rendered).unwrap(),
            serde_json::to_value(&operation).unwrap()
        );
    }

    /// The written length of the page body of `operations` with `next`.
    fn written(operations: Vec<OperationBody>, next: Option<String>) -> usize {
        serde_json::to_vec(&PageBody { operations, next })
            .unwrap()
            .len()
    }

    /// For every budget at, one byte below and one byte above each
    /// prefix's written body of `operations()`, the page is that prefix,
    /// written exactly as measured, and its `next` is its last ID exactly
    /// when an operation follows it (one left out, or `more`).
    fn assert_pages_fit(operations: &dyn Fn() -> Vec<OperationBody>) {
        let count = operations().len();
        let ids: Vec<String> = operations().iter().map(|op| op.id.clone()).collect();
        for more in [false, true] {
            let prefix = |taken: usize| {
                let next = (more || taken < count).then(|| ids[taken - 1].clone());
                written(operations().into_iter().take(taken).collect(), next)
            };
            let lens: Vec<usize> = (1..=count).map(prefix).collect();
            let budgets = lens.iter().flat_map(|len| [len - 1, *len, len + 1]);
            for budget in budgets.chain([0, PAGE_ENVELOPE, usize::MAX]) {
                let expected = (1..=count)
                    .filter(|taken| lens[taken - 1] <= budget)
                    .max()
                    .unwrap_or(1);
                let page = trimmed(operations(), more, budget).unwrap();
                let body = serde_json::to_vec(&page).unwrap().len();
                assert_eq!(page.operations.len(), expected, "{more} {budget}");
                assert_eq!(body, lens[expected - 1], "{more} {budget}");
                assert!(expected == 1 || body <= budget, "{more} {budget}");
                let next = (more || expected < count).then(|| ids[expected - 1].clone());
                assert_eq!(page.next, next, "{more} {budget}");
            }
        }
    }

    /// A page holds the most leading operations whose body, as the page is
    /// written (the envelope, each element, the commas and `next`), is at
    /// most the budget, and at least the first: for every budget at, one
    /// byte below and one byte above each prefix's written body, the page
    /// is that prefix, written exactly as measured, and its `next` is its
    /// last ID exactly when an operation follows it (one left out, or
    /// `more`), so a full page with nothing behind it has `next` `null`.
    #[test]
    fn a_page_holds_the_operations_its_written_body_fits() {
        let pads = [100, 0, 300, 50, 7];
        let operations = || -> Vec<OperationBody> {
            (pads.iter().enumerate())
                .map(|(n, pad)| page_operation(n, *pad))
                .collect()
        };
        assert_pages_fit(&operations);
        // No operation: the envelope and `null`.
        let page = trimmed(Vec::new(), false, 0).unwrap();
        assert_eq!(
            serde_json::to_string(&page).unwrap(),
            r#"{"operations":[],"next":null}"#
        );
        assert_eq!(PAGE_ENVELOPE, r#"{"operations":[],"next":}"#.len());
        // The plan is written as a string, its quotes escaped.
        let one = serde_json::to_string(&page_operation(0, 0)).unwrap();
        assert!(one.contains(r#""plan":"{\"pad\":\"\","#), "{one}");
        // Everything fits: a full page is the last one unless `more`.
        let page = trimmed(operations(), false, usize::MAX).unwrap();
        assert_eq!((page.operations.len(), page.next), (5, None));
        let page = trimmed(operations(), true, usize::MAX).unwrap();
        assert_eq!(page.next.as_deref(), Some(r"op_\aaaa4"));
    }

    /// The budget is 1 MiB of the page body as written: a page of exactly
    /// 1,048,576 bytes keeps its operations, one byte more leaves out the
    /// last (and sets `next` to the one before it).
    #[test]
    fn the_page_budget_is_one_mebibyte_as_written() {
        const MIB: usize = 1_048_576;
        let base = written(vec![page_operation(0, 10), page_operation(1, 0)], None);
        let pad = MIB - base;
        let pair = |pad: usize| vec![page_operation(0, 10), page_operation(1, pad)];
        let page = trimmed(pair(pad), false, OPERATIONS_PAGE_BUDGET).unwrap();
        assert_eq!(page.operations.len(), 2, "a body of exactly 1 MiB fits");
        assert_eq!(page.next, None);
        assert_eq!(serde_json::to_vec(&page).unwrap().len(), MIB);
        let page = trimmed(pair(pad + 1), false, OPERATIONS_PAGE_BUDGET).unwrap();
        assert_eq!(page.operations.len(), 1, "one byte over 1 MiB does not");
        assert_eq!(page.next.as_deref(), Some(r"op_\0"));
        assert_eq!(OPERATIONS_PAGE_BUDGET, MIB);
    }

    /// A page of one operation is listed alone whatever its size, even
    /// over the budget: with `next` `null` when nothing follows it,
    /// and with its ID when one does (fetched and left out, or `more`).
    #[test]
    fn a_single_operation_over_the_budget_is_listed_alone() {
        let big = || page_operation(0, OPERATIONS_PAGE_BUDGET);
        for (operations, more, next) in [
            (vec![big()], false, None),
            (vec![big()], true, Some(r"op_\0")),
            (vec![big(), page_operation(1, 0)], false, Some(r"op_\0")),
        ] {
            let page = trimmed(operations, more, OPERATIONS_PAGE_BUDGET).unwrap();
            assert_eq!(page.operations.len(), 1, "{more}");
            assert_eq!(page.next.as_deref(), next, "{more}");
            assert!(serde_json::to_vec(&page).unwrap().len() > OPERATIONS_PAGE_BUDGET);
        }
    }

    /// The shared bodies of the remote operator client
    /// (`operator/tests/fixtures/admin_bodies.v1.json`), parsed.
    pub(in crate::admin_http) fn shared_bodies() -> serde_json::Value {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../operator/tests/fixtures/admin_bodies.v1.json"
        );
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    /// The shared body `name`, the exact text the client parses.
    pub(in crate::admin_http) fn shared_body(name: &str) -> String {
        shared_bodies()["bodies"][name]
            .as_str()
            .unwrap_or_else(|| panic!("no shared body {name}"))
            .to_owned()
    }

    /// The operation `id` of `tenant_id` (the instance's when `None`) with
    /// `plan`, its `request_digest` the real digest of its envelope and its
    /// `plan` the plan's canonical text, as the reads write it.
    fn shared_operation(
        id: &str,
        tenant_id: Option<&str>,
        kind: crate::operation::OperationKind,
        plan: &serde_json::Value,
    ) -> OperationBody {
        shared_operation_at(id, tenant_id, kind, 7, plan)
    }

    /// [`shared_operation`] at `expected_revision`.
    fn shared_operation_at(
        id: &str,
        tenant_id: Option<&str>,
        kind: crate::operation::OperationKind,
        expected_revision: i64,
        plan: &serde_json::Value,
    ) -> OperationBody {
        let serde_json::Value::Object(plan) = plan else {
            panic!("a plan is an object");
        };
        let envelope = crate::operation::DigestEnvelope {
            id,
            tenant_id,
            actor_id: "adm_requester",
            kind: kind.as_str(),
            expected_revision,
            expires_at_us: 1_790_086_400_123_456,
            plan,
        };
        OperationBody::from(OperationRecord {
            id: id.to_owned(),
            tenant_id: tenant_id.map(str::to_owned),
            actor_id: "adm_requester".to_owned(),
            kind,
            request_digest: envelope.digest().unwrap(),
            expected_revision,
            expires_at_us: 1_790_086_400_123_456,
            plan: canonical_plan(plan).unwrap(),
            outcome: "pending".to_owned(),
            revision: 1,
        })
    }

    /// The remote operator client's shared bodies are, byte for byte, what
    /// the reads write: an instance operation, a tenant's (its plan with
    /// characters the writer escapes, a non-ASCII one and an integer past
    /// 2^53), each with the real digest of its envelope, a trust source,
    /// two keyset versions, the instance security policy and a pending
    /// toggle of it, an egress allowlist entry and a page of two, the same
    /// two as the tenant view pages them, a
    /// pending egress allowlist create and enable, an operator, a
    /// credential, two role bindings and a page of each, a pending role
    /// binding create and enable, a resource server and a tenant
    /// assignment each as a create and as the short disable (its
    /// `constraint_versions` unrendered) answer it, an action as a create
    /// answers it, a checker as a create answers it and with a tenant set,
    /// a tenant as a create and as a disable answer it, and a workload
    /// principal as a create and a service principal as a disable answer
    /// them, a service identity as a create answers it and unrendered, and
    /// a pending principal binding create (its plan's trust source, one the
    /// table can store, and workload principal complete, the source's `proof_bounds` its
    /// `jsonb` text) and the binding its approve answers, and three service
    /// grants as a read answers them: a delegation, a direct one unrendered
    /// and an impersonation that waits for reapproval, a pending service
    /// grant create and audience addition, and a trust keyset as a create
    /// and as an update to disabled answer it, with a pending keyset create
    /// and re-enable, and an issuer key as an enrollment and as a promotion
    /// answer it (`operator/tests/remote/reads.rs` parses the same
    /// text). Byte for
    /// byte, so a change of the member order fails here before every client
    /// read of the object does.
    #[test]
    fn the_shared_bodies_are_the_serializers_output() {
        use std::time::{Duration, UNIX_EPOCH};

        use crate::admin_http::objects::{
            CredentialObject, CredentialSummaryObject, EgressEntryObject, EgressViewObject,
            KeysetVersionObject, OperatorObject, PolicyObject, RoleBindingObject, SourceObject,
        };
        use crate::operation::OperationKind;
        use crate::persistence::registry::{
            AdminCredential, AdminCredentialSummary, AdminIdentity, AdminRole, AdminRoleBinding,
            AssertionProfile, EgressAllowlistEntry, EgressPurpose, InstanceSecurityPolicy,
            ReplayMode, Status, TrustKeysetVersion, TrustSource, TrustSourceKind,
        };
        let instance = shared_operation(
            "op_instance_1",
            None,
            OperationKind::InstanceSecurityPolicyUpdate,
            &serde_json::json!({
                "widening_second_approver": true,
                "requester_credential_id": "crd_1",
            }),
        );
        let tenant = shared_operation(
            "op_tenant_1",
            Some("ten_a"),
            OperationKind::TrustSourceUpdate,
            &serde_json::json!({
                "source_id": "tsrc_1",
                "name": "a\"b\\c\u{1}\u{e9}\n/",
                "max": 9_223_372_036_854_775_807_i64,
                "list": [1, -2, null, false, {"z": "", "a": []}],
            }),
        );
        let source_row = TrustSource {
            id: "tsrc_1".into(),
            tenant_id: "ten_a".into(),
            name: "jwks \u{e9}\t\"q\"".into(),
            kind: TrustSourceKind::UploadedJwks,
            exact_issuer: "https://issuer.example/a".into(),
            discovery_url: None,
            jwks_keyset_id: Some("tks_1".into()),
            cluster_id: None,
            token_review_endpoint: None,
            ca_bundle_ref: None,
            ca_fingerprint: None,
            reviewer_credential_ref: None,
            review_timeout_ms: None,
            audiences: vec!["aud_a".into(), "aud\u{1f}b".into()],
            algorithms: Some(vec!["EdDSA".into(), "ES256".into()]),
            proof_bounds: match serde_json::json!({"max_age_s": 60, "ratio": 1.5, "n": [true]}) {
                serde_json::Value::Object(members) => members,
                _ => unreachable!(),
            },
            assertion_profile: AssertionProfile::ReusableJwt,
            stale_revocation_acknowledged: Some(false),
            replay_mode: ReplayMode::SingleUse,
            status: Status::Disabled,
            revision: 4,
        };
        let source = SourceObject::from(source_row.clone());
        // Two keyset versions, as the versions read and every keyset write
        // answer them (members in the struct's order, byte for byte): one
        // expiring, enabled, its provenance with a non-ASCII character and
        // a fraction; one with no expiry, before the epoch, disabled.
        let members = |value: serde_json::Value| match value {
            serde_json::Value::Object(members) => members,
            _ => unreachable!(),
        };
        let version = |id: &str| TrustKeysetVersion {
            id: id.into(),
            tenant_id: "ten_a".into(),
            keyset_id: "tks_1".into(),
            public_jwks: members(serde_json::json!({"keys": [{"kty": "OKP"}]})),
            fingerprint: "KdhlAvrlHud3YjoWXwmgQ4H3QueXYfbQ0U0leG13PZI".into(),
            effective_at: UNIX_EPOCH + Duration::from_micros(1_767_225_600_000_000),
            expires_at: Some(UNIX_EPOCH + Duration::from_micros(1_798_761_600_123_456)),
            status: Status::Enabled,
            provenance: members(serde_json::json!({"n": [1.5, null, {}], "by": "operator \u{e9}"})),
            revision: 2,
        };
        let expiring = KeysetVersionObject::try_from(version("tkv_1")).unwrap();
        let open = KeysetVersionObject::try_from(TrustKeysetVersion {
            effective_at: UNIX_EPOCH - Duration::from_micros(5),
            expires_at: None,
            status: Status::Disabled,
            provenance: serde_json::Map::new(),
            revision: 1,
            ..version("tkv_2")
        })
        .unwrap();
        // The instance security policy, as its read and an applied toggle
        // answer it (the client's CLI tests' instance ID, revision 8: one
        // past the operations' expected revision 7), and a pending toggle to
        // `false`.
        let policy = PolicyObject::try_from(InstanceSecurityPolicy {
            instance_id: "019a9f3c-5b2e-7c41-9d8e-0000000c1001".into(),
            widening_second_approver: true,
            single_actor_mode: true,
            audit_sink_config_digest: Some(vec![0x0a, 0x1b, 0xff]),
            audit_sink_validated_at: Some(
                UNIX_EPOCH + Duration::from_micros(1_790_086_400_123_456),
            ),
            revision: 8,
        })
        .unwrap();
        let policy_open = shared_operation(
            "op_policy_1",
            None,
            OperationKind::InstanceSecurityPolicyUpdate,
            &serde_json::json!({
                "widening_second_approver": false,
                "requester_credential_id": "crd_2",
            }),
        );
        // An egress allowlist entry, as its read and the list answer it (its
        // destination with characters the writer escapes and a non-ASCII
        // one), and a page of two entries with `next` set, as the list
        // writes a full page.
        let egress = |id: &str, purpose, destination: &str, status, revision| {
            EgressEntryObject::from(EgressAllowlistEntry {
                id: id.into(),
                purpose,
                exact_destination: destination.into(),
                status,
                revision,
            })
        };
        let egress_entry = egress(
            "egr_1",
            EgressPurpose::Jwks,
            "https://jwks.example/k\u{e9}ys?a=\"b\"&c=\\d",
            Status::Enabled,
            3,
        );
        let egress_page = crate::admin_http::egress::tests::page(
            vec![
                egress(
                    "egr_1",
                    EgressPurpose::OidcDiscovery,
                    "https://issuer.example/.well-known/openid-configuration",
                    Status::Disabled,
                    1,
                ),
                egress(
                    "egr_2",
                    EgressPurpose::TokenReview,
                    "https://k8s.example/apis/authentication.k8s.io/v1/tokenreviews",
                    Status::Enabled,
                    2,
                ),
            ],
            Some("egr_2".into()),
        );
        // The same two entries as the tenant view pages them, without their
        // revisions.
        let view = |id: &str, purpose, destination: &str, status| {
            EgressViewObject::from(EgressAllowlistEntry {
                id: id.into(),
                purpose,
                exact_destination: destination.into(),
                status,
                revision: 1,
            })
        };
        let tenant_egress_page = crate::admin_http::egress::tests::view_page(
            vec![
                view(
                    "egr_1",
                    EgressPurpose::OidcDiscovery,
                    "https://issuer.example/.well-known/openid-configuration",
                    Status::Disabled,
                ),
                view(
                    "egr_2",
                    EgressPurpose::TokenReview,
                    "https://k8s.example/apis/authentication.k8s.io/v1/tokenreviews",
                    Status::Enabled,
                ),
            ],
            Some("egr_2".into()),
        );
        // A pending egress allowlist create (a destination the service's
        // rule takes, as every queued create's) and a pending enable of the
        // page's disabled `egr_1` at its revision 1, each plan the
        // service's own five members.
        let egress_plan = |entry_id: &str, purpose, destination: &str, status, credential: &str| {
            assert!(
                crate::admin::is_valid_destination(destination),
                "{destination}"
            );
            serde_json::Value::Object(
                crate::operation::egress_plan::EgressEntryPlan {
                    requester_credential_id: credential.into(),
                    entry_id: entry_id.into(),
                    entry: crate::admin::EgressEntryCreate {
                        purpose,
                        exact_destination: destination.into(),
                        status,
                    },
                }
                .to_plan(),
            )
        };
        let egress_create = shared_operation_at(
            "op_egress_1",
            None,
            OperationKind::EgressAllowlistEntryCreate,
            0,
            &egress_plan(
                "egr_3",
                EgressPurpose::Jwks,
                "https://jwks.example/.well-known/jwks.json",
                Status::Enabled,
                "crd_3",
            ),
        );
        let egress_enable = shared_operation_at(
            "op_egress_2",
            None,
            OperationKind::EgressAllowlistEntryEnable,
            1,
            &egress_plan(
                "egr_1",
                EgressPurpose::OidcDiscovery,
                "https://issuer.example/.well-known/openid-configuration",
                Status::Disabled,
                "crd_3",
            ),
        );
        // The operator reads (S9b PR 5a): an operator and a page of two
        // with `next` set, as the list writes a full page at limit 2; a
        // revoked credential, whole, its trust anchor reference with
        // characters the writer escapes and a non-ASCII one, and a last
        // page of two summaries of the same operator (`next` null); an
        // instance and a tenant role binding, and a full page of two at
        // limit 2.
        let at = |micros| UNIX_EPOCH + Duration::from_micros(micros);
        let operator = |id: &str, status| {
            OperatorObject::try_from(AdminIdentity {
                id: id.into(),
                status,
                created_at: at(1_790_000_000_123_456),
            })
            .unwrap()
        };
        let summary = |id: &str, status, revoked_at| {
            CredentialSummaryObject::try_from(AdminCredentialSummary {
                id: id.into(),
                admin_id: "adm_1".into(),
                status,
                revoked_at,
            })
            .unwrap()
        };
        let binding = |id: &str, role, tenant_id: Option<&str>, status, revision| {
            RoleBindingObject::from(AdminRoleBinding {
                id: id.into(),
                admin_id: "adm_1".into(),
                role,
                tenant_id: tenant_id.map(Into::into),
                status,
                revision,
            })
        };
        let operator_one = operator("adm_1", Status::Enabled);
        // The operator as its disable answers it (S9b PR 5c); the revoked
        // `credential` below is what a revocation answers.
        let operator_disabled = operator("adm_1", Status::Disabled);
        let operators_page = crate::admin_http::operators::tests::operators_page(
            vec![
                operator("adm_1", Status::Enabled),
                operator("adm_2", Status::Disabled),
            ],
            Some("adm_2".into()),
        );
        let credential = CredentialObject::try_from(AdminCredential {
            id: "crd_1".into(),
            admin_id: "adm_1".into(),
            public_identity:
                "spki-sha256:280292eab9838fde657039d990410c3525af3bcf2882b2cbee438d905d6e877f"
                    .into(),
            trust_anchor_ref: "deployment/operator-c\u{e9}a?a=\"b\"&c=\\d".into(),
            status: Status::Disabled,
            revoked_at: Some(at(1_790_000_000_654_321)),
        })
        .unwrap();
        let credentials_page = crate::admin_http::operators::tests::credentials_page(
            vec![
                summary("crd_1", Status::Disabled, Some(at(1_790_000_000_654_321))),
                summary("crd_2", Status::Enabled, None),
            ],
            None,
        );
        let role_instance = binding("arb_1", AdminRole::SecurityAdmin, None, Status::Enabled, 1);
        let role_tenant = binding(
            "arb_2",
            AdminRole::TrustAdmin,
            Some("ten_a"),
            Status::Disabled,
            4,
        );
        let roles_page = crate::admin_http::operators::tests::roles_page(
            vec![
                binding("arb_1", AdminRole::SecurityAdmin, None, Status::Enabled, 1),
                binding("arb_3", AdminRole::Auditor, None, Status::Disabled, 2),
            ],
            Some("arb_3".into()),
        );
        // A pending role binding create of the instance's scope (S9b PR 5b)
        // and a pending enable of the tenant binding `arb_2` at its revision
        // 4, each plan the service's own five members.
        let binding_plan = |binding_id: &str, role, tenant_id: Option<&str>| {
            serde_json::Value::Object(
                crate::operation::operator_plan::BindingPlan {
                    requester_credential_id: "crd_3".into(),
                    binding_id: binding_id.into(),
                    binding: crate::admin::operator::RoleBindingCreate {
                        admin_id: "adm_1".into(),
                        role,
                        tenant_id: tenant_id.map(Into::into),
                    },
                }
                .to_plan(),
            )
        };
        let binding_create = shared_operation_at(
            "op_binding_1",
            None,
            OperationKind::OperatorRoleBindingCreate,
            0,
            &binding_plan("arb_1", AdminRole::SecurityAdmin, None),
        );
        let binding_enable = shared_operation_at(
            "op_binding_2",
            None,
            OperationKind::OperatorRoleBindingEnable,
            4,
            &binding_plan("arb_2", AdminRole::TrustAdmin, Some("ten_a")),
        );
        // A pending enrollment of `adm_4` and a pending credential add to
        // `adm_1` (S9b PR 5d), each plan the service's own members, with
        // RFC 8032's first Ed25519 test key (its base64url text has a `_`
        // where the standard alphabet's has `/`) and a trust anchor reference with
        // characters the writer escapes and a non-ASCII one; then what
        // each applied write answers: the new operator with its first
        // credential, and the new credential.
        let key = crate::admin::OperatorKey {
            public_key_der: [
                &[
                    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
                ][..],
                &[
                    0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9,
                    0x64, 0x07, 0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02,
                    0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
                ][..],
            ]
            .concat(),
            trust_anchor_ref: "deployment/operator-c\u{e9}a?a=\"b\"&c=\\d".into(),
        };
        let identity_of_key =
            "spki-sha256:06e3fd8fda29bb60ab59557de61edb0aecdb231134be30e75b455f8e1b792fa9";
        assert_eq!(
            crate::identity::canonical_public_identity(&key.public_key_der)
                .unwrap()
                .as_str(),
            identity_of_key
        );
        let enroll = shared_operation_at(
            "op_enroll_1",
            None,
            OperationKind::OperatorEnroll,
            0,
            &serde_json::Value::Object(
                crate::operation::operator_plan::EnrollPlan {
                    requester_credential_id: "crd_3".into(),
                    admin_id: "adm_4".into(),
                    credential_id: "crd_4".into(),
                    credential_event_id: "evt_4".into(),
                    key: key.clone(),
                    created_at_us: 1_790_000_000_123_456,
                }
                .to_plan(),
            ),
        );
        let credential_add = shared_operation_at(
            "op_credential_1",
            None,
            OperationKind::OperatorCredentialAdd,
            0,
            &serde_json::Value::Object(
                crate::operation::operator_plan::CredentialAddPlan {
                    requester_credential_id: "crd_3".into(),
                    admin_id: "adm_1".into(),
                    credential_id: "crd_5".into(),
                    key: key.clone(),
                }
                .to_plan(),
            ),
        );
        let new_credential = |id: &str, admin_id: &str| AdminCredential {
            id: id.into(),
            admin_id: admin_id.into(),
            public_identity: identity_of_key.into(),
            trust_anchor_ref: key.trust_anchor_ref.clone(),
            status: Status::Enabled,
            revoked_at: None,
        };
        let enrolled = crate::admin_http::objects::EnrolledObject::new(
            AdminIdentity {
                id: "adm_4".into(),
                status: Status::Enabled,
                created_at: at(1_790_000_000_123_456),
            },
            new_credential("crd_4", "adm_4"),
        )
        .unwrap();
        let credential_added =
            CredentialObject::try_from(new_credential("crd_5", "adm_1")).unwrap();
        // A resource server as a create answers it, then as the short
        // disable answers it with a `constraint_versions` it cannot render.
        let server = crate::persistence::registry::ResourceServer {
            id: "rsrv_1".into(),
            audience: "https://api.example.com".into(),
            name: "API \"one\" \u{e9}".into(),
            allowed_profiles: vec![
                crate::persistence::registry::Profile::HumanSession,
                crate::persistence::registry::Profile::Wif,
            ],
            scopes: vec!["read".into(), "write:all".into()],
            constraint_versions: vec![
                serde_json::json!({"v": 1}),
                serde_json::Value::Null,
                serde_json::json!(1.844_674_407_370_955_2e19),
            ],
            status: Status::Enabled,
            revision: 1,
        };
        let server_disabled = crate::admin_http::objects::ResourceServerObject::from(
            crate::persistence::registry::Rendered {
                row: crate::persistence::registry::ResourceServer {
                    status: Status::Disabled,
                    revision: 2,
                    ..server.clone()
                },
                rendered: false,
            },
        );
        let server = crate::admin_http::objects::ResourceServerObject::from(server);
        // A tenant assignment as a create answers it (its lists with a
        // duplicate, stored as sent), then as the short disable answers it
        // with a `constraint_versions` it cannot render.
        let assignment = crate::persistence::registry::AudienceTenantAssignment {
            id: "ata_1".into(),
            resource_server_id: "rsrv_1".into(),
            tenant_id: "ten_a".into(),
            allowed_profiles: vec![
                crate::persistence::registry::Profile::Wif,
                crate::persistence::registry::Profile::HumanSession,
                crate::persistence::registry::Profile::Wif,
            ],
            allowed_scopes: vec!["write:all".into(), "read".into(), "read".into()],
            constraint_versions: vec![
                serde_json::json!({"v": 2}),
                serde_json::json!([]),
                serde_json::json!(-1.5),
            ],
            status: Status::Enabled,
            revision: 1,
        };
        let assignment_disabled = crate::admin_http::objects::AssignmentObject::from(
            crate::persistence::registry::Rendered {
                row: crate::persistence::registry::AudienceTenantAssignment {
                    status: Status::Disabled,
                    revision: 2,
                    ..assignment.clone()
                },
                rendered: false,
            },
        );
        let assignment = crate::admin_http::objects::AssignmentObject::from(assignment);
        // An action as a create answers it: its `action_name` with a
        // character the writer escapes and a non-ASCII one, its lists with
        // duplicates out of order (stored as sent).
        let action = crate::admin_http::objects::ActionObject::from(
            crate::persistence::registry::ResourceAction {
                id: "act_1".into(),
                resource_server_id: "rsrv_1".into(),
                action_name: "invoices.read\"\u{e9}".into(),
                required_scopes: vec!["write:all".into(), "read".into(), "read".into()],
                accepted_profiles: vec![
                    crate::persistence::registry::Profile::HumanCli,
                    crate::persistence::registry::Profile::Wif,
                    crate::persistence::registry::Profile::HumanCli,
                ],
                required_resource_dimensions: vec![
                    "tenant".into(),
                    "region".into(),
                    "tenant".into(),
                ],
                live_check_required: true,
                stream_capable: true,
                max_stream_duration_seconds: Some(3600),
                max_session_lease_seconds: 7,
                status: Status::Enabled,
                revision: 1,
            },
        );
        // A checker as a create answers it (an Ed25519 key, no tenant) and
        // after a rotation to a P-256 key, two tenant adds and a disable
        // (its tenant set sorted).
        let checker = |identity: &str, algorithm, tenants: &[&str], status, revision| {
            crate::admin_http::objects::CheckerObject::from(
                crate::persistence::registry::ResourceServerChecker {
                    id: "chk_1".into(),
                    resource_server_id: "rsrv_1".into(),
                    public_mtls_identity: identity.into(),
                    key_algorithm: algorithm,
                    allowed_tenant_ids: tenants.iter().map(|&tenant| tenant.into()).collect(),
                    status,
                    revision,
                },
            )
        };
        let created_checker = checker(
            "spki-sha256:06e3fd8fda29bb60ab59557de61edb0aecdb231134be30e75b455f8e1b792fa9",
            crate::persistence::registry::KeyAlgorithm::Ed25519,
            &[],
            Status::Enabled,
            1,
        );
        let checker_tenants = checker(
            "spki-sha256:5a7a78cca4a0f420d9bc62bb669c3c2759e39f723d3ae10dcbe0f0815a07ecd4",
            crate::persistence::registry::KeyAlgorithm::P256,
            &["ten_a", "ten_b"],
            Status::Disabled,
            4,
        );
        // A tenant as a create answers it (its name with a character the
        // writer escapes and a non-ASCII one, its namespace generated),
        // then as a rename and a disable answer it, with the other policy
        // mirrors.
        let tenant_row = crate::persistence::registry::Tenant {
            id: "ten_1".into(),
            name: "Tenant \"A\" \u{e9}".into(),
            secret_namespace: "tns-0123456789abcdefghjkmnpqrs".into(),
            status: Status::Enabled,
            created_at: at(1_790_000_000_123_456),
            revision: 1,
        };
        let tenant_created =
            crate::admin_http::objects::TenantObject::new(tenant_row.clone(), (false, true))
                .unwrap();
        let tenant_disabled = crate::admin_http::objects::TenantObject::new(
            crate::persistence::registry::Tenant {
                name: "Tenant B".into(),
                status: Status::Disabled,
                revision: 3,
                ..tenant_row
            },
            (true, false),
        )
        .unwrap();
        // A workload principal as a create answers it (its name with a
        // character the writer escapes, a space and a non-ASCII one), then
        // a service principal as a disable answers it.
        let principal_row = crate::persistence::registry::Principal {
            id: "wld_1".into(),
            tenant_id: "ten_a".into(),
            kind: crate::persistence::registry::PrincipalKind::Workload,
            name: "deployer \"A\" \u{e9}".into(),
            status: Status::Enabled,
            created_at: at(1_790_000_000_123_456),
            revision: 1,
        };
        let principal_created =
            crate::admin_http::objects::PrincipalObject::try_from(principal_row.clone()).unwrap();
        // A pending principal binding create of `ten_a` (S10b-8), its plan
        // the service's own ten members: the binding, a trust source the
        // table can store (the source above, which no row could hold, with
        // a plain name and audiences, `reusable` replay and no stale
        // revocation acknowledgement, as `0004_trust_binding_grant.sql`
        // requires; its `proof_bounds` as PostgreSQL writes the `jsonb`
        // text, keys shortest first, a space after each `:` and `,`) and
        // the workload principal above, each as the service reads it for
        // the plan; then the binding its approve answers.
        let new_binding = crate::persistence::registry::NewPrincipalBinding {
            id: "bnd_9".into(),
            tenant_id: "ten_a".into(),
            name: "deploy-main".into(),
            trust_source_id: "tsrc_1".into(),
            profile: crate::persistence::registry::BindingProfile::GenericProduction,
            claim_match_policy: [("aud", "x"), ("sub", "repo:o/r")]
                .into_iter()
                .map(|(claim, value)| (claim.to_owned(), value.to_owned()))
                .collect(),
            workload_principal_id: "wld_1".into(),
            status: Status::Enabled,
        };
        let source_text = crate::persistence::registry::TrustSourceText {
            source: TrustSource {
                name: "jwks-a".into(),
                audiences: vec!["aud_a".into(), "aud_b".into()],
                stale_revocation_acknowledged: None,
                replay_mode: ReplayMode::Reusable,
                proof_bounds: serde_json::Map::new(),
                ..source_row
            },
            proof_bounds: r#"{"n": [true], "ratio": 1.5, "max_age_s": 60}"#.into(),
        };
        let principal_binding_create = shared_operation_at(
            "op_pbinding_1",
            Some("ten_a"),
            OperationKind::PrincipalBindingCreate,
            0,
            &serde_json::Value::Object(
                crate::operation::binding_plan::CreateBindingPlan::new(
                    "crd_1",
                    &new_binding,
                    &source_text,
                    &principal_row,
                )
                .unwrap()
                .to_plan(),
            ),
        );
        let principal_binding = crate::admin_http::objects::PrincipalBindingObject::from(
            crate::persistence::registry::PrincipalBinding {
                id: new_binding.id,
                tenant_id: new_binding.tenant_id,
                name: new_binding.name,
                trust_source_id: new_binding.trust_source_id,
                profile: new_binding.profile,
                claim_match_policy: new_binding.claim_match_policy,
                workload_principal_id: new_binding.workload_principal_id,
                status: new_binding.status,
                revision: 1,
            },
        );
        let principal_service = crate::admin_http::objects::PrincipalObject::try_from(
            crate::persistence::registry::Principal {
                id: "svc_1".into(),
                kind: crate::persistence::registry::PrincipalKind::Service,
                name: "billing".into(),
                status: Status::Disabled,
                revision: 3,
                ..principal_row
            },
        )
        .unwrap();
        // A service identity as a create answers it (its constraints'
        // members, each a list of strings, as the writer renders them),
        // then one whose stored constraints cannot be rendered, disabled
        // with no audience.
        let identity_row = crate::persistence::registry::ServiceIdentity {
            id: "svc_1".into(),
            tenant_id: "ten_a".into(),
            name: "billing".into(),
            max_scopes: vec!["orders:read".into(), "orders:write".into()],
            max_resource_constraints: serde_json::json!({
                "region": ["eu", "us"],
                "n": ["100"],
                "limit": ["1.5"],
            })
            .as_object()
            .cloned()
            .unwrap(),
            resource_server_ids: vec!["rsrv_1".into(), "rsrv_2".into()],
            status: Status::Enabled,
            revision: 1,
        };
        let service_created = crate::admin_http::objects::ServiceObject::from(identity_row.clone());
        let service_unrendered = crate::admin_http::objects::ServiceObject::from(
            crate::persistence::registry::Rendered {
                row: crate::persistence::registry::ServiceIdentity {
                    resource_server_ids: Vec::new(),
                    status: Status::Disabled,
                    revision: 4,
                    ..identity_row
                },
                rendered: false,
            },
        );
        // Three service grants (S10b-9), each one the table stores, with
        // the names of the rows above: a delegation grant as a create answers
        // it (its constraints' members, each a list of strings, as the
        // writer renders them, a `valid_until`, default scopes, two bindings and two
        // audiences); a direct grant whose stored constraints cannot be
        // rendered, as a read answers it, disabled, its `valid_until` before
        // the epoch, no default scopes and no audience; and a dormant
        // impersonation grant, as its create answers it.
        let grant_row = crate::persistence::registry::ServiceGrant {
            id: "grnt_1".into(),
            tenant_id: "ten_a".into(),
            name: "billing-delegate".into(),
            actor_principal_id: "wld_1".into(),
            target_service_id: Some("svc_1".into()),
            mode: crate::persistence::registry::GrantMode::Delegation,
            scopes: vec!["orders:read".into(), "orders:write".into()],
            default_scopes: Some(vec!["orders:read".into()]),
            resource_constraints: serde_json::json!({
                "region": ["eu"],
                "n": ["100"],
                "limit": ["1.5"],
            })
            .as_object()
            .cloned()
            .unwrap(),
            max_ttl: 300,
            valid_until: Some(UNIX_EPOCH + Duration::from_micros(1_798_761_600_123_456)),
            status: Status::Enabled,
            activation_state: crate::persistence::registry::ActivationState::NotRequired,
            allowed_binding_ids: vec!["bnd_1".into(), "bnd_9".into()],
            resource_server_ids: vec!["rsrv_1".into(), "rsrv_2".into()],
            revision: 1,
        };
        let grant_created =
            crate::admin_http::objects::ServiceGrantObject::try_from(grant_row.clone()).unwrap();
        let grant_unrendered = crate::admin_http::objects::ServiceGrantObject::try_from(
            crate::persistence::registry::Rendered {
                row: crate::persistence::registry::ServiceGrant {
                    id: "grnt_2".into(),
                    name: "reports-direct".into(),
                    target_service_id: None,
                    mode: crate::persistence::registry::GrantMode::Direct,
                    default_scopes: None,
                    max_ttl: 1,
                    valid_until: Some(UNIX_EPOCH - Duration::from_micros(5)),
                    status: Status::Disabled,
                    allowed_binding_ids: vec!["bnd_9".into()],
                    resource_server_ids: Vec::new(),
                    revision: 4,
                    ..grant_row.clone()
                },
                rendered: false,
            },
        )
        .unwrap();
        let grant_dormant = crate::admin_http::objects::ServiceGrantObject::try_from(
            crate::persistence::registry::ServiceGrant {
                id: "grnt_3".into(),
                name: "billing-as-wld".into(),
                mode: crate::persistence::registry::GrantMode::Impersonation,
                resource_constraints: serde_json::Map::new(),
                valid_until: None,
                status: Status::Disabled,
                activation_state: crate::persistence::registry::ActivationState::RequiresReapproval,
                resource_server_ids: vec!["rsrv_1".into()],
                ..grant_row.clone()
            },
        )
        .unwrap();
        // A pending service grant create of `ten_a` (S10b-10), its plan the
        // service's own eighteen members: the delegation grant above as
        // sent (its two lists out of order), the two bindings of its actor,
        // the two resource servers (one disabled, its versions with a
        // number the writer renders in its own form) and the service
        // principal of its target, each a row the tables store, as the
        // service reads it for the plan.
        let plan_binding = |id: &str, revision| crate::persistence::registry::PrincipalBinding {
            id: id.into(),
            tenant_id: "ten_a".into(),
            name: format!("deploy-{id}"),
            trust_source_id: "tsrc_1".into(),
            profile: crate::persistence::registry::BindingProfile::GenericProduction,
            claim_match_policy: [("aud", "x"), ("sub", "repo:o/r")]
                .into_iter()
                .map(|(claim, value)| (claim.to_owned(), value.to_owned()))
                .collect(),
            workload_principal_id: "wld_1".into(),
            status: Status::Enabled,
            revision,
        };
        let plan_server = |id: &str, audience: &str, status, revision| {
            crate::persistence::registry::ResourceServer {
                id: id.into(),
                audience: audience.into(),
                name: format!("API {id}"),
                allowed_profiles: vec![crate::persistence::registry::Profile::Wif],
                scopes: vec!["orders:read".into(), "orders:write".into()],
                constraint_versions: vec![serde_json::json!({"v": 1}), serde_json::json!(1e20)],
                status,
                revision,
            }
        };
        let grant_create = shared_operation_at(
            "op_grant_1",
            Some("ten_a"),
            OperationKind::ServiceGrantCreate,
            0,
            &serde_json::Value::Object(
                crate::operation::grant_plan::CreateGrantPlan::new(
                    "crd_1",
                    &crate::persistence::registry::NewServiceGrant {
                        id: grant_row.id.clone(),
                        tenant_id: grant_row.tenant_id.clone(),
                        name: grant_row.name.clone(),
                        actor_principal_id: grant_row.actor_principal_id.clone(),
                        target_service_id: grant_row.target_service_id.clone(),
                        mode: grant_row.mode,
                        scopes: grant_row.scopes.clone(),
                        default_scopes: grant_row.default_scopes.clone(),
                        resource_constraints: grant_row.resource_constraints.clone(),
                        max_ttl: grant_row.max_ttl,
                        valid_until: grant_row.valid_until,
                        status: grant_row.status,
                        activation_state: grant_row.activation_state,
                        allowed_binding_ids: vec!["bnd_9".into(), "bnd_1".into()],
                        resource_server_ids: vec!["rsrv_2".into(), "rsrv_1".into()],
                    },
                    &crate::operation::grant_plan::CreateReferences {
                        bindings: &[plan_binding("bnd_9", 1), plan_binding("bnd_1", 3)],
                        resource_servers: &[
                            plan_server("rsrv_2", "https://two.example", Status::Disabled, 2),
                            plan_server("rsrv_1", "https://one.example", Status::Enabled, 1),
                        ],
                        service_principal: Some(&crate::persistence::registry::Principal {
                            id: "svc_1".into(),
                            tenant_id: "ten_a".into(),
                            kind: crate::persistence::registry::PrincipalKind::Service,
                            name: "billing".into(),
                            status: Status::Enabled,
                            created_at: at(1_790_000_000_123_456),
                            revision: 2,
                        }),
                    },
                )
                .unwrap()
                .to_plan(),
            ),
        );
        // A pending audience addition of `rsrv_3` to that grant at
        // revision 4 (S10b-10): its plan's stored grant and the enabled
        // assignment of `rsrv_3` to `ten_a`, as the service reads them.
        let grant_audience_add = shared_operation_at(
            "op_grant_2",
            Some("ten_a"),
            OperationKind::ServiceGrantAudienceAdd,
            4,
            &serde_json::Value::Object(
                crate::operation::grant_plan::AudienceAddPlan::new(
                    "crd_1",
                    &crate::persistence::registry::ServiceGrant {
                        revision: 4,
                        ..grant_row
                    },
                    &crate::persistence::registry::AudienceTenantAssignment {
                        id: "ata_3".into(),
                        resource_server_id: "rsrv_3".into(),
                        tenant_id: "ten_a".into(),
                        allowed_profiles: vec![crate::persistence::registry::Profile::Wif],
                        allowed_scopes: vec!["orders:read".into()],
                        constraint_versions: vec![serde_json::json!({"v": 2})],
                        status: Status::Enabled,
                        revision: 1,
                    },
                )
                .unwrap()
                .to_plan(),
            ),
        );
        // A trust keyset, the parent of its versions (IR-052), as a create
        // answers it (its name with a character the writer escapes and a
        // non-ASCII one, no space, as the table requires) and a disabled
        // one as an update answers it; then a pending create of the first
        // and a pending re-enable of the second under another name, each
        // plan as the service builds it.
        let keyset_row = crate::persistence::registry::TrustKeyset {
            id: "kset_1".into(),
            tenant_id: "ten_a".into(),
            name: "partner-\"keys\"-\u{e9}".into(),
            status: Status::Enabled,
            revision: 1,
        };
        let keyset_created = crate::admin_http::objects::KeysetObject::from(keyset_row.clone());
        let keyset_disabled = crate::admin_http::objects::KeysetObject::from(
            crate::persistence::registry::TrustKeyset {
                id: "kset_2".into(),
                tenant_id: "ten_a".into(),
                name: "legacy".into(),
                status: Status::Disabled,
                revision: 3,
            },
        );
        let keyset_create = shared_operation_at(
            "op_keyset_1",
            Some("ten_a"),
            OperationKind::TrustKeysetCreate,
            0,
            &serde_json::Value::Object(
                crate::operation::keyset_plan::CreateKeysetPlan {
                    requester_credential_id: "crd_1".into(),
                    keyset_id: keyset_row.id,
                    name: keyset_row.name,
                    status: keyset_row.status,
                }
                .to_plan(),
            ),
        );
        let keyset_enable = shared_operation_at(
            "op_keyset_2",
            Some("ten_a"),
            OperationKind::TrustKeysetEnable,
            3,
            &serde_json::Value::Object(
                crate::operation::keyset_plan::EnableKeysetPlan {
                    requester_credential_id: "crd_1".into(),
                    keyset_id: "kset_2".into(),
                    name: "legacy-2".into(),
                    prior_name: "legacy".into(),
                }
                .to_plan(),
            ),
        );
        // An issuer key (API-153) as an enrollment answers it, RFC 6979's
        // P-256 key (appendix A.2.5) an enabled standby with an end, and
        // the same key as a promotion answers a key enrolled without one.
        let issuer_row = crate::persistence::registry::IssuerKeyVersion {
            kid: "isk_1".into(),
            algorithm: "ES256".into(),
            public_key: crate::jwk::base64url::decode(
                "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEYP7UuiVanTHJYet0xjVtaMBJuJI7Yfps5mliLmDyn7Z5A_\
                 4QCLi8maQa6elWKLxk8vGyDC1-n1F3o8KU1EYimQ",
            )
            .unwrap(),
            signing_key_reference: "issuer-2.pem".into(),
            published_at: UNIX_EPOCH + Duration::from_micros(1_790_000_000_123_456),
            activate_after: UNIX_EPOCH + Duration::from_micros(1_790_000_450_123_456),
            signing_state: crate::persistence::registry::SigningState::Standby,
            valid_until: Some(UNIX_EPOCH + Duration::from_micros(1_797_776_000_123_456)),
            status: Status::Enabled,
            revision: 1,
        };
        let issuer_active = crate::persistence::registry::IssuerKeyVersion {
            signing_state: crate::persistence::registry::SigningState::Active,
            valid_until: None,
            revision: 2,
            ..issuer_row.clone()
        };
        let issuer_key = crate::admin_http::objects::IssuerKeyObject::try_from(issuer_row).unwrap();
        let issuer_key_active =
            crate::admin_http::objects::IssuerKeyObject::try_from(issuer_active).unwrap();
        for (name, written) in [
            ("operation_enroll", serde_json::to_string(&enroll)),
            (
                "operation_credential_add",
                serde_json::to_string(&credential_add),
            ),
            ("enrolled", serde_json::to_string(&enrolled)),
            ("credential_added", serde_json::to_string(&credential_added)),
            ("operator", serde_json::to_string(&operator_one)),
            (
                "operator_disabled",
                serde_json::to_string(&operator_disabled),
            ),
            ("operators_page", serde_json::to_string(&operators_page)),
            ("credential", serde_json::to_string(&credential)),
            ("credentials_page", serde_json::to_string(&credentials_page)),
            (
                "role_binding_instance",
                serde_json::to_string(&role_instance),
            ),
            ("role_binding_tenant", serde_json::to_string(&role_tenant)),
            ("operator_roles_page", serde_json::to_string(&roles_page)),
            ("operation_instance", serde_json::to_string(&instance)),
            ("operation_tenant", serde_json::to_string(&tenant)),
            ("trust_source", serde_json::to_string(&source)),
            ("keyset_version", serde_json::to_string(&expiring)),
            ("keyset_version_open", serde_json::to_string(&open)),
            ("policy", serde_json::to_string(&policy)),
            ("policy_open", serde_json::to_string(&policy_open)),
            ("egress_entry", serde_json::to_string(&egress_entry)),
            ("egress_page", serde_json::to_string(&egress_page)),
            (
                "tenant_egress_page",
                serde_json::to_string(&tenant_egress_page),
            ),
            (
                "operation_egress_create",
                serde_json::to_string(&egress_create),
            ),
            (
                "operation_egress_enable",
                serde_json::to_string(&egress_enable),
            ),
            (
                "operation_binding_create",
                serde_json::to_string(&binding_create),
            ),
            (
                "operation_binding_enable",
                serde_json::to_string(&binding_enable),
            ),
            ("resource_server", serde_json::to_string(&server)),
            (
                "resource_server_disabled",
                serde_json::to_string(&server_disabled),
            ),
            ("tenant_assignment", serde_json::to_string(&assignment)),
            (
                "tenant_assignment_disabled",
                serde_json::to_string(&assignment_disabled),
            ),
            ("action", serde_json::to_string(&action)),
            ("checker", serde_json::to_string(&created_checker)),
            ("checker_tenants", serde_json::to_string(&checker_tenants)),
            ("tenant", serde_json::to_string(&tenant_created)),
            ("tenant_disabled", serde_json::to_string(&tenant_disabled)),
            ("principal", serde_json::to_string(&principal_created)),
            (
                "principal_service",
                serde_json::to_string(&principal_service),
            ),
            ("service", serde_json::to_string(&service_created)),
            (
                "service_unrendered",
                serde_json::to_string(&service_unrendered),
            ),
            (
                "operation_principal_binding_create",
                serde_json::to_string(&principal_binding_create),
            ),
            (
                "principal_binding",
                serde_json::to_string(&principal_binding),
            ),
            ("grant", serde_json::to_string(&grant_created)),
            ("grant_unrendered", serde_json::to_string(&grant_unrendered)),
            ("grant_dormant", serde_json::to_string(&grant_dormant)),
            (
                "operation_service_grant_create",
                serde_json::to_string(&grant_create),
            ),
            (
                "operation_service_grant_audience_add",
                serde_json::to_string(&grant_audience_add),
            ),
            ("keyset", serde_json::to_string(&keyset_created)),
            ("keyset_disabled", serde_json::to_string(&keyset_disabled)),
            (
                "operation_keyset_create",
                serde_json::to_string(&keyset_create),
            ),
            (
                "operation_keyset_enable",
                serde_json::to_string(&keyset_enable),
            ),
            ("issuer_key", serde_json::to_string(&issuer_key)),
            (
                "issuer_key_active",
                serde_json::to_string(&issuer_key_active),
            ),
        ] {
            assert_eq!(written.unwrap(), shared_body(name), "{name}");
        }
    }
}
