//! The service grant routes (S10a-9): the create of a tenant's grant, its
//! update (the full replace or the short disable), its delete, the
//! additions and removals of its allowed bindings and of its audiences, the
//! page of a tenant's grants and the read of one (see the module docs of
//! [`crate::admin_http`], "Service grants").
//!
//! Every route is the tenant's `trust_admin`'s, and every route checks the
//! tenant of its path after the caller's role and before anything else, as
//! the principal, service and binding routes do ([`parent`]): a tenant that
//! does not exist is 404, and so is a grant of another tenant, or one whose
//! actor or target is not there (written past the foreign keys), the bytes
//! of a missing one. A write is the request layer ([`AdminWrite`],
//! [`parameter`], [`no_nul`], a `valid_until` out of the registry's range,
//! [`time`]), then [`run_write`] with no ID of its own; in its transaction
//! the route checks the role (403 without it), then that the tenant exists
//! (a create) or that the grant exists with its tenant, its actor and its
//! target (every other write), reading no column of any row, then calls the
//! [`crate::admin`] grant write, which takes its IDs from the state's
//! generator and decides everything else: the authorization again
//! (locked), the stored grant's checks (the revision, an impersonation
//! grant's guard, the delete's guard), the list-set bounds, the checks the
//! database applies to the caller's values alone, the class of an update
//! (disable-only or widening, from the stored row, never the caller), the
//! gate (`acknowledge_widening`, the policy row, the mode: applied at once
//! with the toggle off, or under `single_actor_mode` for a requester who
//! also holds instance `security_admin`, else a pending operation of the
//! tenant), the disabled tenant's rule, the references, the size of the
//! answered grant and the audit events. So a missing grant is 404 before
//! the library's refusals, and nothing is written.
//!
//! The create, a full replace that is not disable-only, the delete and the
//! two additions are gated: each takes the optional `acknowledge_widening`
//! and answers 201 or 200 applied, or 202 with the pending
//! `service_grant_create`, `service_grant_update`, `service_grant_delete`,
//! `service_grant_binding_add` or `service_grant_audience_add` operation,
//! read back on the tenant's operation path. A dormant impersonation create
//! (mode `impersonation`, `disabled`, `requires_reapproval`) and a
//! disable-only full replace apply at once and ignore the member; the short
//! disable and the two removals take none (API-157). A delete answers the
//! grant as it was at the expected revision; every other applied write the
//! grant at its new revision.
//!
//! A list, and a single-object read, reads in one `REPEATABLE READ`,
//! `READ ONLY` transaction: the caller's `trust_admin` binding on the path's
//! tenant (401, 403, before any row is read), then, for a list, that the
//! tenant exists and the page, and for a single read the path's check, then
//! the row, so all see one snapshot. A read answers a grant as stored, of
//! any size, its `resource_constraints` `null` when the stored value cannot
//! be rendered ([`Rendered`]); another member that does not decode is 500.

use axum::{
    Json,
    extract::{Path, State, rejection::PathRejection},
};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, Postgres, Transaction};

use super::dry_run::{Preview, Target};
use super::keysets::{WireStatus, status, time, trust_admin_read};
use super::objects::ServiceGrantObject;
use super::operations::{ListParams, OperationBody, end_read, list_query, store};
use super::operators::{admin_request, gated_in};
use super::page_body::{trim, unwritable};
use super::principals::parent;
use super::sources::{DisableBody, PatchBody, stored};
use super::write::{
    AdminWrite, RemoveBody, Runner, WRITE_BODY_LIMIT, Written, acknowledgement, no_nul, parameter,
    required,
};
use super::{AdminHttpError, AdminPeer, AdminState};
use crate::admin::{
    AdminWriteError, Audited, GrantCreate, add_service_grant_binding,
    add_service_grant_resource_server, create_service_grant, delete_service_grant,
    disable_service_grant, remove_service_grant_binding, remove_service_grant_resource_server,
    update_service_grant,
};
use crate::ids::IdKind;
use crate::operation::Gated;
use crate::persistence::registry::{
    ActivationState, GrantMode, JsonObject, Rendered, ServiceGrant, ServiceGrantChanges,
    ServiceGrantPage, TenantChild, check_tenant_child, check_tenant_row,
    get_service_grant_rendered, list_service_grant_page,
};

/// The body of a create: exactly the new grant's `name`,
/// `actor_principal_id`, `target_service_id` (`null` for a `direct`
/// grant), `mode`, `scopes`, `default_scopes` (`null` for none),
/// `resource_constraints` (a JSON object), `max_ttl` (seconds), `valid_until`
/// (whole microseconds since the Unix epoch, `null` for no end), `status`,
/// `activation_state`, `allowed_binding_ids` and `resource_server_ids`, all
/// required (the nullable ones too), and `acknowledge_widening`, which may
/// be left out (false). The tenant is the path's: a `tenant_id` member is
/// unknown (400), as are the ID (the server generates it) and `revision`.
/// `mode`, `status` and `activation_state` are their stored names.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CreateBody {
    name: String,
    actor_principal_id: String,
    #[serde(deserialize_with = "required")]
    target_service_id: Option<String>,
    #[serde(deserialize_with = "stored")]
    mode: GrantMode,
    scopes: Vec<String>,
    #[serde(deserialize_with = "required")]
    default_scopes: Option<Vec<String>>,
    resource_constraints: JsonObject,
    max_ttl: i32,
    #[serde(deserialize_with = "required")]
    valid_until: Option<i64>,
    #[serde(deserialize_with = "status")]
    status: WireStatus,
    #[serde(deserialize_with = "stored")]
    activation_state: ActivationState,
    allowed_binding_ids: Vec<String>,
    resource_server_ids: Vec<String>,
    #[serde(default)]
    acknowledge_widening: bool,
}

impl CreateBody {
    /// The create and the acknowledgement, or 400 for a `valid_until` out
    /// of the registry's range ([`time`]).
    fn into_create(self) -> Result<(GrantCreate, bool), AdminHttpError> {
        let create = GrantCreate {
            name: self.name,
            actor_principal_id: self.actor_principal_id,
            target_service_id: self.target_service_id,
            mode: self.mode,
            scopes: self.scopes,
            default_scopes: self.default_scopes,
            resource_constraints: self.resource_constraints,
            max_ttl: self.max_ttl,
            valid_until: self.valid_until.map(time).transpose()?,
            status: self.status.into(),
            activation_state: self.activation_state,
            allowed_binding_ids: self.allowed_binding_ids,
            resource_server_ids: self.resource_server_ids,
        };
        Ok((create, self.acknowledge_widening))
    }
}

/// The body of a full replace: the eight mutable members, `name`, `scopes`,
/// `default_scopes`, `resource_constraints`, `max_ttl`, `valid_until`,
/// `status` and `activation_state`, all required (a `PATCH` replaces them
/// all; the nullable ones too), `expected_revision`, required, and
/// `acknowledge_widening`, which may be left out (false) and which only a
/// widening update reads. The actor, the target, the mode and the two lists
/// do not change here, so `actor_principal_id`, `target_service_id`,
/// `mode`, `allowed_binding_ids` and `resource_server_ids` are unknown
/// members (400), as are the ID, `tenant_id` and `revision`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct UpdateBody {
    name: String,
    scopes: Vec<String>,
    #[serde(deserialize_with = "required")]
    default_scopes: Option<Vec<String>>,
    resource_constraints: JsonObject,
    max_ttl: i32,
    #[serde(deserialize_with = "required")]
    valid_until: Option<i64>,
    #[serde(deserialize_with = "status")]
    status: WireStatus,
    #[serde(deserialize_with = "stored")]
    activation_state: ActivationState,
    expected_revision: i64,
    #[serde(default)]
    acknowledge_widening: bool,
}

impl UpdateBody {
    /// The changes, the expected revision and the acknowledgement, or 400
    /// for a `valid_until` out of the registry's range ([`time`]).
    fn into_changes(self) -> Result<(ServiceGrantChanges, i64, bool), AdminHttpError> {
        let changes = ServiceGrantChanges {
            name: self.name,
            scopes: self.scopes,
            default_scopes: self.default_scopes,
            resource_constraints: self.resource_constraints,
            max_ttl: self.max_ttl,
            valid_until: self.valid_until.map(time).transpose()?,
            status: self.status.into(),
            activation_state: self.activation_state,
        };
        Ok((changes, self.expected_revision, self.acknowledge_widening))
    }
}

/// The body of a delete (API-160): exactly the grant's `expected_revision`,
/// required, and `acknowledge_widening`, which may be left out (false). Any
/// other member is unknown (400).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DeleteBody {
    expected_revision: i64,
    #[serde(default)]
    acknowledge_widening: bool,
}

/// The body of an allowed binding's addition: exactly `binding_id`, the
/// binding added (a body member: it names another object), and
/// `expected_revision`, the grant's, both required, and
/// `acknowledge_widening`, which may be left out (false).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct BindingBody {
    binding_id: String,
    expected_revision: i64,
    #[serde(default)]
    acknowledge_widening: bool,
}

/// The body of an audience's addition: exactly `resource_server_id`, the
/// audience added, and `expected_revision`, the grant's, both required, and
/// `acknowledge_widening`, which may be left out (false).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AudienceBody {
    resource_server_id: String,
    expected_revision: i64,
    #[serde(default)]
    acknowledge_widening: bool,
}

acknowledgement!(
    CreateBody,
    UpdateBody,
    DeleteBody,
    BindingBody,
    AudienceBody
);

/// The grant of a path, the object each of its writes changes (its bindings
/// and audiences' included).
fn grant(tenant_id: &str, grant_id: &str) -> Target {
    Target::Grant {
        tenant: tenant_id.to_owned(),
        grant: grant_id.to_owned(),
    }
}

/// One page of a tenant's grants: each the object a write answers, and the
/// cursor of the next page (the last ID) when one follows the last one
/// listed, else `null`. As for the tenant list, a full page with nothing
/// behind it has `next` `null`, and a short page is not the last unless
/// `next` is `null` (the page is also cut by [`GRANTS_PAGE_BUDGET`]).
#[derive(Debug, Serialize)]
pub(super) struct GrantsPage {
    grants: Vec<ServiceGrantObject>,
    next: Option<String>,
}

/// The page budget of the grant list: 1 MiB, the most bytes a page body
/// holds, measured as [`trimmed`] writes it, except a page of one grant,
/// listed alone whatever its size (public-api API-163). The same number
/// bounds what [`list_service_grant_page`] fetches, by PostgreSQL's
/// estimate of each row. A grant's scopes and `resource_constraints` have
/// no bound of their own in the database, and its two lists at most 1,024
/// members each through the service, so 500 grants, the most `limit` asks,
/// could otherwise make a page of tens of MiB.
pub(super) const GRANTS_PAGE_BUDGET: usize = 1_048_576;

/// The bytes of a page body besides its grants, the commas between them
/// and its `next`: `{"grants":[` (11), `],"next":` (9) and `}` (1).
const PAGE_ENVELOPE: usize = 21;

/// No ID of the route's own (see the module docs).
const NO_IDS: [IdKind; 0] = [];

/// The answer of a gated grant write: the applied grant, as `applied` wraps
/// it (201 for a create, 200 otherwise), or the pending operation of the
/// tenant `tenant_id` (202), read back in the write's transaction.
async fn written(
    transaction: &mut Transaction<'static, Postgres>,
    tenant_id: &str,
    gated: Gated<Audited<ServiceGrant>>,
    applied: fn(ServiceGrantObject) -> Written<ServiceGrantObject, OperationBody>,
) -> Result<Written<ServiceGrantObject, OperationBody>, AdminWriteError> {
    gated_in(transaction, Some(tenant_id), gated, |audited| {
        Ok(applied(ServiceGrantObject::try_from(audited.row)?))
    })
    .await
}

/// The answer of a direct grant write that reads the grant rendered (the
/// short disable, a removal): 200 with the grant at its new revision.
fn rendered(
    audited: Audited<Rendered<ServiceGrant>>,
) -> Result<Written<ServiceGrantObject, OperationBody>, AdminWriteError> {
    Ok(Written::Updated(ServiceGrantObject::try_from(audited.row)?))
}

/// `POST /admin/v1/tenants/{tenant}/grants`: the create of a grant of
/// `{tenant}` with its allowed bindings and audiences
/// ([`create_service_grant`]; `service_grant.create`), 201 with the grant at
/// revision 1 when it applied, 202 with the pending `service_grant_create`
/// operation otherwise. Every create is widening, a disabled one included,
/// but a dormant impersonation create, which applies at once.
pub(super) async fn create<R: Runner>(
    State(state): State<AdminState>,
    path: Result<Path<String>, PathRejection>,
    write: AdminWrite<CreateBody, WRITE_BODY_LIMIT, R>,
) -> Result<R::Answer<ServiceGrantObject, OperationBody>, AdminHttpError> {
    let AdminWrite { peer, body, .. } = write;
    let Path(tenant_id) = parameter(path)?;
    no_nul([tenant_id.as_str()])?;
    let (new, acknowledge_widening) = body.into_create()?;
    let tenant = tenant_id.clone();
    let preview =
        Preview::create(move |created: &ServiceGrantObject| vec![grant(&tenant, created.id())]);
    R::run(&state, &peer, NO_IDS, preview, |transaction, call| {
        Box::pin(async move {
            parent(transaction, call.public_identity, &tenant_id, None).await?;
            let request = admin_request(&call);
            let gated = create_service_grant(
                transaction,
                &request,
                &tenant_id,
                &new,
                acknowledge_widening,
            )
            .await?;
            written(transaction, &tenant_id, gated, Written::Created).await
        })
    })
    .await
}

/// `PATCH /admin/v1/tenants/{tenant}/grants/{grant}`: the full replace
/// ([`update_service_grant`]; `service_grant.update`, or
/// `service_grant.enable` or `.disable` when only the status changes) or
/// the short disable ([`disable_service_grant`], status-only; always
/// `service_grant.disable`). A disable-only replace (`"disabled"` and the
/// other seven members as stored) and the short disable apply at once
/// (200), in a disabled tenant too; a disable-only replace of an already
/// disabled grant changes nothing and is audited `service_grant.update`.
/// Any other replace, an enable and a write that leaves an enabled grant as
/// it is included, is widening: 200 applied or 202 with the pending
/// `service_grant_update` operation.
pub(super) async fn update<R: Runner>(
    State(state): State<AdminState>,
    path: Result<Path<(String, String)>, PathRejection>,
    write: AdminWrite<PatchBody<UpdateBody>, WRITE_BODY_LIMIT, R>,
) -> Result<R::Answer<ServiceGrantObject, OperationBody>, AdminHttpError> {
    let AdminWrite { peer, body, .. } = write;
    let Path((tenant_id, grant_id)) = parameter(path)?;
    no_nul([tenant_id.as_str(), grant_id.as_str()])?;
    let body = match body {
        PatchBody::Disable(DisableBody {
            expected_revision, ..
        }) => Err(expected_revision),
        PatchBody::Replace(body) => Ok(body.into_changes()?),
    };
    let expected_revision = match &body {
        Err(expected_revision) | Ok((_, expected_revision, _)) => *expected_revision,
    };
    let preview = Preview::update(grant(&tenant_id, &grant_id), expected_revision);
    R::run(&state, &peer, NO_IDS, preview, |transaction, call| {
        Box::pin(async move {
            let child = (TenantChild::Grant, grant_id.as_str());
            parent(transaction, call.public_identity, &tenant_id, Some(child)).await?;
            let request = admin_request(&call);
            match body {
                Err(expected_revision) => {
                    let audited = disable_service_grant(
                        transaction,
                        &request,
                        &tenant_id,
                        &grant_id,
                        expected_revision,
                    )
                    .await?;
                    rendered(audited)
                }
                Ok((changes, expected_revision, acknowledge_widening)) => {
                    let target = (tenant_id.as_str(), grant_id.as_str(), expected_revision);
                    let gated = update_service_grant(
                        transaction,
                        &request,
                        target,
                        &changes,
                        acknowledge_widening,
                    )
                    .await?;
                    written(transaction, &tenant_id, gated, Written::Updated).await
                }
            }
        })
    })
    .await
}

/// `DELETE /admin/v1/tenants/{tenant}/grants/{grant}`: the delete of a
/// disabled grant that is not an impersonation grant
/// ([`delete_service_grant`]; `service_grant.delete`), widening: 200 with
/// the grant as it was at the expected revision when it applied (a delete
/// makes no revision), 202 with the pending `service_grant_delete`
/// operation otherwise.
pub(super) async fn delete<R: Runner>(
    State(state): State<AdminState>,
    path: Result<Path<(String, String)>, PathRejection>,
    write: AdminWrite<DeleteBody, WRITE_BODY_LIMIT, R>,
) -> Result<R::Answer<ServiceGrantObject, OperationBody>, AdminHttpError> {
    let AdminWrite { peer, body, .. } = write;
    let Path((tenant_id, grant_id)) = parameter(path)?;
    no_nul([tenant_id.as_str(), grant_id.as_str()])?;
    let DeleteBody {
        expected_revision,
        acknowledge_widening,
    } = body;
    let preview = Preview::delete(grant(&tenant_id, &grant_id), expected_revision);
    R::run(&state, &peer, NO_IDS, preview, |transaction, call| {
        Box::pin(async move {
            let child = (TenantChild::Grant, grant_id.as_str());
            parent(transaction, call.public_identity, &tenant_id, Some(child)).await?;
            let request = admin_request(&call);
            let target = (tenant_id.as_str(), grant_id.as_str(), expected_revision);
            let gated =
                delete_service_grant(transaction, &request, target, acknowledge_widening).await?;
            written(transaction, &tenant_id, gated, Written::Updated).await
        })
    })
    .await
}

/// `POST /admin/v1/tenants/{tenant}/grants/{grant}/bindings`: the addition
/// of `binding_id` to the grant's allowed bindings
/// ([`add_service_grant_binding`]; `service_grant.update`), widening: 200
/// with the grant at its new revision when it applied, 202 with the pending
/// `service_grant_binding_add` operation otherwise.
pub(super) async fn add_binding<R: Runner>(
    State(state): State<AdminState>,
    path: Result<Path<(String, String)>, PathRejection>,
    write: AdminWrite<BindingBody, WRITE_BODY_LIMIT, R>,
) -> Result<R::Answer<ServiceGrantObject, OperationBody>, AdminHttpError> {
    let AdminWrite { peer, body, .. } = write;
    let Path((tenant_id, grant_id)) = parameter(path)?;
    no_nul([tenant_id.as_str(), grant_id.as_str()])?;
    let BindingBody {
        binding_id,
        expected_revision,
        acknowledge_widening,
    } = body;
    let preview = Preview::update(grant(&tenant_id, &grant_id), expected_revision);
    R::run(&state, &peer, NO_IDS, preview, |transaction, call| {
        Box::pin(async move {
            let child = (TenantChild::Grant, grant_id.as_str());
            parent(transaction, call.public_identity, &tenant_id, Some(child)).await?;
            let request = admin_request(&call);
            let target = (tenant_id.as_str(), grant_id.as_str(), expected_revision);
            let gated = add_service_grant_binding(
                transaction,
                &request,
                target,
                &binding_id,
                acknowledge_widening,
            )
            .await?;
            written(transaction, &tenant_id, gated, Written::Updated).await
        })
    })
    .await
}

/// `DELETE /admin/v1/tenants/{tenant}/grants/{grant}/bindings/{binding}`:
/// the removal of `{binding}` from the grant's allowed bindings
/// ([`remove_service_grant_binding`]; `service_grant.update`), 200 with the
/// grant at its new revision, its `resource_constraints` `null` when the
/// stored value cannot be rendered; it narrows, so it applies at once, in a
/// disabled tenant too. The grant's last binding is refused at the commit
/// (409 `conflict`).
pub(super) async fn remove_binding<R: Runner>(
    State(state): State<AdminState>,
    path: Result<Path<(String, String, String)>, PathRejection>,
    write: AdminWrite<RemoveBody, WRITE_BODY_LIMIT, R>,
) -> Result<R::Answer<ServiceGrantObject, OperationBody>, AdminHttpError> {
    let AdminWrite { peer, body, .. } = write;
    let Path((tenant_id, grant_id, binding_id)) = parameter(path)?;
    no_nul([tenant_id.as_str(), grant_id.as_str(), binding_id.as_str()])?;
    let RemoveBody { expected_revision } = body;
    let preview = Preview::update(grant(&tenant_id, &grant_id), expected_revision);
    R::run(&state, &peer, NO_IDS, preview, |transaction, call| {
        Box::pin(async move {
            let child = (TenantChild::Grant, grant_id.as_str());
            parent(transaction, call.public_identity, &tenant_id, Some(child)).await?;
            let request = admin_request(&call);
            let target = (tenant_id.as_str(), grant_id.as_str(), expected_revision);
            let audited =
                remove_service_grant_binding(transaction, &request, target, &binding_id).await?;
            rendered(audited)
        })
    })
    .await
}

/// `POST /admin/v1/tenants/{tenant}/grants/{grant}/audiences`: the
/// addition of `resource_server_id` to the grant's audiences
/// ([`add_service_grant_resource_server`]; `service_grant.update`),
/// widening: 200 with the grant at its new revision when it applied, 202
/// with the pending `service_grant_audience_add` operation otherwise.
pub(super) async fn add_audience<R: Runner>(
    State(state): State<AdminState>,
    path: Result<Path<(String, String)>, PathRejection>,
    write: AdminWrite<AudienceBody, WRITE_BODY_LIMIT, R>,
) -> Result<R::Answer<ServiceGrantObject, OperationBody>, AdminHttpError> {
    let AdminWrite { peer, body, .. } = write;
    let Path((tenant_id, grant_id)) = parameter(path)?;
    no_nul([tenant_id.as_str(), grant_id.as_str()])?;
    let AudienceBody {
        resource_server_id,
        expected_revision,
        acknowledge_widening,
    } = body;
    let preview = Preview::update(grant(&tenant_id, &grant_id), expected_revision);
    R::run(&state, &peer, NO_IDS, preview, |transaction, call| {
        Box::pin(async move {
            let child = (TenantChild::Grant, grant_id.as_str());
            parent(transaction, call.public_identity, &tenant_id, Some(child)).await?;
            let request = admin_request(&call);
            let target = (tenant_id.as_str(), grant_id.as_str(), expected_revision);
            let gated = add_service_grant_resource_server(
                transaction,
                &request,
                target,
                &resource_server_id,
                acknowledge_widening,
            )
            .await?;
            written(transaction, &tenant_id, gated, Written::Updated).await
        })
    })
    .await
}

/// `DELETE /admin/v1/tenants/{tenant}/grants/{grant}/audiences/{rs}`: the
/// removal of `{rs}` from the grant's audiences
/// ([`remove_service_grant_resource_server`]; `service_grant.update`), 200
/// with the grant at its new revision, its `resource_constraints` `null`
/// when the stored value cannot be rendered; it narrows, so it applies at
/// once, in a disabled tenant too. A grant may have no audience left.
pub(super) async fn remove_audience<R: Runner>(
    State(state): State<AdminState>,
    path: Result<Path<(String, String, String)>, PathRejection>,
    write: AdminWrite<RemoveBody, WRITE_BODY_LIMIT, R>,
) -> Result<R::Answer<ServiceGrantObject, OperationBody>, AdminHttpError> {
    let AdminWrite { peer, body, .. } = write;
    let Path((tenant_id, grant_id, server_id)) = parameter(path)?;
    no_nul([tenant_id.as_str(), grant_id.as_str(), server_id.as_str()])?;
    let RemoveBody { expected_revision } = body;
    let preview = Preview::update(grant(&tenant_id, &grant_id), expected_revision);
    R::run(&state, &peer, NO_IDS, preview, |transaction, call| {
        Box::pin(async move {
            let child = (TenantChild::Grant, grant_id.as_str());
            parent(transaction, call.public_identity, &tenant_id, Some(child)).await?;
            let request = admin_request(&call);
            let target = (tenant_id.as_str(), grant_id.as_str(), expected_revision);
            let audited =
                remove_service_grant_resource_server(transaction, &request, target, &server_id)
                    .await?;
            rendered(audited)
        })
    })
    .await
}

/// The page of `grants`, the fetched grants by ID, where `more` says
/// whether one follows the last of them: the leading ones whose page body,
/// `{"grants":[<e1>,...],"next":<n>}` with each element and `<n>` measured
/// as written, is at most `budget` bytes, but always the first, and `next`
/// the last listed ID exactly when one follows it ([`trim`]).
fn trimmed(
    grants: Vec<ServiceGrantObject>,
    more: bool,
    budget: usize,
) -> Result<GrantsPage, serde_json::Error> {
    let (grants, next) = trim(
        grants,
        more,
        (budget, PAGE_ENVELOPE),
        ServiceGrantObject::id,
    )?;
    Ok(GrantsPage { grants, next })
}

/// `GET /admin/v1/tenants/{tenant}/grants`: one page of the grants of
/// `{tenant}` by ID byte-wise, enabled and disabled alike, each as a write
/// answers it, a grant whose actor or target is not there never; a tenant
/// that does not exist is 404 (after the role, which no binding of a
/// missing tenant holds: 403 first). The page is bounded by `limit` and by
/// [`GRANTS_PAGE_BUDGET`]: [`list_service_grant_page`] fetches the rows
/// that PostgreSQL's estimate fits in it, then [`trimmed`] leaves out the
/// trailing ones the page body as written does not fit; `next` is set
/// exactly when one follows the page's last. A fetched row a member of
/// which does not decode (other than `resource_constraints`, answered
/// `null`) fails the page (500), even one the written page would leave
/// out.
pub(super) async fn list(
    peer: AdminPeer,
    State(state): State<AdminState>,
    path: Result<Path<String>, PathRejection>,
    query: ListParams,
) -> Result<Json<GrantsPage>, AdminHttpError> {
    let Path(tenant_id) = parameter(path)?;
    no_nul([tenant_id.as_str()])?;
    let query = list_query(query)?;
    let page = query.page();
    let mut transaction = trust_admin_read(&state, &peer, &tenant_id).await?;
    check_tenant_row(&mut *transaction, &tenant_id)
        .await
        .map_err(store)?;
    let fetch_budget = i64::try_from(GRANTS_PAGE_BUDGET).unwrap_or(i64::MAX);
    let ServiceGrantPage { grants, more } =
        list_service_grant_page(&mut transaction, &tenant_id, page, fetch_budget)
            .await
            .map_err(store)?;
    end_read(transaction).await?;
    let grants = grants
        .into_iter()
        .map(ServiceGrantObject::try_from)
        .collect::<Result<Vec<_>, _>>()
        .map_err(store)?;
    let page = trimmed(grants, more, GRANTS_PAGE_BUDGET).map_err(unwritable)?;
    Ok(Json(page))
}

/// `GET /admin/v1/tenants/{tenant}/grants/{grant}`: the grant, as the list
/// lists it and as its writes answer it (the bare object), of any size; a
/// tenant that does not exist, a grant that does not exist, one of another
/// tenant and one whose actor or target is not there are each 404, the
/// same bytes. [`check_tenant_child`] checks that first, reading no column,
/// so no such row is loaded.
pub(super) async fn read(
    peer: AdminPeer,
    State(state): State<AdminState>,
    path: Result<Path<(String, String)>, PathRejection>,
) -> Result<Json<ServiceGrantObject>, AdminHttpError> {
    let Path((tenant_id, grant_id)) = parameter(path)?;
    no_nul([tenant_id.as_str(), grant_id.as_str()])?;
    let mut transaction = trust_admin_read(&state, &peer, &tenant_id).await?;
    let grant = object(&mut transaction, &tenant_id, &grant_id).await?;
    end_read(transaction).await?;
    Ok(Json(grant))
}

/// The grant `grant_id` of `tenant_id` as its read answers it, 404 when the
/// tenant has no such grant.
pub(super) async fn object(
    connection: &mut PgConnection,
    tenant_id: &str,
    grant_id: &str,
) -> Result<ServiceGrantObject, AdminHttpError> {
    check_tenant_child(&mut *connection, TenantChild::Grant, tenant_id, grant_id)
        .await
        .map_err(store)?;
    let row = get_service_grant_rendered(&mut *connection, tenant_id, grant_id)
        .await
        .map_err(store)?;
    ServiceGrantObject::try_from(row).map_err(store)
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use serde_json::{Value, json};

    use super::*;
    use crate::admin_http::write::test_body::parse;
    use crate::persistence::registry::{EARLIEST_MICROSECONDS, LATEST_MICROSECONDS, Status};

    fn create_value() -> Value {
        json!({
            "name": "deploy",
            "actor_principal_id": "wld_1",
            "target_service_id": "svc_1",
            "mode": "delegation",
            "scopes": ["read", "write"],
            "default_scopes": ["read"],
            "resource_constraints": {"version": 1},
            "max_ttl": 300,
            "valid_until": 1_000_000,
            "status": "enabled",
            "activation_state": "not_required",
            "allowed_binding_ids": ["bnd_1"],
            "resource_server_ids": ["rs_1"],
        })
    }

    fn update_value() -> Value {
        json!({
            "name": "deploy-2",
            "scopes": ["read"],
            "default_scopes": null,
            "resource_constraints": {},
            "max_ttl": 60,
            "valid_until": null,
            "status": "disabled",
            "activation_state": "not_required",
            "expected_revision": 4,
        })
    }

    fn with(mut body: Value, name: &str, value: Value) -> String {
        body[name] = value;
        body.to_string()
    }

    fn without(mut body: Value, name: &str) -> String {
        body.as_object_mut().unwrap().remove(name);
        body.to_string()
    }

    fn object(value: Value) -> JsonObject {
        let Value::Object(object) = value else {
            unreachable!()
        };
        object
    }

    /// Each body takes exactly its members, the acknowledgement left out
    /// as false; a body of exactly the short disable's shape is the short
    /// disable, and any other `PATCH` body the full replace.
    #[tokio::test]
    async fn the_bodies_take_exactly_their_members() {
        let body: CreateBody = parse(&create_value().to_string()).await.unwrap();
        let (create, acknowledged) = body.into_create().unwrap();
        assert_eq!(
            create,
            GrantCreate {
                name: "deploy".into(),
                actor_principal_id: "wld_1".into(),
                target_service_id: Some("svc_1".into()),
                mode: GrantMode::Delegation,
                scopes: vec!["read".into(), "write".into()],
                default_scopes: Some(vec!["read".into()]),
                resource_constraints: object(json!({"version": 1})),
                max_ttl: 300,
                valid_until: Some(UNIX_EPOCH + Duration::from_secs(1)),
                status: Status::Enabled,
                activation_state: ActivationState::NotRequired,
                allowed_binding_ids: vec!["bnd_1".into()],
                resource_server_ids: vec!["rs_1".into()],
            }
        );
        assert!(!acknowledged);
        let direct = json!({
            "name": "d", "actor_principal_id": "wld_1", "target_service_id": null,
            "mode": "direct", "scopes": [], "default_scopes": null,
            "resource_constraints": {}, "max_ttl": 1, "valid_until": null,
            "status": "disabled", "activation_state": "not_required",
            "allowed_binding_ids": [], "resource_server_ids": [],
            "acknowledge_widening": true,
        });
        let body: CreateBody = parse(&direct.to_string()).await.unwrap();
        let (create, acknowledged) = body.into_create().unwrap();
        assert_eq!(
            (create.target_service_id, create.default_scopes),
            (None, None)
        );
        assert_eq!((create.valid_until, acknowledged), (None, true));
        let body: PatchBody<UpdateBody> = parse(&update_value().to_string()).await.unwrap();
        let PatchBody::Replace(body) = body else {
            panic!("a full replace");
        };
        let changes = ServiceGrantChanges {
            name: "deploy-2".into(),
            scopes: vec!["read".into()],
            default_scopes: None,
            resource_constraints: JsonObject::new(),
            max_ttl: 60,
            valid_until: None,
            status: Status::Disabled,
            activation_state: ActivationState::NotRequired,
        };
        assert_eq!(body.into_changes().unwrap(), (changes.clone(), 4, false));
        let acknowledged = with(update_value(), "acknowledge_widening", json!(true));
        let body: PatchBody<UpdateBody> = parse(&acknowledged).await.unwrap();
        let PatchBody::Replace(body) = body else {
            panic!("a full replace");
        };
        assert_eq!(body.into_changes().unwrap(), (changes, 4, true));
        let body: PatchBody<UpdateBody> = parse(r#"{"status":"disabled","expected_revision":7}"#)
            .await
            .unwrap();
        let PatchBody::Disable(DisableBody {
            expected_revision, ..
        }) = body
        else {
            panic!("the short disable");
        };
        assert_eq!(expected_revision, 7);
        let body: DeleteBody = parse(r#"{"expected_revision":3,"acknowledge_widening":true}"#)
            .await
            .unwrap();
        assert_eq!(
            (body.expected_revision, body.acknowledge_widening),
            (3, true)
        );
        let body: BindingBody = parse(r#"{"binding_id":"bnd_2","expected_revision":2}"#)
            .await
            .unwrap();
        assert_eq!(
            (
                body.binding_id.as_str(),
                body.expected_revision,
                body.acknowledge_widening
            ),
            ("bnd_2", 2, false)
        );
        let body: AudienceBody = parse(
            r#"{"resource_server_id":"rs_2","expected_revision":2,"acknowledge_widening":true}"#,
        )
        .await
        .unwrap();
        assert_eq!(
            (
                body.resource_server_id.as_str(),
                body.expected_revision,
                body.acknowledge_widening
            ),
            ("rs_2", 2, true)
        );
    }

    /// Every member but the acknowledgement is required, the nullable ones
    /// too; any other member is refused (the ID, the tenant, the revision,
    /// an immutable member or a list on an update); the enums are their
    /// stored names; a body is the short disable only in exactly its shape;
    /// a list-set body takes no other member.
    #[tokio::test]
    async fn a_malformed_grant_body_is_400() {
        let mut creates = Vec::new();
        for name in create_value().as_object().unwrap().keys() {
            creates.push(without(create_value(), name));
        }
        for (name, value) in [
            ("id", json!("grt_mine")),
            ("tenant_id", json!("ten_a")),
            ("revision", json!(1)),
            ("expected_revision", json!(1)),
            ("acknowledge_widening", json!("true")),
            ("acknowledge_widening", Value::Null),
            ("name", Value::Null),
            ("actor_principal_id", Value::Null),
            ("target_service_id", json!(["svc_1"])),
            ("mode", json!("Delegation")),
            ("mode", Value::Null),
            ("scopes", json!("read")),
            ("scopes", json!([1])),
            ("default_scopes", json!("read")),
            ("resource_constraints", json!([])),
            ("resource_constraints", Value::Null),
            ("max_ttl", json!(1.5)),
            ("max_ttl", json!("60")),
            ("max_ttl", json!(2_147_483_648_i64)),
            ("valid_until", json!("1")),
            ("valid_until", json!(1.5)),
            ("status", json!("Enabled")),
            ("activation_state", json!("required")),
            ("activation_state", Value::Null),
            ("allowed_binding_ids", Value::Null),
            ("resource_server_ids", json!("rs_1")),
        ] {
            creates.push(with(create_value(), name, value));
        }
        for body in creates {
            assert_eq!(
                parse::<CreateBody>(&body).await.unwrap_err(),
                AdminHttpError::INVALID_REQUEST,
                "{body}"
            );
        }
        let mut updates = Vec::new();
        for name in update_value().as_object().unwrap().keys() {
            updates.push(without(update_value(), name));
        }
        for (name, value) in [
            ("id", json!("grt_1")),
            ("tenant_id", json!("ten_a")),
            ("actor_principal_id", json!("wld_1")),
            ("target_service_id", Value::Null),
            ("mode", json!("direct")),
            ("allowed_binding_ids", json!([])),
            ("resource_server_ids", json!([])),
            ("revision", json!(4)),
            ("expected_revision", json!("4")),
            ("expected_revision", Value::Null),
            ("name", Value::Null),
            ("status", json!("retired")),
        ] {
            updates.push(with(update_value(), name, value));
        }
        updates.extend(
            [
                r#"{"status":"enabled","expected_revision":4}"#,
                r#"{"status":"disabled"}"#,
                r#"{"status":"disabled","expected_revision":4,"acknowledge_widening":false}"#,
                r#"{"status":"disabled","expected_revision":4,"name":"deploy-2"}"#,
            ]
            .map(String::from),
        );
        for body in updates {
            assert_eq!(
                parse::<PatchBody<UpdateBody>>(&body).await.unwrap_err(),
                AdminHttpError::INVALID_REQUEST,
                "{body}"
            );
        }
        for body in [
            "{}",
            r#"{"expected_revision":"3"}"#,
            r#"{"expected_revision":3,"status":"disabled"}"#,
            r#"{"expected_revision":3,"acknowledge_widening":1}"#,
        ] {
            assert_eq!(
                parse::<DeleteBody>(body).await.unwrap_err(),
                AdminHttpError::INVALID_REQUEST,
                "{body}"
            );
        }
        for body in [
            r#"{"expected_revision":3}"#,
            r#"{"binding_id":"bnd_1"}"#,
            r#"{"binding_id":null,"expected_revision":3}"#,
            r#"{"binding_id":"bnd_1","expected_revision":3,"grant_id":"grt_1"}"#,
            r#"{"binding_id":"bnd_1","expected_revision":3,"acknowledge_widening":null}"#,
        ] {
            assert_eq!(
                parse::<BindingBody>(body).await.unwrap_err(),
                AdminHttpError::INVALID_REQUEST,
                "{body}"
            );
        }
        for body in [
            r#"{"expected_revision":3}"#,
            r#"{"resource_server_id":"rs_1","expected_revision":3,"binding_id":"b"}"#,
        ] {
            assert_eq!(
                parse::<AudienceBody>(body).await.unwrap_err(),
                AdminHttpError::INVALID_REQUEST,
                "{body}"
            );
        }
        // A removal is direct: the acknowledgement is an unknown member.
        for body in [
            r#"{"expected_revision":3,"acknowledge_widening":true}"#,
            r#"{"expected_revision":3,"acknowledge_widening":false}"#,
        ] {
            assert_eq!(
                parse::<RemoveBody>(body).await.unwrap_err(),
                AdminHttpError::INVALID_REQUEST,
                "{body}"
            );
        }
    }

    /// A `valid_until` is whole microseconds within the registry's range,
    /// on the create and the full replace alike; outside it, 400 from the
    /// request's bytes.
    #[tokio::test]
    async fn a_valid_until_out_of_range_is_400() {
        for at in [EARLIEST_MICROSECONDS, 0, LATEST_MICROSECONDS] {
            let body: CreateBody = parse(&with(create_value(), "valid_until", json!(at)))
                .await
                .unwrap();
            assert!(body.into_create().unwrap().0.valid_until.is_some());
            let body: PatchBody<UpdateBody> =
                parse(&with(update_value(), "valid_until", json!(at)))
                    .await
                    .unwrap();
            let PatchBody::Replace(body) = body else {
                panic!("a full replace");
            };
            assert!(body.into_changes().unwrap().0.valid_until.is_some());
        }
        for at in [EARLIEST_MICROSECONDS - 1, i64::MIN, i64::MAX] {
            let body: CreateBody = parse(&with(create_value(), "valid_until", json!(at)))
                .await
                .unwrap();
            assert_eq!(
                body.into_create().unwrap_err(),
                AdminHttpError::INVALID_REQUEST
            );
            let body: PatchBody<UpdateBody> =
                parse(&with(update_value(), "valid_until", json!(at)))
                    .await
                    .unwrap();
            let PatchBody::Replace(body) = body else {
                panic!("a full replace");
            };
            assert_eq!(
                body.into_changes().unwrap_err(),
                AdminHttpError::INVALID_REQUEST
            );
        }
    }

    /// The grant `n`, whose ID has a character JSON escapes and grows with
    /// `n`, with a constraint of `value` bytes, each one JSON escapes.
    fn page_grant(n: usize, value: usize) -> ServiceGrantObject {
        let grant = ServiceGrant {
            id: format!("grt_\\{}{n}", "a".repeat(n)),
            tenant_id: "ten_a".into(),
            name: format!("grant-{n}"),
            actor_principal_id: "wld_1".into(),
            target_service_id: None,
            mode: GrantMode::Direct,
            scopes: vec!["read".into()],
            default_scopes: None,
            resource_constraints: object(json!({"v": "\"".repeat(value)})),
            max_ttl: 60,
            valid_until: None,
            status: if n.is_multiple_of(2) {
                Status::Enabled
            } else {
                Status::Disabled
            },
            activation_state: ActivationState::NotRequired,
            allowed_binding_ids: vec!["bnd_1".into()],
            resource_server_ids: Vec::new(),
            revision: 1,
        };
        ServiceGrantObject::try_from(grant).unwrap()
    }

    /// A page holds the most leading grants whose body, as written, is at
    /// most the budget, and at least the first: for every budget at, one
    /// byte below and one byte above each prefix's written body, the page is
    /// that prefix, written exactly as measured, and its `next` is its last
    /// ID exactly when one follows it (one left out, or `more`).
    #[test]
    fn a_page_holds_the_grants_its_written_body_fits() {
        let values = [5, 0, 12, 3, 1, 7];
        let grants = || -> Vec<ServiceGrantObject> {
            (values.iter().enumerate())
                .map(|(n, value)| page_grant(n, *value))
                .collect()
        };
        let count = grants().len();
        let ids: Vec<String> = grants().iter().map(|g| g.id().to_owned()).collect();
        for more in [false, true] {
            let written = |taken: usize| {
                let next = (more || taken < count).then(|| ids[taken - 1].clone());
                let grants = grants().into_iter().take(taken).collect();
                serde_json::to_vec(&GrantsPage { grants, next })
                    .unwrap()
                    .len()
            };
            let lens: Vec<usize> = (1..=count).map(written).collect();
            let budgets = lens.iter().flat_map(|len| [len - 1, *len, len + 1]);
            for budget in budgets.chain([0, PAGE_ENVELOPE, usize::MAX]) {
                let expected = (1..=count)
                    .filter(|taken| lens[taken - 1] <= budget)
                    .max()
                    .unwrap_or(1);
                let page = trimmed(grants(), more, budget).unwrap();
                let body = serde_json::to_vec(&page).unwrap().len();
                assert_eq!(page.grants.len(), expected, "{more} {budget}");
                assert_eq!(body, lens[expected - 1], "{more} {budget}");
                assert!(expected == 1 || body <= budget, "{more} {budget}");
                let next = (more || expected < count).then(|| ids[expected - 1].clone());
                assert_eq!(page.next, next, "{more} {budget}");
            }
        }
        let page = trimmed(Vec::new(), false, 0).unwrap();
        assert_eq!(
            serde_json::to_string(&page).unwrap(),
            r#"{"grants":[],"next":null}"#
        );
        assert_eq!(PAGE_ENVELOPE, r#"{"grants":[],"next":}"#.len());
        assert_eq!(GRANTS_PAGE_BUDGET, 1 << 20);
    }

    /// The object is every column and both lists, in the model's order, the
    /// enums by their stored names, `valid_until` in microseconds; a read
    /// that could not render `resource_constraints` answers it `null`.
    #[test]
    fn the_object_is_every_member() {
        let row = ServiceGrant {
            id: "grt_1".into(),
            tenant_id: "ten_a".into(),
            name: "deploy".into(),
            actor_principal_id: "wld_1".into(),
            target_service_id: Some("svc_1".into()),
            mode: GrantMode::Delegation,
            scopes: vec!["read".into(), "write".into()],
            default_scopes: Some(vec!["read".into()]),
            resource_constraints: object(json!({"version": 1})),
            max_ttl: 300,
            valid_until: Some(UNIX_EPOCH + Duration::from_micros(7)),
            status: Status::Disabled,
            activation_state: ActivationState::NotRequired,
            allowed_binding_ids: vec!["bnd_1".into()],
            resource_server_ids: vec!["rs_1".into()],
            revision: 3,
        };
        let written = concat!(
            r#"{"id":"grt_1","tenant_id":"ten_a","name":"deploy","#,
            r#""actor_principal_id":"wld_1","target_service_id":"svc_1","#,
            r#""mode":"delegation","scopes":["read","write"],"default_scopes":["read"],"#,
            r#""resource_constraints":{"version":1},"max_ttl":300,"valid_until":7,"#,
            r#""status":"disabled","activation_state":"not_required","#,
            r#""allowed_binding_ids":["bnd_1"],"resource_server_ids":["rs_1"],"revision":3}"#
        );
        assert_eq!(
            serde_json::to_string(&ServiceGrantObject::try_from(row.clone()).unwrap()).unwrap(),
            written
        );
        for (rendered, constraints) in [(true, r#"{"version":1}"#), (false, "null")] {
            let read = Rendered {
                row: row.clone(),
                rendered,
            };
            assert_eq!(
                serde_json::to_string(&ServiceGrantObject::try_from(read).unwrap()).unwrap(),
                written.replace(r#"{"version":1}"#, constraints)
            );
        }
    }
}
