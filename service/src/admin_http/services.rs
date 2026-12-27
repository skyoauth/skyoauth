//! The service identity routes (S10a-7): the create of a service principal
//! with its service identity, the update of a service identity (the full
//! replace or the short disable), the addition and removal of one of its
//! audiences, the page of a tenant's service identities and the read of one
//! (see the module docs of [`crate::admin_http`], "Principals and service
//! identities").
//!
//! Every route is the tenant's `trust_admin`'s, and every route checks the
//! tenant of its path after the caller's role and before anything else, as
//! the principal routes do ([`parent`]): a tenant that does not exist is
//! 404, and so is a service identity of another tenant, the bytes of a
//! missing one. A write is the request layer ([`AdminWrite`], [`parameter`],
//! [`no_nul`]), then [`run_write`] with no ID of its own; in its
//! transaction the route checks the role (403 without it), then that the
//! tenant exists (a create) or that the identity exists and is of that
//! tenant (every other write), reading no column of either row, then calls
//! the [`crate::admin`] service write, which takes its ID from the state's
//! generator and decides everything else: the authorization again (locked),
//! the list-set bound, the disabled tenant's rule, the revision check, the
//! class of an update and the audit events. So a missing identity is 404
//! before the library's refusals (an audience addition's 409
//! `tenant_disabled` in a disabled tenant included), and nothing is
//! written. None is gated (a service identity write is in D3's open group),
//! so no body takes `acknowledge_widening`.
//!
//! The create answers the service identity; its principal, created with it
//! under the same ID, is read at `.../principals/{id}` (the proposal's
//! pick). An audience change answers the identity at its new revision.
//!
//! A list, and a single-object read, reads in one `REPEATABLE READ`,
//! `READ ONLY` transaction: the caller's `trust_admin` binding on the path's
//! tenant (401, 403, before any row is read), then, for a list, that the
//! tenant exists and the page, and for a single read that the identity is
//! of that tenant, then the row, so all see one snapshot. Both read
//! `max_resource_constraints` as text and answer a stored value that cannot
//! be rendered as `null` ([`Rendered`]), for that identity alone; its
//! `max_scopes` is read strictly, as every write reads it.

use axum::{
    Json,
    extract::{Path, State, rejection::PathRejection},
};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;

use super::dry_run::{Preview, Target};
use super::keysets::{WireStatus, status, trust_admin_read};
use super::objects::ServiceObject;
use super::operations::{ListParams, end_read, list_query, store};
use super::operators::admin_request;
use super::page_body::{trim, unwritable};
use super::principals::parent;
use super::sources::{DisableBody, PatchBody};
use super::write::{
    AdminWrite, RemoveBody, Runner, WRITE_BODY_LIMIT, Written, no_acknowledgement, no_nul,
    parameter,
};
use super::{AdminHttpError, AdminPeer, AdminState};
use crate::admin::{
    AdminWriteError, ServiceCreate, add_service_identity_resource_server, create_service_principal,
    disable_service_identity, remove_service_identity_resource_server, update_service_identity,
};
use crate::ids::IdKind;
use crate::persistence::registry::{
    JsonObject, Rendered, ServiceIdentityChanges, ServiceIdentityPage, TenantChild,
    check_tenant_child, check_tenant_row, get_service_identity_rendered,
    list_service_identity_page,
};

/// The body of a create: exactly the new service's `name`,
/// `max_scopes`, `max_resource_constraints` (a JSON object),
/// `resource_server_ids` (its initial audiences, at most 1,024) and
/// `status`, all required; the principal and the identity take the one
/// `name` and `status`. The tenant is the path's: a `tenant_id` member is
/// unknown (400), as are the ID (the server generates it, one for both
/// rows), `revision` and `acknowledge_widening` (the create is never
/// gated).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CreateBody {
    name: String,
    max_scopes: Vec<String>,
    max_resource_constraints: JsonObject,
    resource_server_ids: Vec<String>,
    #[serde(deserialize_with = "status")]
    status: WireStatus,
}

impl From<CreateBody> for ServiceCreate {
    fn from(body: CreateBody) -> Self {
        Self {
            name: body.name,
            max_scopes: body.max_scopes,
            max_resource_constraints: body.max_resource_constraints,
            resource_server_ids: body.resource_server_ids,
            status: body.status.into(),
        }
    }
}

/// The body of a full replace: the four mutable members, all required (a
/// `PATCH` replaces them all), and `expected_revision`. The audiences
/// change only through their own routes, so `resource_server_ids` is an
/// unknown member here (400), as are the ID, `tenant_id` (immutable),
/// `revision` and `acknowledge_widening`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct UpdateBody {
    name: String,
    max_scopes: Vec<String>,
    max_resource_constraints: JsonObject,
    #[serde(deserialize_with = "status")]
    status: WireStatus,
    expected_revision: i64,
}

impl UpdateBody {
    /// The changes and the expected revision.
    fn into_changes(self) -> (ServiceIdentityChanges, i64) {
        let changes = ServiceIdentityChanges {
            name: self.name,
            max_scopes: self.max_scopes,
            max_resource_constraints: self.max_resource_constraints,
            status: self.status.into(),
        };
        (changes, self.expected_revision)
    }
}

/// The body of an audience addition: exactly `resource_server_id`, the
/// audience added (a body member: it names another object, the resource
/// server), and `expected_revision`, the identity's. Never gated, so no
/// `acknowledge_widening`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AudienceBody {
    resource_server_id: String,
    expected_revision: i64,
}

no_acknowledgement!(CreateBody, UpdateBody, AudienceBody);

/// The service identity of a path, the object every update of it changes
/// (its audiences' included).
fn service(tenant_id: &str, service_id: &str) -> Target {
    Target::Service {
        tenant: tenant_id.to_owned(),
        service: service_id.to_owned(),
    }
}

/// One page of a tenant's service identities: each the object a write
/// answers, and the cursor of the next page (the last ID) when one follows
/// the last one listed, else `null`. As for the principal list, a full page
/// with nothing behind it has `next` `null`, and a short page is not the
/// last unless `next` is `null` (the page is also cut by
/// [`SERVICES_PAGE_BUDGET`]).
#[derive(Debug, Serialize)]
pub(super) struct ServicesPage {
    services: Vec<ServiceObject>,
    next: Option<String>,
}

/// The page budget of the service list: 1 MiB, the most bytes a page body
/// holds, measured as [`trimmed`] writes it, except a page of one service
/// identity, listed alone whatever its size (public-api API-163). The same
/// number bounds what [`list_service_identity_page`] fetches, by
/// PostgreSQL's estimate of each row. An identity's `max_scopes` and
/// `max_resource_constraints` have no bound of their own in the database
/// (only the write's 64 KiB body bounds them), and its audiences at most
/// 1,024 through the service, so 500 identities could otherwise make a page
/// of tens of MiB.
pub(super) const SERVICES_PAGE_BUDGET: usize = 1_048_576;

/// The bytes of a page body besides its identities, the commas between them
/// and its `next`: `{"services":[` (13), `],"next":` (9) and `}` (1).
const PAGE_ENVELOPE: usize = 23;

/// No ID of the route's own (see the module docs).
const NO_IDS: [IdKind; 0] = [];

/// `POST /admin/v1/tenants/{tenant}/services`: the create of a service
/// principal and its service identity, one ID for both
/// ([`create_service_principal`]; `principal.create`, then
/// `service_identity.create`), 201 with the service identity at revision 1.
/// Never gated.
pub(super) async fn create<R: Runner>(
    State(state): State<AdminState>,
    path: Result<Path<String>, PathRejection>,
    write: AdminWrite<CreateBody, WRITE_BODY_LIMIT, R>,
) -> Result<R::Answer<ServiceObject, ()>, AdminHttpError> {
    let AdminWrite { peer, body, .. } = write;
    let Path(tenant_id) = parameter(path)?;
    no_nul([tenant_id.as_str()])?;
    let new = ServiceCreate::from(body);
    // The principal and its identity, which share their ID.
    let tenant = tenant_id.clone();
    let preview = Preview::create(move |service: &ServiceObject| {
        vec![
            Target::Principal {
                tenant: tenant.clone(),
                principal: service.id().to_owned(),
            },
            Target::Service {
                tenant,
                service: service.id().to_owned(),
            },
        ]
    });
    R::run(&state, &peer, NO_IDS, preview, |transaction, call| {
        Box::pin(async move {
            parent(transaction, call.public_identity, &tenant_id, None).await?;
            let request = admin_request(&call);
            let created = create_service_principal(transaction, &request, &tenant_id, &new).await?;
            Ok::<_, AdminWriteError>(Written::Created(ServiceObject::from(created.identity.row)))
        })
    })
    .await
}

/// `PATCH /admin/v1/tenants/{tenant}/services/{service}`: the full replace
/// ([`update_service_identity`]; `service_identity.update`, or `.enable` or
/// `.disable` when only the status changes) or the short disable
/// ([`disable_service_identity`], status-only: it writes `status` and the
/// revision alone, and answers a stored `max_resource_constraints` it
/// cannot render as `null`), each 200 with the identity at its new
/// revision, its audiences and its principal unchanged. Never gated. In a
/// disabled tenant only a disable-only write applies; any other is 409
/// `tenant_disabled`, after the revision check.
pub(super) async fn update<R: Runner>(
    State(state): State<AdminState>,
    path: Result<Path<(String, String)>, PathRejection>,
    write: AdminWrite<PatchBody<UpdateBody>, WRITE_BODY_LIMIT, R>,
) -> Result<R::Answer<ServiceObject, ()>, AdminHttpError> {
    let AdminWrite { peer, body, .. } = write;
    let Path((tenant_id, service_id)) = parameter(path)?;
    no_nul([tenant_id.as_str(), service_id.as_str()])?;
    let expected_revision = match &body {
        PatchBody::Disable(body) => body.expected_revision,
        PatchBody::Replace(body) => body.expected_revision,
    };
    let preview = Preview::update(service(&tenant_id, &service_id), expected_revision);
    R::run(&state, &peer, NO_IDS, preview, |transaction, call| {
        Box::pin(async move {
            let child = (TenantChild::ServiceIdentity, service_id.as_str());
            parent(transaction, call.public_identity, &tenant_id, Some(child)).await?;
            let request = admin_request(&call);
            let object = match body {
                PatchBody::Disable(DisableBody {
                    expected_revision, ..
                }) => {
                    let audited = disable_service_identity(
                        transaction,
                        &request,
                        &tenant_id,
                        &service_id,
                        expected_revision,
                    )
                    .await?;
                    ServiceObject::from(audited.row)
                }
                PatchBody::Replace(body) => {
                    let (changes, expected_revision) = body.into_changes();
                    let audited = update_service_identity(
                        transaction,
                        &request,
                        &tenant_id,
                        &service_id,
                        expected_revision,
                        &changes,
                    )
                    .await?;
                    ServiceObject::from(audited.row)
                }
            };
            Ok::<_, AdminWriteError>(Written::Updated(object))
        })
    })
    .await
}

/// `POST /admin/v1/tenants/{tenant}/services/{service}/audiences`: the
/// addition of `resource_server_id` to the identity's audiences
/// ([`add_service_identity_resource_server`], `service_identity.update`),
/// 200 with the identity at its new revision. Never gated.
pub(super) async fn add_audience<R: Runner>(
    State(state): State<AdminState>,
    path: Result<Path<(String, String)>, PathRejection>,
    write: AdminWrite<AudienceBody, WRITE_BODY_LIMIT, R>,
) -> Result<R::Answer<ServiceObject, ()>, AdminHttpError> {
    let AdminWrite { peer, body, .. } = write;
    let Path((tenant_id, service_id)) = parameter(path)?;
    no_nul([tenant_id.as_str(), service_id.as_str()])?;
    let AudienceBody {
        resource_server_id,
        expected_revision,
    } = body;
    let preview = Preview::update(service(&tenant_id, &service_id), expected_revision);
    R::run(&state, &peer, NO_IDS, preview, |transaction, call| {
        Box::pin(async move {
            let child = (TenantChild::ServiceIdentity, service_id.as_str());
            parent(transaction, call.public_identity, &tenant_id, Some(child)).await?;
            let request = admin_request(&call);
            let audited = add_service_identity_resource_server(
                transaction,
                &request,
                &tenant_id,
                &service_id,
                expected_revision,
                &resource_server_id,
            )
            .await?;
            Ok::<_, AdminWriteError>(Written::Updated(ServiceObject::from(audited.row)))
        })
    })
    .await
}

/// `DELETE /admin/v1/tenants/{tenant}/services/{service}/audiences/{rs}`:
/// the removal of `{rs}` from the identity's audiences
/// ([`remove_service_identity_resource_server`],
/// `service_identity.update`), 200 with the identity at its new revision,
/// its `max_resource_constraints` `null` when the stored value cannot be
/// rendered; it narrows, so it applies in a disabled tenant. Never gated.
pub(super) async fn remove_audience<R: Runner>(
    State(state): State<AdminState>,
    path: Result<Path<(String, String, String)>, PathRejection>,
    write: AdminWrite<RemoveBody, WRITE_BODY_LIMIT, R>,
) -> Result<R::Answer<ServiceObject, ()>, AdminHttpError> {
    let AdminWrite { peer, body, .. } = write;
    let Path((tenant_id, service_id, server_id)) = parameter(path)?;
    no_nul([tenant_id.as_str(), service_id.as_str(), server_id.as_str()])?;
    let RemoveBody { expected_revision } = body;
    let preview = Preview::update(service(&tenant_id, &service_id), expected_revision);
    R::run(&state, &peer, NO_IDS, preview, |transaction, call| {
        Box::pin(async move {
            let child = (TenantChild::ServiceIdentity, service_id.as_str());
            parent(transaction, call.public_identity, &tenant_id, Some(child)).await?;
            let request = admin_request(&call);
            let audited = remove_service_identity_resource_server(
                transaction,
                &request,
                &tenant_id,
                &service_id,
                expected_revision,
                &server_id,
            )
            .await?;
            Ok::<_, AdminWriteError>(Written::Updated(ServiceObject::from(audited.row)))
        })
    })
    .await
}

/// The page of `services`, the fetched identities by ID, where `more` says
/// whether one follows the last of them: the leading ones whose page body,
/// `{"services":[<e1>,...],"next":<n>}` with each element and `<n>`
/// measured as written, is at most `budget` bytes, but always the first,
/// and `next` the last listed ID exactly when one follows it ([`trim`]).
fn trimmed(
    services: Vec<ServiceObject>,
    more: bool,
    budget: usize,
) -> Result<ServicesPage, serde_json::Error> {
    let (services, next) = trim(services, more, (budget, PAGE_ENVELOPE), ServiceObject::id)?;
    Ok(ServicesPage { services, next })
}

/// `GET /admin/v1/tenants/{tenant}/services`: one page of the service
/// identities of `{tenant}` by ID byte-wise, enabled and disabled alike,
/// each as a write answers it; a tenant that does not exist is 404 (after
/// the role, which no binding of a missing tenant holds: 403 first). The
/// page is bounded by `limit` and by [`SERVICES_PAGE_BUDGET`]:
/// [`list_service_identity_page`] fetches the rows that PostgreSQL's
/// estimate fits in it, then [`trimmed`] leaves out the trailing ones the
/// page body as written does not fit; `next` is set exactly when one
/// follows the page's last.
pub(super) async fn list(
    peer: AdminPeer,
    State(state): State<AdminState>,
    path: Result<Path<String>, PathRejection>,
    query: ListParams,
) -> Result<Json<ServicesPage>, AdminHttpError> {
    let Path(tenant_id) = parameter(path)?;
    no_nul([tenant_id.as_str()])?;
    let query = list_query(query)?;
    let page = query.page();
    let mut transaction = trust_admin_read(&state, &peer, &tenant_id).await?;
    check_tenant_row(&mut *transaction, &tenant_id)
        .await
        .map_err(store)?;
    let fetch_budget = i64::try_from(SERVICES_PAGE_BUDGET).unwrap_or(i64::MAX);
    let ServiceIdentityPage { identities, more } =
        list_service_identity_page(&mut transaction, &tenant_id, page, fetch_budget)
            .await
            .map_err(store)?;
    end_read(transaction).await?;
    let services = identities.into_iter().map(ServiceObject::from).collect();
    let page = trimmed(services, more, SERVICES_PAGE_BUDGET).map_err(unwritable)?;
    Ok(Json(page))
}

/// `GET /admin/v1/tenants/{tenant}/services/{service}`: the service
/// identity, as the list lists it and as its writes answer it (the bare
/// object); a tenant that does not exist, an identity that does not exist
/// and one of another tenant are each 404, the same bytes.
/// [`check_tenant_child`] checks that first, reading no column, so another
/// tenant's row is never loaded.
pub(super) async fn read(
    peer: AdminPeer,
    State(state): State<AdminState>,
    path: Result<Path<(String, String)>, PathRejection>,
) -> Result<Json<ServiceObject>, AdminHttpError> {
    let Path((tenant_id, service_id)) = parameter(path)?;
    no_nul([tenant_id.as_str(), service_id.as_str()])?;
    let mut transaction = trust_admin_read(&state, &peer, &tenant_id).await?;
    let service = object(&mut transaction, &tenant_id, &service_id).await?;
    end_read(transaction).await?;
    Ok(Json(service))
}

/// The service identity `service_id` of `tenant_id` as its read answers it,
/// 404 when the tenant has no such identity.
pub(super) async fn object(
    connection: &mut PgConnection,
    tenant_id: &str,
    service_id: &str,
) -> Result<ServiceObject, AdminHttpError> {
    check_tenant_child(
        &mut *connection,
        TenantChild::ServiceIdentity,
        tenant_id,
        service_id,
    )
    .await
    .map_err(store)?;
    let row: Rendered<_> = get_service_identity_rendered(&mut *connection, tenant_id, service_id)
        .await
        .map_err(store)?;
    Ok(ServiceObject::from(row))
}

#[cfg(test)]
mod tests {
    use axum::{
        body::Body,
        extract::{FromRequest, Request},
        http::header,
    };
    use serde::de::DeserializeOwned;
    use serde_json::{Value, json};

    use super::*;
    use crate::admin_http::write::AcknowledgeWidening;
    use crate::persistence::registry::{ServiceIdentity, Status};

    /// `body` as the request layer reads a write body (with a peer).
    async fn parse<T: DeserializeOwned + AcknowledgeWidening + Send>(
        body: &str,
    ) -> Result<T, AdminHttpError> {
        let mut request = Request::builder()
            .method("POST")
            .uri("/")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_owned()))
            .unwrap();
        request.extensions_mut().insert(
            AdminPeer::from_peer_spki(
                &[
                    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00, 0x51,
                    0xf4, 0x58, 0x9a, 0x4c, 0xc7, 0x8f, 0xa1, 0xb0, 0xb8, 0xb6, 0x2c, 0x23, 0xeb,
                    0x53, 0x90, 0x68, 0x97, 0x4c, 0x29, 0xee, 0x0c, 0x6a, 0x22, 0x94, 0x40, 0x51,
                    0x8d, 0x91, 0x63, 0xf0, 0xe4,
                ],
                [],
            )
            .unwrap(),
        );
        Ok(
            AdminWrite::<T, WRITE_BODY_LIMIT>::from_request(request, &())
                .await?
                .body,
        )
    }

    fn object(value: Value) -> JsonObject {
        match value {
            Value::Object(members) => members,
            other => panic!("not an object: {other}"),
        }
    }

    fn create_value() -> Value {
        json!({
            "name": "billing",
            "max_scopes": ["read", "write"],
            "max_resource_constraints": {"region": ["eu"], "n": 1.5},
            "resource_server_ids": ["rsrv_1", "rsrv_2"],
            "status": "enabled",
        })
    }

    fn update_value() -> Value {
        json!({
            "name": "billing-2",
            "max_scopes": [],
            "max_resource_constraints": {},
            "status": "disabled",
            "expected_revision": 4,
        })
    }

    fn audience_value() -> Value {
        json!({"resource_server_id": "rsrv_1", "expected_revision": 2})
    }

    fn with(mut body: Value, name: &str, value: Value) -> String {
        body[name] = value;
        body.to_string()
    }

    fn without(mut body: Value, name: &str) -> String {
        body.as_object_mut().unwrap().remove(name);
        body.to_string()
    }

    #[tokio::test]
    async fn the_bodies_take_exactly_their_members() {
        let body: CreateBody = parse(&create_value().to_string()).await.unwrap();
        assert_eq!(
            ServiceCreate::from(body),
            ServiceCreate {
                name: "billing".into(),
                max_scopes: vec!["read".into(), "write".into()],
                max_resource_constraints: object(json!({"region": ["eu"], "n": 1.5})),
                resource_server_ids: vec!["rsrv_1".into(), "rsrv_2".into()],
                status: Status::Enabled,
            }
        );
        let body: PatchBody<UpdateBody> = parse(&update_value().to_string()).await.unwrap();
        let PatchBody::Replace(body) = body else {
            panic!("a full replace");
        };
        assert_eq!(
            body.into_changes(),
            (
                ServiceIdentityChanges {
                    name: "billing-2".into(),
                    max_scopes: Vec::new(),
                    max_resource_constraints: JsonObject::new(),
                    status: Status::Disabled,
                },
                4
            )
        );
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
        let body: AudienceBody = parse(&audience_value().to_string()).await.unwrap();
        assert_eq!(
            (body.resource_server_id.as_str(), body.expected_revision),
            ("rsrv_1", 2)
        );
        let body: RemoveBody = parse(r#"{"expected_revision":3}"#).await.unwrap();
        assert_eq!(body.expected_revision, 3);
    }

    /// Every member is required, any other member is refused (the ID, the
    /// tenant, the revision, the acknowledgement, the audiences on an
    /// update), `max_resource_constraints` is an object and the lists are
    /// lists of strings, a status is one of its stored names; a `PATCH` body
    /// is the short disable only in exactly its shape, and a removal's body
    /// is its revision alone.
    #[tokio::test]
    async fn a_malformed_service_body_is_400() {
        let mut creates = Vec::new();
        for name in create_value().as_object().unwrap().keys() {
            creates.push(without(create_value(), name));
        }
        for (name, value) in [
            ("id", json!("svc_mine")),
            ("tenant_id", json!("ten_a")),
            ("revision", json!(1)),
            ("expected_revision", json!(1)),
            ("acknowledge_widening", json!(true)),
            ("max_scopes", json!("read")),
            ("max_scopes", json!([1])),
            ("max_scopes", Value::Null),
            ("max_resource_constraints", json!([])),
            ("max_resource_constraints", Value::Null),
            ("resource_server_ids", json!("rsrv_1")),
            ("resource_server_ids", Value::Null),
            ("status", json!("Enabled")),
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
            ("id", json!("svc_1")),
            ("tenant_id", json!("ten_a")),
            ("resource_server_ids", json!([])),
            ("revision", json!(4)),
            ("acknowledge_widening", json!(false)),
            ("expected_revision", json!("4")),
            ("max_resource_constraints", json!("x")),
            ("status", json!("retired")),
        ] {
            updates.push(with(update_value(), name, value));
        }
        updates.extend(
            [
                r#"{"status":"enabled","expected_revision":4}"#,
                r#"{"status":"disabled"}"#,
                r#"{"status":"disabled","expected_revision":4,"acknowledge_widening":false}"#,
                r#"{"status":"disabled","expected_revision":4,"resource_server_ids":[]}"#,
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
        let mut audiences = Vec::new();
        for name in audience_value().as_object().unwrap().keys() {
            audiences.push(without(audience_value(), name));
        }
        for (name, value) in [
            ("resource_server_id", Value::Null),
            ("resource_server_id", json!(["rsrv_1"])),
            ("expected_revision", json!("2")),
            ("acknowledge_widening", json!(true)),
            ("tenant_id", json!("ten_a")),
            ("service_id", json!("svc_1")),
        ] {
            audiences.push(with(audience_value(), name, value));
        }
        for body in audiences {
            assert_eq!(
                parse::<AudienceBody>(&body).await.unwrap_err(),
                AdminHttpError::INVALID_REQUEST,
                "{body}"
            );
        }
        for body in [
            "{}",
            r#"{"expected_revision":null}"#,
            r#"{"expected_revision":"3"}"#,
            r#"{"expected_revision":3,"resource_server_id":"rsrv_1"}"#,
            r#"{"expected_revision":3,"acknowledge_widening":false}"#,
        ] {
            assert_eq!(
                parse::<RemoveBody>(body).await.unwrap_err(),
                AdminHttpError::INVALID_REQUEST,
                "{body}"
            );
        }
    }

    /// The identity `n`, whose ID has a character JSON escapes and grows
    /// with `n`, with `audiences` audiences of 20 bytes each.
    fn page_identity(n: usize, audiences: usize) -> ServiceIdentity {
        ServiceIdentity {
            id: format!("svc_\\{}{n}", "a".repeat(n)),
            tenant_id: "ten_a".into(),
            name: format!("svc-{n}"),
            max_scopes: vec!["read".into()],
            max_resource_constraints: object(json!({"n": n})),
            resource_server_ids: (0..audiences).map(|a| format!("rsrv_{a:015}")).collect(),
            status: Status::Enabled,
            revision: 1,
        }
    }

    /// A page holds the most leading identities whose body, as written, is
    /// at most the budget, and at least the first: for every budget at, one
    /// byte below and one byte above each prefix's written body, the page is
    /// that prefix, written exactly as measured, and its `next` is its last
    /// ID exactly when one follows it (one left out, or `more`).
    #[test]
    fn a_page_holds_the_services_its_written_body_fits() {
        let audiences = [5, 0, 12, 3, 1, 7];
        let services = || -> Vec<ServiceObject> {
            (audiences.iter().enumerate())
                .map(|(n, count)| {
                    let row = page_identity(n, *count);
                    // An odd one as a rendered read with a value it could not
                    // render (`null`).
                    if n % 2 == 1 {
                        Rendered {
                            row,
                            rendered: false,
                        }
                        .into()
                    } else {
                        row.into()
                    }
                })
                .collect()
        };
        let count = services().len();
        let ids: Vec<String> = services().iter().map(|s| s.id().to_owned()).collect();
        for more in [false, true] {
            let written = |taken: usize| {
                let next = (more || taken < count).then(|| ids[taken - 1].clone());
                let services = services().into_iter().take(taken).collect();
                serde_json::to_vec(&ServicesPage { services, next })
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
                let page = trimmed(services(), more, budget).unwrap();
                let body = serde_json::to_vec(&page).unwrap().len();
                assert_eq!(page.services.len(), expected, "{more} {budget}");
                assert_eq!(body, lens[expected - 1], "{more} {budget}");
                assert!(expected == 1 || body <= budget, "{more} {budget}");
                let next = (more || expected < count).then(|| ids[expected - 1].clone());
                assert_eq!(page.next, next, "{more} {budget}");
            }
        }
        let page = trimmed(Vec::new(), false, 0).unwrap();
        assert_eq!(
            serde_json::to_string(&page).unwrap(),
            r#"{"services":[],"next":null}"#
        );
        assert_eq!(PAGE_ENVELOPE, r#"{"services":[],"next":}"#.len());
    }

    /// The object is every member of the model, in its order, the status by
    /// its stored name, the audiences as a list and
    /// `max_resource_constraints` the stored object, or `null` from a
    /// rendered read that could not render it.
    #[test]
    fn the_object_is_every_member() {
        let row = ServiceIdentity {
            id: "svc_1".into(),
            tenant_id: "ten_a".into(),
            name: "billing".into(),
            max_scopes: vec!["read".into()],
            max_resource_constraints: object(json!({"region": "eu"})),
            resource_server_ids: vec!["rsrv_1".into(), "rsrv_2".into()],
            status: Status::Disabled,
            revision: 3,
        };
        assert_eq!(
            serde_json::to_string(&ServiceObject::from(row.clone())).unwrap(),
            concat!(
                r#"{"id":"svc_1","tenant_id":"ten_a","name":"billing","max_scopes":["read"],"#,
                r#""max_resource_constraints":{"region":"eu"},"#,
                r#""resource_server_ids":["rsrv_1","rsrv_2"],"status":"disabled","revision":3}"#
            )
        );
        let rendered = ServiceObject::from(Rendered {
            row: row.clone(),
            rendered: true,
        });
        assert_eq!(
            serde_json::to_value(&rendered).unwrap(),
            serde_json::to_value(ServiceObject::from(row.clone())).unwrap()
        );
        let unrendered = ServiceObject::from(Rendered {
            row,
            rendered: false,
        });
        assert_eq!(
            serde_json::to_value(&unrendered).unwrap()["max_resource_constraints"],
            Value::Null
        );
    }
}
