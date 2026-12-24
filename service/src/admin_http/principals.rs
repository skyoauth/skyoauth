//! The principal routes (S10a-7): the create of a workload principal of a
//! tenant, the update of a workload or service principal (the full replace
//! or the short disable), the page of a tenant's workload and service
//! principals and the read of one (see the module docs of
//! [`crate::admin_http`], "Principals and service identities").
//!
//! Every route is the tenant's `trust_admin`'s, and every route checks the
//! tenant of its path after the caller's role and before anything else
//! ([`parent`], which the service routes share): a tenant that does not
//! exist is 404, and so are a principal of another tenant and a human
//! principal, the bytes of an ID no row holds (the proposal's pick: no
//! route under a tenant's path tells a human principal's ID from a missing
//! one). A write is the request layer ([`AdminWrite`], [`parameter`],
//! [`no_nul`]), then [`run_write`] with no ID of its own; in its
//! transaction the route checks the role (403 without it), then that the
//! tenant exists (a create) or that the principal exists, is a workload or
//! service principal of that tenant and the tenant exists (an update),
//! reading no column of either row, then calls the [`crate::admin`]
//! principal write, which takes its ID from the state's generator and
//! decides everything else: the authorization again (locked), the kind, the
//! revision check, the disabled tenant's rule, the class of an update and
//! the audit event. None is gated (a principal create is not in IR-052, and
//! an enable is in D3's open group), so no body takes
//! `acknowledge_widening`.
//!
//! A service principal is created with its service identity, by the service
//! create (`services`); this create makes a workload principal only, and no
//! route creates a human principal (IR-043).
//!
//! A list, and a single-object read, reads in one `REPEATABLE READ`,
//! `READ ONLY` transaction: the caller's `trust_admin` binding on the path's
//! tenant (401 for a credential that authenticates no one, 403 for a usable
//! one without it, before any row is read), then, for a list, that the
//! tenant exists and the page, and for a single read that the principal is
//! a workload or service principal of that tenant, then the row, so all see
//! one snapshot. A principal's columns are text within their `CHECK`s and
//! its creation time within the `0007` range check, so every stored row
//! renders.

use axum::{
    Json,
    extract::{Path, State, rejection::PathRejection},
};
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, Transaction};

use super::keysets::{WireStatus, status, trust_admin_read};
use super::objects::PrincipalObject;
use super::operations::{ListParams, end_read, list_query, store};
use super::operators::admin_request;
use super::page_body::{trim, unwritable};
use super::sources::{DisableBody, PatchBody};
use super::write::{AdminWrite, Written, no_nul, parameter, run_write};
use super::{AdminHttpError, AdminPeer, AdminState};
use crate::admin::{
    AdminWriteError, PrincipalCreate, create_workload_principal, disable_principal,
    update_principal,
};
use crate::ids::IdKind;
use crate::persistence::registry::{
    AdminRole, OperatorRequest, OperatorScope, PrincipalPage, PrincipalPatch, RegistryError,
    TenantChild, authorize_operator, check_tenant_child, check_tenant_row, get_principal,
    list_principal_page,
};

/// The body of a create: exactly the new workload principal's `name` and
/// `status`, both required. The tenant is the path's: a `tenant_id` member
/// is unknown (400), as are the ID (the server generates it), `kind` (a
/// workload principal, always), `created_at`, `revision` and
/// `acknowledge_widening` (the create is never gated).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CreateBody {
    name: String,
    #[serde(deserialize_with = "status")]
    status: WireStatus,
}

impl From<CreateBody> for PrincipalCreate {
    fn from(body: CreateBody) -> Self {
        Self {
            name: body.name,
            status: body.status.into(),
        }
    }
}

/// The body of a full replace: the two mutable members, `name` and
/// `status`, both required (a `PATCH` replaces them all), and
/// `expected_revision`. The ID, `tenant_id` and `kind` (immutable),
/// `created_at`, `revision` and `acknowledge_widening` are unknown members
/// here (400).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct UpdateBody {
    name: String,
    #[serde(deserialize_with = "status")]
    status: WireStatus,
    expected_revision: i64,
}

impl UpdateBody {
    /// The patch, both columns set, and the expected revision.
    fn into_patch(self) -> (PrincipalPatch, i64) {
        let patch = PrincipalPatch {
            name: Some(self.name),
            status: Some(self.status.into()),
        };
        (patch, self.expected_revision)
    }
}

/// One page of a tenant's workload and service principals: each the object
/// a write answers, and the cursor of the next page (the last ID) when one
/// follows the last one listed, else `null`. As for the tenant list, a full
/// page with nothing behind it has `next` `null`, and a short page is not
/// the last unless `next` is `null` (the page is also cut by
/// [`PRINCIPALS_PAGE_BUDGET`]).
#[derive(Debug, Serialize)]
pub(super) struct PrincipalsPage {
    principals: Vec<PrincipalObject>,
    next: Option<String>,
}

/// The page budget of the principal list: 1 MiB, the most bytes a page
/// body holds, measured as [`trimmed`] writes it, except a page of one
/// principal, listed alone whatever its size (public-api API-163). The same
/// number bounds what [`list_principal_page`] fetches, by PostgreSQL's
/// estimate of each row. A principal's row is bounded (an ID of at most 255
/// bytes, `0004`, and a name of at most 2,048, `0002`), but a name's `"` is
/// written as two bytes, so 500 principals, the most `limit` asks, can be
/// a page of over 2 MiB.
pub(super) const PRINCIPALS_PAGE_BUDGET: usize = 1_048_576;

/// The bytes of a page body besides its principals, the commas between them
/// and its `next`: `{"principals":[` (15), `],"next":` (9) and `}` (1).
const PAGE_ENVELOPE: usize = 25;

/// No ID of the route's own (see the module docs).
const NO_IDS: [IdKind; 0] = [];

/// The checks a write under the path of the tenant `tenant_id` (a
/// principal's, a service identity's or one of its audiences') makes before
/// its library call, in its transaction: the caller is the tenant's
/// `trust_admin` (403 otherwise), then, for a create (`child` `None`), the
/// tenant exists, and for any other write, the child `child` exists, is of
/// that tenant (a principal of the workload or service kind), and the
/// tenant exists (404 otherwise, for each; a child's tenant and a
/// principal's kind are immutable). Each reads no column of the row it
/// checks ([`check_tenant_row`], [`check_tenant_child`]) and takes no lock:
/// the library call authorizes again, locked, and reads the child again.
/// So the 404 comes before every refusal of the library (a disabled
/// tenant's 409 included).
pub(super) async fn parent(
    transaction: &mut Transaction<'static, Postgres>,
    public_identity: &str,
    tenant_id: &str,
    child: Option<(TenantChild, &str)>,
) -> Result<(), AdminWriteError> {
    let role = OperatorRequest {
        public_identity,
        scope: OperatorScope::Tenant(tenant_id),
        role: AdminRole::TrustAdmin,
    };
    if authorize_operator(&mut **transaction, &role)
        .await?
        .is_none()
    {
        return Err(AdminWriteError::Unauthorized);
    }
    match child {
        None => check_tenant_row(&mut **transaction, tenant_id).await?,
        Some((child, id)) => check_tenant_child(&mut **transaction, child, tenant_id, id).await?,
    }
    Ok(())
}

/// A principal write's error, a human principal's
/// [`AdminWriteError::PrincipalKindNotAllowed`] as a missing one's
/// [`RegistryError::NotFound`] (404), the bytes of an ID no row holds. The
/// path's check ([`parent`]) answers a human principal first, so the library
/// never sees one; this keeps the two answers one if it did.
fn as_missing(err: AdminWriteError) -> AdminWriteError {
    match err {
        AdminWriteError::PrincipalKindNotAllowed => {
            AdminWriteError::Registry(RegistryError::NotFound)
        }
        other => other,
    }
}

/// `POST /admin/v1/tenants/{tenant}/principals`: the create of a workload
/// principal of `{tenant}` ([`create_workload_principal`];
/// `principal.create`), 201 with the principal at revision 1. Never gated.
pub(super) async fn create(
    State(state): State<AdminState>,
    path: Result<Path<String>, PathRejection>,
    write: AdminWrite<CreateBody>,
) -> Result<Written<PrincipalObject, ()>, AdminHttpError> {
    let AdminWrite { peer, body } = write;
    let Path(tenant_id) = parameter(path)?;
    no_nul([tenant_id.as_str()])?;
    let new = PrincipalCreate::from(body);
    run_write(&state, &peer, NO_IDS, |transaction, call| {
        Box::pin(async move {
            parent(transaction, call.public_identity, &tenant_id, None).await?;
            let request = admin_request(&call);
            let audited =
                create_workload_principal(transaction, &request, &tenant_id, &new).await?;
            let object = PrincipalObject::try_from(audited.row)?;
            Ok::<_, AdminWriteError>(Written::Created(object))
        })
    })
    .await
}

/// `PATCH /admin/v1/tenants/{tenant}/principals/{principal}`: the full
/// replace ([`update_principal`]; `principal.update`, or `principal.enable`
/// or `principal.disable` when only the status changes) or the short
/// disable ([`disable_principal`], status-only; always
/// `principal.disable`), each 200 with the principal at its new revision.
/// Never gated. In a disabled tenant only a write that keeps the name and
/// leaves the principal disabled applies (the short disable, or a full
/// replace naming the stored name with `"disabled"`); any other is 409
/// `tenant_disabled`, after the revision check.
pub(super) async fn update(
    State(state): State<AdminState>,
    path: Result<Path<(String, String)>, PathRejection>,
    write: AdminWrite<PatchBody<UpdateBody>>,
) -> Result<Written<PrincipalObject, ()>, AdminHttpError> {
    let AdminWrite { peer, body } = write;
    let Path((tenant_id, principal_id)) = parameter(path)?;
    no_nul([tenant_id.as_str(), principal_id.as_str()])?;
    run_write(&state, &peer, NO_IDS, |transaction, call| {
        Box::pin(async move {
            let child = (TenantChild::Principal, principal_id.as_str());
            parent(transaction, call.public_identity, &tenant_id, Some(child)).await?;
            let request = admin_request(&call);
            let audited = match body {
                PatchBody::Disable(DisableBody {
                    expected_revision, ..
                }) => {
                    disable_principal(
                        transaction,
                        &request,
                        &tenant_id,
                        &principal_id,
                        expected_revision,
                    )
                    .await
                }
                PatchBody::Replace(body) => {
                    let (patch, expected_revision) = body.into_patch();
                    update_principal(
                        transaction,
                        &request,
                        &tenant_id,
                        &principal_id,
                        expected_revision,
                        &patch,
                    )
                    .await
                }
            }
            .map_err(as_missing)?;
            let object = PrincipalObject::try_from(audited.row)?;
            Ok::<_, AdminWriteError>(Written::Updated(object))
        })
    })
    .await
}

/// The page of `principals`, the fetched principals by ID, where `more`
/// says whether one follows the last of them: the leading ones whose page
/// body, `{"principals":[<e1>,...],"next":<n>}` with each element and `<n>`
/// measured as written, is at most `budget` bytes, but always the first,
/// and `next` the last listed ID exactly when one follows it ([`trim`]).
fn trimmed(
    principals: Vec<PrincipalObject>,
    more: bool,
    budget: usize,
) -> Result<PrincipalsPage, serde_json::Error> {
    let (principals, next) = trim(
        principals,
        more,
        (budget, PAGE_ENVELOPE),
        PrincipalObject::id,
    )?;
    Ok(PrincipalsPage { principals, next })
}

/// `GET /admin/v1/tenants/{tenant}/principals`: one page of the workload and
/// service principals of `{tenant}` by ID byte-wise, enabled and disabled
/// alike, never a human principal, each as a write answers it; a tenant
/// that does not exist is 404 (after the role, which no binding of a
/// missing tenant holds: 403 first). The page is bounded by `limit` and by
/// [`PRINCIPALS_PAGE_BUDGET`]: [`list_principal_page`] fetches the rows
/// that PostgreSQL's estimate fits in it, then [`trimmed`] leaves out the
/// trailing ones the page body as written does not fit; `next` is set
/// exactly when one follows the page's last.
pub(super) async fn list(
    peer: AdminPeer,
    State(state): State<AdminState>,
    path: Result<Path<String>, PathRejection>,
    query: ListParams,
) -> Result<Json<PrincipalsPage>, AdminHttpError> {
    let Path(tenant_id) = parameter(path)?;
    no_nul([tenant_id.as_str()])?;
    let query = list_query(query)?;
    let page = query.page();
    let mut transaction = trust_admin_read(&state, &peer, &tenant_id).await?;
    check_tenant_row(&mut *transaction, &tenant_id)
        .await
        .map_err(store)?;
    let fetch_budget = i64::try_from(PRINCIPALS_PAGE_BUDGET).unwrap_or(i64::MAX);
    let PrincipalPage { principals, more } =
        list_principal_page(&mut transaction, &tenant_id, page, fetch_budget)
            .await
            .map_err(store)?;
    end_read(transaction).await?;
    let principals = principals
        .into_iter()
        .map(PrincipalObject::try_from)
        .collect::<Result<_, _>>()
        .map_err(store)?;
    let page = trimmed(principals, more, PRINCIPALS_PAGE_BUDGET).map_err(unwritable)?;
    Ok(Json(page))
}

/// `GET /admin/v1/tenants/{tenant}/principals/{principal}`: the workload or
/// service principal, as the list lists it and as its writes answer it (the
/// bare object); a tenant that does not exist, a principal that does not
/// exist, one of another tenant and a human principal are each 404, the
/// same bytes. [`check_tenant_child`] checks that first, reading no column,
/// so no such row is loaded.
pub(super) async fn read(
    peer: AdminPeer,
    State(state): State<AdminState>,
    path: Result<Path<(String, String)>, PathRejection>,
) -> Result<Json<PrincipalObject>, AdminHttpError> {
    let Path((tenant_id, principal_id)) = parameter(path)?;
    no_nul([tenant_id.as_str(), principal_id.as_str()])?;
    let mut transaction = trust_admin_read(&state, &peer, &tenant_id).await?;
    check_tenant_child(
        &mut *transaction,
        TenantChild::Principal,
        &tenant_id,
        &principal_id,
    )
    .await
    .map_err(store)?;
    let row = get_principal(&mut *transaction, &tenant_id, &principal_id)
        .await
        .map_err(store)?;
    end_read(transaction).await?;
    PrincipalObject::try_from(row).map(Json).map_err(store)
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use axum::{
        body::Body,
        extract::{FromRequest, Request},
        http::header,
    };
    use serde::de::DeserializeOwned;
    use serde_json::{Value, json};

    use super::*;
    use crate::admin_http::write::WRITE_BODY_LIMIT;
    use crate::persistence::registry::{Principal, PrincipalKind, Status};

    /// `body` as the request layer reads a write body (with a peer).
    async fn parse<T: DeserializeOwned + Send>(body: &str) -> Result<T, AdminHttpError> {
        let mut request = Request::builder()
            .method("PATCH")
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

    fn create_value() -> Value {
        json!({"name": "deployer", "status": "enabled"})
    }

    fn update_value() -> Value {
        // Enabled: without its name, a disabled one would be the short
        // disable.
        json!({"name": "deployer-2", "status": "enabled", "expected_revision": 4})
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
            PrincipalCreate::from(body),
            PrincipalCreate {
                name: "deployer".into(),
                status: Status::Enabled,
            }
        );
        let body: PatchBody<UpdateBody> = parse(&update_value().to_string()).await.unwrap();
        let PatchBody::Replace(body) = body else {
            panic!("a full replace");
        };
        assert_eq!(
            body.into_patch(),
            (
                PrincipalPatch {
                    name: Some("deployer-2".into()),
                    status: Some(Status::Enabled),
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
    }

    /// Every member is required, any other member is refused (the ID, the
    /// tenant, the kind, the creation time, the revision, the
    /// acknowledgement), a status is one of its stored names; a body is the
    /// short disable only in exactly its shape.
    #[tokio::test]
    async fn a_malformed_principal_body_is_400() {
        let mut creates = Vec::new();
        for name in create_value().as_object().unwrap().keys() {
            creates.push(without(create_value(), name));
        }
        for (name, value) in [
            ("id", json!("wld_mine")),
            ("tenant_id", json!("ten_a")),
            ("kind", json!("workload")),
            ("created_at", json!(1)),
            ("revision", json!(1)),
            ("expected_revision", json!(1)),
            ("acknowledge_widening", json!(true)),
            ("name", Value::Null),
            ("name", json!(["deployer"])),
            ("status", json!("Enabled")),
            ("status", Value::Null),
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
            ("id", json!("wld_1")),
            ("tenant_id", json!("ten_a")),
            ("kind", json!("service")),
            ("created_at", json!(1)),
            ("revision", json!(4)),
            ("acknowledge_widening", json!(false)),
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
                r#"{"status":"disabled","expected_revision":4,"kind":"workload"}"#,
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
    }

    /// The principal `n`, whose ID has a character JSON escapes and grows
    /// with `n`, with a name of `name` bytes.
    fn page_principal(n: usize, name: usize) -> Principal {
        Principal {
            id: format!("wld_\\{}{n}", "a".repeat(n)),
            tenant_id: "ten_a".into(),
            kind: if n.is_multiple_of(2) {
                PrincipalKind::Workload
            } else {
                PrincipalKind::Service
            },
            name: "\"".repeat(name),
            status: Status::Enabled,
            created_at: UNIX_EPOCH + Duration::from_micros(1_790_000_000_123_456),
            revision: 1,
        }
    }

    /// A page holds the most leading principals whose body, as written, is
    /// at most the budget, and at least the first: for every budget at, one
    /// byte below and one byte above each prefix's written body, the page is
    /// that prefix, written exactly as measured, and its `next` is its last
    /// ID exactly when one follows it (one left out, or `more`).
    #[test]
    fn a_page_holds_the_principals_its_written_body_fits() {
        let names = [5, 0, 12, 3, 1, 7];
        let principals = || -> Vec<PrincipalObject> {
            (names.iter().enumerate())
                .map(|(n, name)| page_principal(n, *name).try_into().unwrap())
                .collect()
        };
        let count = principals().len();
        let ids: Vec<String> = principals().iter().map(|p| p.id().to_owned()).collect();
        for more in [false, true] {
            let written = |taken: usize| {
                let next = (more || taken < count).then(|| ids[taken - 1].clone());
                let principals = principals().into_iter().take(taken).collect();
                serde_json::to_vec(&PrincipalsPage { principals, next })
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
                let page = trimmed(principals(), more, budget).unwrap();
                let body = serde_json::to_vec(&page).unwrap().len();
                assert_eq!(page.principals.len(), expected, "{more} {budget}");
                assert_eq!(body, lens[expected - 1], "{more} {budget}");
                assert!(expected == 1 || body <= budget, "{more} {budget}");
                let next = (more || expected < count).then(|| ids[expected - 1].clone());
                assert_eq!(page.next, next, "{more} {budget}");
            }
        }
        let page = trimmed(Vec::new(), false, 0).unwrap();
        assert_eq!(
            serde_json::to_string(&page).unwrap(),
            r#"{"principals":[],"next":null}"#
        );
        assert_eq!(PAGE_ENVELOPE, r#"{"principals":[],"next":}"#.len());
    }

    /// The object is every column, in the model's order, the enums by their
    /// stored names and the creation time in whole microseconds; a time an
    /// `i64` of microseconds cannot hold is an unreadable timestamp naming
    /// the column.
    #[test]
    fn the_object_is_every_member() {
        let row = Principal {
            id: "svc_1".into(),
            tenant_id: "ten_a".into(),
            kind: PrincipalKind::Service,
            name: "billing".into(),
            status: Status::Disabled,
            created_at: UNIX_EPOCH + Duration::from_micros(1_790_000_000_123_456),
            revision: 3,
        };
        assert_eq!(
            serde_json::to_string(&PrincipalObject::try_from(row.clone()).unwrap()).unwrap(),
            concat!(
                r#"{"id":"svc_1","tenant_id":"ten_a","kind":"service","name":"billing","#,
                r#""status":"disabled","created_at":1790000000123456,"revision":3}"#
            )
        );
        let far = Principal {
            created_at: UNIX_EPOCH + Duration::from_secs(u64::MAX / 1_000_000),
            ..row
        };
        let err = PrincipalObject::try_from(far).unwrap_err();
        let RegistryError::UnreadableTimestamp { table, column, .. } = &err else {
            panic!("{err:?}");
        };
        assert_eq!((*table, *column), ("principal", "created_at"));
    }

    /// A human principal's refusal is the 404 of a missing principal; every
    /// other error is kept.
    #[test]
    fn a_human_principal_is_a_missing_one() {
        assert!(matches!(
            as_missing(AdminWriteError::PrincipalKindNotAllowed),
            AdminWriteError::Registry(RegistryError::NotFound)
        ));
        assert!(matches!(
            as_missing(AdminWriteError::TenantDisabled),
            AdminWriteError::TenantDisabled
        ));
        assert!(matches!(
            as_missing(AdminWriteError::Unauthorized),
            AdminWriteError::Unauthorized
        ));
    }
}
