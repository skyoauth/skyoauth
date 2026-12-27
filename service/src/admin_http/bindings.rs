//! The principal binding routes (S10a-8): the create of a tenant's
//! binding, its update (the full replace or the short disable), its
//! delete, the page of a tenant's bindings and the read of one (see the
//! module docs of [`crate::admin_http`], "Principal bindings").
//!
//! Every route is the tenant's `trust_admin`'s, and every route checks the
//! tenant of its path after the caller's role and before anything else, as
//! the principal and service routes do ([`parent`]): a tenant that does not
//! exist is 404, and so is a binding of another tenant, or one whose trust
//! source or workload principal is not there (written past the foreign
//! keys), the bytes of a missing one. A write is the request layer
//! ([`AdminWrite`], [`parameter`], [`no_nul`]), then [`run_write`] with no
//! ID of its own; in its transaction the route checks the role (403
//! without it), then that the tenant exists (a create) or that the binding
//! exists with its tenant, its trust source and its workload principal
//! (every other write), reading no column of any row, then calls the
//! [`crate::admin`] binding write, which takes its IDs from the state's
//! generator and decides everything else: the authorization again
//! (locked), the revision check, the class of an update (disable-only or
//! widening, from the stored row, never the caller), the delete's guards,
//! the gate (`acknowledge_widening`, the policy row, the mode: applied at
//! once with the toggle off, or under `single_actor_mode` for a requester
//! who also holds instance `security_admin`, else a pending operation of
//! the tenant), the disabled tenant's rule, the required predicates, the
//! trust source and workload principal a create names, the references of a
//! delete and the audit events. So a missing binding is 404 before the
//! library's refusals, and nothing is written.
//!
//! The create, a full replace that is not disable-only and the delete are
//! gated: each takes the optional `acknowledge_widening` and answers 201 or
//! 200 applied, or 202 with the pending `principal_binding_create`,
//! `principal_binding_update` or `principal_binding_delete` operation, read
//! back on the tenant's operation path. A disable-only full replace applies
//! at once and ignores the member; the short disable takes none (API-157).
//! A delete answers the binding as it was at the expected revision.
//!
//! A list, and a single-object read, reads in one `REPEATABLE READ`,
//! `READ ONLY` transaction: the caller's `trust_admin` binding on the path's
//! tenant (401, 403, before any row is read), then, for a list, that the
//! tenant exists and the page, and for a single read the path's check, then
//! the row, so all see one snapshot. A binding's columns are text within
//! their `CHECK`s and its `claim_match_policy` an object of strings (the
//! `0004` check), so every stored binding renders.

use std::collections::BTreeMap;

use axum::{
    Json,
    extract::{Path, State, rejection::PathRejection},
};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, Postgres, Transaction};

use super::dry_run::{Preview, Target};
use super::keysets::{WireStatus, status, trust_admin_read};
use super::objects::PrincipalBindingObject;
use super::operations::{ListParams, OperationBody, end_read, list_query, store};
use super::operators::{admin_request, gated_in};
use super::page_body::{trim, unwritable};
use super::principals::parent;
use super::sources::{DisableBody, PatchBody, stored};
use super::write::{
    AdminWrite, Runner, WRITE_BODY_LIMIT, Written, acknowledgement, no_nul, parameter,
};
use super::{AdminHttpError, AdminPeer, AdminState};
use crate::admin::{
    AdminWriteError, Audited, BindingCreate, create_principal_binding, delete_principal_binding,
    disable_principal_binding, update_principal_binding,
};
use crate::ids::IdKind;
use crate::operation::Gated;
use crate::persistence::registry::{
    BindingProfile, PrincipalBinding, PrincipalBindingChanges, PrincipalBindingPage, TenantChild,
    check_tenant_child, check_tenant_row, get_principal_binding, list_principal_binding_page,
};

/// The body of a create: exactly the new binding's `name`,
/// `trust_source_id`, `profile` (a stored profile name),
/// `claim_match_policy` (a JSON object of strings), `workload_principal_id`
/// and `status`, all required, and `acknowledge_widening`, which may be
/// left out (false). The tenant is the path's: a `tenant_id` member is
/// unknown (400), as are the ID (the server generates it) and `revision`.
/// Whether the policy holds the predicates its profile requires, and
/// whether the trust source and the workload principal are the tenant's,
/// are the write's checks (400 and 409), after the authorization and the
/// gate's steps.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CreateBody {
    name: String,
    trust_source_id: String,
    #[serde(deserialize_with = "stored")]
    profile: BindingProfile,
    claim_match_policy: BTreeMap<String, String>,
    workload_principal_id: String,
    #[serde(deserialize_with = "status")]
    status: WireStatus,
    #[serde(default)]
    acknowledge_widening: bool,
}

impl CreateBody {
    /// The create and the acknowledgement.
    fn into_create(self) -> (BindingCreate, bool) {
        let create = BindingCreate {
            name: self.name,
            trust_source_id: self.trust_source_id,
            profile: self.profile,
            claim_match_policy: self.claim_match_policy,
            workload_principal_id: self.workload_principal_id,
            status: self.status.into(),
        };
        (create, self.acknowledge_widening)
    }
}

/// The body of a full replace: the four mutable members, `name`, `profile`,
/// `claim_match_policy` and `status`, all required (a `PATCH` replaces them
/// all), `expected_revision`, required, and `acknowledge_widening`, which
/// may be left out (false) and which only a widening update reads. The
/// trust source and the workload principal are immutable, so
/// `trust_source_id` and `workload_principal_id` are unknown members here
/// (400), as are the ID, `tenant_id` and `revision`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct UpdateBody {
    name: String,
    #[serde(deserialize_with = "stored")]
    profile: BindingProfile,
    claim_match_policy: BTreeMap<String, String>,
    #[serde(deserialize_with = "status")]
    status: WireStatus,
    expected_revision: i64,
    #[serde(default)]
    acknowledge_widening: bool,
}

impl UpdateBody {
    /// The changes, the expected revision and the acknowledgement.
    fn into_changes(self) -> (PrincipalBindingChanges, i64, bool) {
        let changes = PrincipalBindingChanges {
            name: self.name,
            profile: self.profile,
            claim_match_policy: self.claim_match_policy,
            status: self.status.into(),
        };
        (changes, self.expected_revision, self.acknowledge_widening)
    }
}

/// The body of a delete (API-160): exactly the binding's
/// `expected_revision`, required, and `acknowledge_widening`, which may be
/// left out (false). Any other member is unknown (400).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DeleteBody {
    expected_revision: i64,
    #[serde(default)]
    acknowledge_widening: bool,
}

acknowledgement!(CreateBody, UpdateBody, DeleteBody);

/// The binding of a path, the object its update and delete change.
fn binding(tenant_id: &str, binding_id: &str) -> Target {
    Target::Binding {
        tenant: tenant_id.to_owned(),
        binding: binding_id.to_owned(),
    }
}

/// One page of a tenant's bindings: each the object a write answers, and
/// the cursor of the next page (the last ID) when one follows the last one
/// listed, else `null`. As for the tenant list, a full page with nothing
/// behind it has `next` `null`, and a short page is not the last unless
/// `next` is `null` (the page is also cut by [`BINDINGS_PAGE_BUDGET`]).
#[derive(Debug, Serialize)]
pub(super) struct BindingsPage {
    bindings: Vec<PrincipalBindingObject>,
    next: Option<String>,
}

/// The page budget of the binding list: 1 MiB, the most bytes a page body
/// holds, measured as [`trimmed`] writes it, except a page of one binding,
/// listed alone whatever its size (public-api API-163). The same number
/// bounds what [`list_principal_binding_page`] fetches, by PostgreSQL's
/// estimate of each row. A binding's `claim_match_policy` has no bound of
/// its own in the database (only the write's 64 KiB body bounds it), so 500
/// bindings, the most `limit` asks, could otherwise make a page of tens of
/// MiB.
pub(super) const BINDINGS_PAGE_BUDGET: usize = 1_048_576;

/// The bytes of a page body besides its bindings, the commas between them
/// and its `next`: `{"bindings":[` (13), `],"next":` (9) and `}` (1).
const PAGE_ENVELOPE: usize = 23;

/// No ID of the route's own (see the module docs).
const NO_IDS: [IdKind; 0] = [];

/// The answer of a gated binding write: the applied binding, as `applied`
/// wraps it (201 for a create, 200 for an update or a delete), or the
/// pending operation of the tenant `tenant_id` (202), read back in the
/// write's transaction.
async fn written(
    transaction: &mut Transaction<'static, Postgres>,
    tenant_id: &str,
    gated: Gated<Audited<PrincipalBinding>>,
    applied: fn(PrincipalBindingObject) -> Written<PrincipalBindingObject, OperationBody>,
) -> Result<Written<PrincipalBindingObject, OperationBody>, AdminWriteError> {
    gated_in(transaction, Some(tenant_id), gated, |audited| {
        Ok(applied(PrincipalBindingObject::from(audited.row)))
    })
    .await
}

/// `POST /admin/v1/tenants/{tenant}/bindings`: the create of a binding of
/// `{tenant}` ([`create_principal_binding`]; `principal_binding.create`),
/// 201 with the binding at revision 1 when it applied, 202 with the pending
/// `principal_binding_create` operation otherwise. Every create is
/// widening, a disabled one included.
pub(super) async fn create<R: Runner>(
    State(state): State<AdminState>,
    path: Result<Path<String>, PathRejection>,
    write: AdminWrite<CreateBody, WRITE_BODY_LIMIT, R>,
) -> Result<R::Answer<PrincipalBindingObject, OperationBody>, AdminHttpError> {
    let AdminWrite { peer, body, .. } = write;
    let Path(tenant_id) = parameter(path)?;
    no_nul([tenant_id.as_str()])?;
    let (new, acknowledge_widening) = body.into_create();
    let tenant = tenant_id.clone();
    let preview = Preview::create(move |created: &PrincipalBindingObject| {
        vec![binding(&tenant, created.id())]
    });
    R::run(&state, &peer, NO_IDS, preview, |transaction, call| {
        Box::pin(async move {
            parent(transaction, call.public_identity, &tenant_id, None).await?;
            let request = admin_request(&call);
            let gated = create_principal_binding(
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

/// `PATCH /admin/v1/tenants/{tenant}/bindings/{binding}`: the full replace
/// ([`update_principal_binding`]; `principal_binding.update`, or
/// `principal_binding.enable` or `.disable` when only the status changes)
/// or the short disable ([`disable_principal_binding`], status-only; always
/// `principal_binding.disable`). A disable-only replace (`"disabled"` and
/// the other members as stored) and the short disable apply at once (200),
/// in a disabled tenant too; a disable-only replace of an already disabled
/// binding changes nothing and is audited `principal_binding.update`. Any
/// other replace, an enable and a write that leaves an enabled binding as it
/// is included, is widening: 200 applied or 202 with the pending
/// `principal_binding_update` operation.
pub(super) async fn update<R: Runner>(
    State(state): State<AdminState>,
    path: Result<Path<(String, String)>, PathRejection>,
    write: AdminWrite<PatchBody<UpdateBody>, WRITE_BODY_LIMIT, R>,
) -> Result<R::Answer<PrincipalBindingObject, OperationBody>, AdminHttpError> {
    let AdminWrite { peer, body, .. } = write;
    let Path((tenant_id, binding_id)) = parameter(path)?;
    no_nul([tenant_id.as_str(), binding_id.as_str()])?;
    let expected_revision = match &body {
        PatchBody::Disable(body) => body.expected_revision,
        PatchBody::Replace(body) => body.expected_revision,
    };
    let preview = Preview::update(binding(&tenant_id, &binding_id), expected_revision);
    R::run(&state, &peer, NO_IDS, preview, |transaction, call| {
        Box::pin(async move {
            let child = (TenantChild::Binding, binding_id.as_str());
            parent(transaction, call.public_identity, &tenant_id, Some(child)).await?;
            let request = admin_request(&call);
            match body {
                PatchBody::Disable(DisableBody {
                    expected_revision, ..
                }) => {
                    let audited = disable_principal_binding(
                        transaction,
                        &request,
                        &tenant_id,
                        &binding_id,
                        expected_revision,
                    )
                    .await?;
                    let object = PrincipalBindingObject::from(audited.row);
                    Ok(Written::Updated(object))
                }
                PatchBody::Replace(body) => {
                    let (changes, expected_revision, acknowledge_widening) = body.into_changes();
                    let target = (tenant_id.as_str(), binding_id.as_str(), expected_revision);
                    let gated = update_principal_binding(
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

/// `DELETE /admin/v1/tenants/{tenant}/bindings/{binding}`: the delete of a
/// disabled, unreferenced binding ([`delete_principal_binding`];
/// `principal_binding.delete`), widening: 200 with the binding as it was at
/// the expected revision when it applied (a delete makes no revision), 202
/// with the pending `principal_binding_delete` operation otherwise.
pub(super) async fn delete<R: Runner>(
    State(state): State<AdminState>,
    path: Result<Path<(String, String)>, PathRejection>,
    write: AdminWrite<DeleteBody, WRITE_BODY_LIMIT, R>,
) -> Result<R::Answer<PrincipalBindingObject, OperationBody>, AdminHttpError> {
    let AdminWrite { peer, body, .. } = write;
    let Path((tenant_id, binding_id)) = parameter(path)?;
    no_nul([tenant_id.as_str(), binding_id.as_str()])?;
    let DeleteBody {
        expected_revision,
        acknowledge_widening,
    } = body;
    let preview = Preview::delete(binding(&tenant_id, &binding_id), expected_revision);
    R::run(&state, &peer, NO_IDS, preview, |transaction, call| {
        Box::pin(async move {
            let child = (TenantChild::Binding, binding_id.as_str());
            parent(transaction, call.public_identity, &tenant_id, Some(child)).await?;
            let request = admin_request(&call);
            let target = (tenant_id.as_str(), binding_id.as_str(), expected_revision);
            let gated =
                delete_principal_binding(transaction, &request, target, acknowledge_widening)
                    .await?;
            written(transaction, &tenant_id, gated, Written::Updated).await
        })
    })
    .await
}

/// The page of `bindings`, the fetched bindings by ID, where `more` says
/// whether one follows the last of them: the leading ones whose page body,
/// `{"bindings":[<e1>,...],"next":<n>}` with each element and `<n>`
/// measured as written, is at most `budget` bytes, but always the first,
/// and `next` the last listed ID exactly when one follows it ([`trim`]).
fn trimmed(
    bindings: Vec<PrincipalBindingObject>,
    more: bool,
    budget: usize,
) -> Result<BindingsPage, serde_json::Error> {
    let (bindings, next) = trim(
        bindings,
        more,
        (budget, PAGE_ENVELOPE),
        PrincipalBindingObject::id,
    )?;
    Ok(BindingsPage { bindings, next })
}

/// `GET /admin/v1/tenants/{tenant}/bindings`: one page of the bindings of
/// `{tenant}` by ID byte-wise, enabled and disabled alike, each as a write
/// answers it, a binding whose trust source or workload principal is not
/// there never; a tenant that does not exist is 404 (after the role, which
/// no binding of a missing tenant holds: 403 first). The page is bounded by
/// `limit` and by [`BINDINGS_PAGE_BUDGET`]: [`list_principal_binding_page`]
/// fetches the rows that PostgreSQL's estimate fits in it, then [`trimmed`]
/// leaves out the trailing ones the page body as written does not fit;
/// `next` is set exactly when one follows the page's last.
pub(super) async fn list(
    peer: AdminPeer,
    State(state): State<AdminState>,
    path: Result<Path<String>, PathRejection>,
    query: ListParams,
) -> Result<Json<BindingsPage>, AdminHttpError> {
    let Path(tenant_id) = parameter(path)?;
    no_nul([tenant_id.as_str()])?;
    let query = list_query(query)?;
    let page = query.page();
    let mut transaction = trust_admin_read(&state, &peer, &tenant_id).await?;
    check_tenant_row(&mut *transaction, &tenant_id)
        .await
        .map_err(store)?;
    let fetch_budget = i64::try_from(BINDINGS_PAGE_BUDGET).unwrap_or(i64::MAX);
    let PrincipalBindingPage { bindings, more } =
        list_principal_binding_page(&mut transaction, &tenant_id, page, fetch_budget)
            .await
            .map_err(store)?;
    end_read(transaction).await?;
    let bindings = bindings
        .into_iter()
        .map(PrincipalBindingObject::from)
        .collect();
    let page = trimmed(bindings, more, BINDINGS_PAGE_BUDGET).map_err(unwritable)?;
    Ok(Json(page))
}

/// `GET /admin/v1/tenants/{tenant}/bindings/{binding}`: the binding, as the
/// list lists it and as its writes answer it (the bare object); a tenant
/// that does not exist, a binding that does not exist, one of another
/// tenant and one whose trust source or workload principal is not there
/// are each 404, the same bytes. [`check_tenant_child`] checks that first,
/// reading no column, so no such row is loaded.
pub(super) async fn read(
    peer: AdminPeer,
    State(state): State<AdminState>,
    path: Result<Path<(String, String)>, PathRejection>,
) -> Result<Json<PrincipalBindingObject>, AdminHttpError> {
    let Path((tenant_id, binding_id)) = parameter(path)?;
    no_nul([tenant_id.as_str(), binding_id.as_str()])?;
    let mut transaction = trust_admin_read(&state, &peer, &tenant_id).await?;
    let binding = object(&mut transaction, &tenant_id, &binding_id).await?;
    end_read(transaction).await?;
    Ok(Json(binding))
}

/// The binding `binding_id` of `tenant_id` as its read answers it, 404 when
/// the tenant has no such binding.
pub(super) async fn object(
    connection: &mut PgConnection,
    tenant_id: &str,
    binding_id: &str,
) -> Result<PrincipalBindingObject, AdminHttpError> {
    check_tenant_child(
        &mut *connection,
        TenantChild::Binding,
        tenant_id,
        binding_id,
    )
    .await
    .map_err(store)?;
    let row = get_principal_binding(&mut *connection, tenant_id, binding_id)
        .await
        .map_err(store)?;
    Ok(PrincipalBindingObject::from(row))
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;
    use crate::admin_http::write::test_body::parse;
    use crate::persistence::registry::Status;

    fn create_value() -> Value {
        json!({
            "name": "deploy-main",
            "trust_source_id": "tsrc_1",
            "profile": "generic_production",
            "claim_match_policy": {"sub": "repo:org/app", "aud": "x"},
            "workload_principal_id": "wld_1",
            "status": "enabled",
        })
    }

    fn update_value() -> Value {
        json!({
            "name": "deploy-2",
            "profile": "generic_production",
            "claim_match_policy": {"sub": "repo:org/app"},
            "status": "disabled",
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

    /// Each body takes exactly its members, the acknowledgement left out
    /// as false; a body of exactly the short disable's shape is the short
    /// disable, and any other `PATCH` body the full replace.
    #[tokio::test]
    async fn the_bodies_take_exactly_their_members() {
        let policy = BTreeMap::from([
            ("aud".to_owned(), "x".to_owned()),
            ("sub".to_owned(), "repo:org/app".to_owned()),
        ]);
        let body: CreateBody = parse(&create_value().to_string()).await.unwrap();
        assert_eq!(
            body.into_create(),
            (
                BindingCreate {
                    name: "deploy-main".into(),
                    trust_source_id: "tsrc_1".into(),
                    profile: BindingProfile::GenericProduction,
                    claim_match_policy: policy,
                    workload_principal_id: "wld_1".into(),
                    status: Status::Enabled,
                },
                false
            )
        );
        let acknowledged = with(create_value(), "acknowledge_widening", json!(true));
        let body: CreateBody = parse(&acknowledged).await.unwrap();
        assert!(body.into_create().1);
        let body: PatchBody<UpdateBody> = parse(&update_value().to_string()).await.unwrap();
        let PatchBody::Replace(body) = body else {
            panic!("a full replace");
        };
        let changes = PrincipalBindingChanges {
            name: "deploy-2".into(),
            profile: BindingProfile::GenericProduction,
            claim_match_policy: BTreeMap::from([("sub".into(), "repo:org/app".into())]),
            status: Status::Disabled,
        };
        assert_eq!(body.into_changes(), (changes.clone(), 4, false));
        let acknowledged = with(update_value(), "acknowledge_widening", json!(true));
        let body: PatchBody<UpdateBody> = parse(&acknowledged).await.unwrap();
        let PatchBody::Replace(body) = body else {
            panic!("a full replace");
        };
        assert_eq!(body.into_changes(), (changes, 4, true));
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
        let body: DeleteBody = parse(r#"{"expected_revision":3}"#).await.unwrap();
        assert_eq!(
            (body.expected_revision, body.acknowledge_widening),
            (3, false)
        );
        let body: DeleteBody = parse(r#"{"expected_revision":3,"acknowledge_widening":true}"#)
            .await
            .unwrap();
        assert_eq!(
            (body.expected_revision, body.acknowledge_widening),
            (3, true)
        );
    }

    /// Every member but the acknowledgement is required, any other member
    /// is refused (the ID, the tenant, the revision, an immutable member on
    /// an update), a profile and a status are their stored names, a policy
    /// is an object of strings with each claim named once; a body is the
    /// short disable only in exactly its shape.
    #[tokio::test]
    async fn a_malformed_binding_body_is_400() {
        let mut creates = Vec::new();
        for name in create_value().as_object().unwrap().keys() {
            creates.push(without(create_value(), name));
        }
        for (name, value) in [
            ("id", json!("bnd_mine")),
            ("tenant_id", json!("ten_a")),
            ("revision", json!(1)),
            ("expected_revision", json!(1)),
            ("acknowledge_widening", json!("true")),
            ("acknowledge_widening", Value::Null),
            ("name", Value::Null),
            ("trust_source_id", json!(["tsrc_1"])),
            ("profile", json!("GenericProduction")),
            ("profile", json!("generic")),
            ("profile", Value::Null),
            ("claim_match_policy", json!([["sub", "x"]])),
            ("claim_match_policy", json!({"sub": 1})),
            ("claim_match_policy", json!({"sub": null})),
            ("claim_match_policy", json!({"sub": ["x"]})),
            ("claim_match_policy", Value::Null),
            ("workload_principal_id", Value::Null),
            ("status", json!("Enabled")),
            ("status", Value::Null),
        ] {
            creates.push(with(create_value(), name, value));
        }
        creates.push(create_value().to_string().replacen(
            r#""aud":"x""#,
            r#""sub":"y","aud":"x""#,
            1,
        ));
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
            ("id", json!("bnd_1")),
            ("tenant_id", json!("ten_a")),
            ("trust_source_id", json!("tsrc_1")),
            ("workload_principal_id", json!("wld_1")),
            ("revision", json!(4)),
            ("expected_revision", json!("4")),
            ("expected_revision", Value::Null),
            ("name", Value::Null),
            ("profile", json!("kubernetes")),
            ("claim_match_policy", json!({"sub": 1})),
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
            r#"{"expected_revision":null}"#,
            r#"{"expected_revision":"3"}"#,
            r#"{"expected_revision":3,"status":"disabled"}"#,
            r#"{"expected_revision":3,"id":"bnd_1"}"#,
            r#"{"expected_revision":3,"acknowledge_widening":1}"#,
        ] {
            assert_eq!(
                parse::<DeleteBody>(body).await.unwrap_err(),
                AdminHttpError::INVALID_REQUEST,
                "{body}"
            );
        }
    }

    /// The binding `n`, whose ID has a character JSON escapes and grows
    /// with `n`, with a policy value of `value` bytes, each one JSON
    /// escapes.
    fn page_binding(n: usize, value: usize) -> PrincipalBinding {
        PrincipalBinding {
            id: format!("bnd_\\{}{n}", "a".repeat(n)),
            tenant_id: "ten_a".into(),
            name: format!("binding-{n}"),
            trust_source_id: "tsrc_1".into(),
            profile: BindingProfile::GenericProduction,
            claim_match_policy: BTreeMap::from([("sub".into(), "\"".repeat(value))]),
            workload_principal_id: "wld_1".into(),
            status: if n.is_multiple_of(2) {
                Status::Enabled
            } else {
                Status::Disabled
            },
            revision: 1,
        }
    }

    /// A page holds the most leading bindings whose body, as written, is at
    /// most the budget, and at least the first: for every budget at, one
    /// byte below and one byte above each prefix's written body, the page is
    /// that prefix, written exactly as measured, and its `next` is its last
    /// ID exactly when one follows it (one left out, or `more`).
    #[test]
    fn a_page_holds_the_bindings_its_written_body_fits() {
        let values = [5, 0, 12, 3, 1, 7];
        let bindings = || -> Vec<PrincipalBindingObject> {
            (values.iter().enumerate())
                .map(|(n, value)| page_binding(n, *value).into())
                .collect()
        };
        let count = bindings().len();
        let ids: Vec<String> = bindings().iter().map(|b| b.id().to_owned()).collect();
        for more in [false, true] {
            let written = |taken: usize| {
                let next = (more || taken < count).then(|| ids[taken - 1].clone());
                let bindings = bindings().into_iter().take(taken).collect();
                serde_json::to_vec(&BindingsPage { bindings, next })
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
                let page = trimmed(bindings(), more, budget).unwrap();
                let body = serde_json::to_vec(&page).unwrap().len();
                assert_eq!(page.bindings.len(), expected, "{more} {budget}");
                assert_eq!(body, lens[expected - 1], "{more} {budget}");
                assert!(expected == 1 || body <= budget, "{more} {budget}");
                let next = (more || expected < count).then(|| ids[expected - 1].clone());
                assert_eq!(page.next, next, "{more} {budget}");
            }
        }
        let page = trimmed(Vec::new(), false, 0).unwrap();
        assert_eq!(
            serde_json::to_string(&page).unwrap(),
            r#"{"bindings":[],"next":null}"#
        );
        assert_eq!(PAGE_ENVELOPE, r#"{"bindings":[],"next":}"#.len());
        assert_eq!(BINDINGS_PAGE_BUDGET, 1 << 20);
    }

    /// The object is every column, in the model's order, the enums by their
    /// stored names and the policy an object by claim name byte-wise.
    #[test]
    fn the_object_is_every_member() {
        let row = PrincipalBinding {
            id: "bnd_1".into(),
            tenant_id: "ten_a".into(),
            name: "deploy".into(),
            trust_source_id: "tsrc_1".into(),
            profile: BindingProfile::KubernetesProduction,
            claim_match_policy: BTreeMap::from([
                ("namespace".into(), "ci".into()),
                ("Z".into(), "z".into()),
            ]),
            workload_principal_id: "wld_1".into(),
            status: Status::Disabled,
            revision: 3,
        };
        assert_eq!(
            serde_json::to_string(&PrincipalBindingObject::from(row)).unwrap(),
            concat!(
                r#"{"id":"bnd_1","tenant_id":"ten_a","name":"deploy","#,
                r#""trust_source_id":"tsrc_1","profile":"kubernetes_production","#,
                r#""claim_match_policy":{"Z":"z","namespace":"ci"},"#,
                r#""workload_principal_id":"wld_1","status":"disabled","revision":3}"#
            )
        );
    }
}
