//! The tenant routes (S10a-5): the update of a tenant (the full replace or
//! the short disable), the page of tenants and the read of one (see the
//! module docs of [`crate::admin_http`], "Tenants"). The tenant create is
//! not served (S10a-6 adds it with the IR-034 generator).
//!
//! The list and the update are an instance `security_admin`'s. The read is
//! the tenant read class's (proposal `docs/proposals/workload-admin-routes.md`,
//! "The tenant read class", OQ-WR-6): instance `security_admin`, or any
//! tenant role of `{tenant}` (`trust_admin`, `client_admin`,
//! `provider_admin`, `auditor`), a binding on a disabled tenant counting.
//! A tenant role of another tenant holds no binding of `{tenant}`, so a
//! tenant it cannot read is 403 whether it exists or not: only an instance
//! `security_admin` learns that a tenant does not exist (404).
//!
//! A write is the request layer ([`AdminWrite`], [`parameter`],
//! [`no_nul`]), then [`run_write`] with no ID of its own: the
//! [`crate::admin`] tenant writes decide everything (the authorization,
//! the revision check, the disabled tenant's rule and the audit event).
//! None is gated (a tenant enable is in D3's open group, a disable
//! narrows). A route adds no check of its own; after the library call it
//! reads the policy's two mirrors in the write's transaction, which every
//! answer of a tenant carries.
//!
//! A list, and a single-object read, reads in one `REPEATABLE READ`,
//! `READ ONLY` transaction: the caller's binding, then the page or the
//! row, then the policy's two mirrors, so all see one snapshot; a
//! credential that authenticates no one is 401, a usable one without the
//! role 403, before any row is read. A tenant's columns are text within
//! their `CHECK`s and its creation time within the `0007` range check
//! (`0002`, `0007`), so every stored row renders, and the policy's two
//! mirrors are read alone (no other column of the policy row is decoded).

use axum::{
    Json,
    extract::{Path, State, rejection::PathRejection},
};
use serde::{Deserialize, Serialize};

use super::keysets::{WireStatus, status};
use super::objects::TenantObject;
use super::operations::{ListParams, end_read, list_query, read_as_one_of, store};
use super::operators::{admin_request, security_admin_read};
use super::page_body::{trim, unwritable};
use super::sources::{DisableBody, PatchBody};
use super::write::{AdminWrite, Written, failed, no_nul, parameter, run_write};
use super::{AdminHttpError, AdminPeer, AdminState};
use crate::admin::{AdminWriteError, disable_tenant, update_tenant};
use crate::ids::IdKind;
use crate::persistence::registry::{
    AdminRole, OperatorScope, RegistryError, TenantPage, TenantPatch, get_tenant,
    get_tenant_policy_mirrors, list_tenant_page,
};

/// The body of a full replace: the two mutable members, `name` and
/// `status`, both required (a `PATCH` replaces them all), and
/// `expected_revision`. The ID, `secret_namespace` (read-only, IR-034),
/// `created_at`, `revision`, the policy's two mirrors
/// (`single_actor_mode`, `widening_second_approver`, read-only) and
/// `acknowledge_widening` (the write is never gated) are unknown members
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
    fn into_patch(self) -> (TenantPatch, i64) {
        let patch = TenantPatch {
            name: Some(self.name),
            status: Some(self.status.into()),
        };
        (patch, self.expected_revision)
    }
}

/// One page of tenants: each the object a write answers, and the cursor of
/// the next page (the last ID) when a tenant follows the last one listed,
/// else `null`. As for the resource server list, a full page with nothing
/// behind it has `next` `null`, and a short page is not the last unless
/// `next` is `null` (the page is also cut by [`TENANTS_PAGE_BUDGET`]).
#[derive(Debug, Serialize)]
pub(super) struct TenantsPage {
    tenants: Vec<TenantObject>,
    next: Option<String>,
}

/// The page budget of the tenant list: 1 MiB, the most bytes a page body
/// holds, measured as [`trimmed`] writes it, except a page of one tenant,
/// listed alone whatever its size (public-api API-163). The same number
/// bounds what [`list_tenant_page`] fetches, by PostgreSQL's estimate of
/// each row. A tenant's name has no bound in the database (only the write's
/// 64 KiB body bounds it), so 500 tenants could otherwise make a page of
/// tens of MiB.
pub(super) const TENANTS_PAGE_BUDGET: usize = 1_048_576;

/// The bytes of a page body besides its tenants, the commas between them
/// and its `next`: `{"tenants":[` (12), `],"next":` (9) and `}` (1).
const PAGE_ENVELOPE: usize = 22;

/// No ID of the route's own (see the module docs).
const NO_IDS: [IdKind; 0] = [];

/// The tenant read class of `tenant_id`, in the order it is looked up:
/// instance `security_admin`, then each tenant role of `tenant_id`.
fn readers(tenant_id: &str) -> [(OperatorScope<'_>, AdminRole); 5] {
    let tenant = OperatorScope::Tenant(tenant_id);
    [
        (OperatorScope::Instance, AdminRole::SecurityAdmin),
        (tenant, AdminRole::TrustAdmin),
        (tenant, AdminRole::ClientAdmin),
        (tenant, AdminRole::ProviderAdmin),
        (tenant, AdminRole::Auditor),
    ]
}

/// The policy's two mirrors ([`get_tenant_policy_mirrors`]) as a write's
/// error: a missing row (before bootstrap) is
/// [`AdminWriteError::PolicyUnavailable`] (503 with `Retry-After`), never
/// a 404, as the policy's own read answers it.
fn mirrors_unavailable(err: RegistryError) -> AdminWriteError {
    match err {
        RegistryError::NotFound => AdminWriteError::PolicyUnavailable,
        other => AdminWriteError::Registry(other),
    }
}

/// [`mirrors_unavailable`] as a read's answer.
fn mirrors_read(err: RegistryError) -> AdminHttpError {
    failed(&mirrors_unavailable(err))
}

/// `PATCH /admin/v1/tenants/{tenant}`: the full replace
/// ([`update_tenant`]; `tenant.update`, or `tenant.enable` or
/// `tenant.disable` when only the status changes) or the short disable
/// ([`disable_tenant`], status-only: it writes `status` and the revision
/// alone; always `tenant.disable`), each 200 with the tenant at its new
/// revision. Never gated. In a disabled tenant only a write that keeps the
/// name applies (the short disable, or a full replace naming the stored
/// name); any other is 409 `tenant_disabled`, after the revision check.
pub(super) async fn update(
    State(state): State<AdminState>,
    path: Result<Path<String>, PathRejection>,
    write: AdminWrite<PatchBody<UpdateBody>>,
) -> Result<Written<TenantObject, ()>, AdminHttpError> {
    let AdminWrite { peer, body } = write;
    let Path(tenant_id) = parameter(path)?;
    no_nul([tenant_id.as_str()])?;
    run_write(&state, &peer, NO_IDS, |transaction, call| {
        Box::pin(async move {
            let request = admin_request(&call);
            let audited = match body {
                PatchBody::Disable(DisableBody {
                    expected_revision, ..
                }) => disable_tenant(transaction, &request, &tenant_id, expected_revision).await?,
                PatchBody::Replace(body) => {
                    let (patch, expected_revision) = body.into_patch();
                    update_tenant(transaction, &request, &tenant_id, expected_revision, &patch)
                        .await?
                }
            };
            let mirrors = get_tenant_policy_mirrors(&mut **transaction)
                .await
                .map_err(mirrors_unavailable)?;
            let object = TenantObject::new(audited.row, mirrors)?;
            Ok::<_, AdminWriteError>(Written::Updated(object))
        })
    })
    .await
}

/// The page of `tenants`, the fetched tenants by ID, where `more` says
/// whether one follows the last of them: the leading ones whose page body,
/// `{"tenants":[<e1>,...],"next":<n>}` with each element and `<n>` measured
/// as written, is at most `budget` bytes, but always the first, and `next`
/// the last listed ID exactly when one follows it ([`trim`]).
fn trimmed(
    tenants: Vec<TenantObject>,
    more: bool,
    budget: usize,
) -> Result<TenantsPage, serde_json::Error> {
    let (tenants, next) = trim(tenants, more, (budget, PAGE_ENVELOPE), TenantObject::id)?;
    Ok(TenantsPage { tenants, next })
}

/// `GET /admin/v1/tenants`: one page of tenants by ID byte-wise, enabled
/// and disabled alike, each as a write answers it; an instance
/// `security_admin`'s only. The page is bounded by `limit` and by
/// [`TENANTS_PAGE_BUDGET`]: [`list_tenant_page`] fetches the rows that
/// PostgreSQL's estimate fits in it, then [`trimmed`] leaves out the
/// trailing ones the page body as written does not fit; `next` is set
/// exactly when a tenant follows the page's last.
pub(super) async fn list(
    peer: AdminPeer,
    State(state): State<AdminState>,
    query: ListParams,
) -> Result<Json<TenantsPage>, AdminHttpError> {
    let query = list_query(query)?;
    let page = query.page();
    let mut transaction = security_admin_read(&state, &peer).await?;
    let fetch_budget = i64::try_from(TENANTS_PAGE_BUDGET).unwrap_or(i64::MAX);
    let TenantPage { tenants, more } = list_tenant_page(&mut transaction, page, fetch_budget)
        .await
        .map_err(store)?;
    let mirrors = get_tenant_policy_mirrors(&mut *transaction)
        .await
        .map_err(mirrors_read)?;
    end_read(transaction).await?;
    let tenants = tenants
        .into_iter()
        .map(|tenant| TenantObject::new(tenant, mirrors))
        .collect::<Result<_, _>>()
        .map_err(store)?;
    let page = trimmed(tenants, more, TENANTS_PAGE_BUDGET).map_err(unwritable)?;
    Ok(Json(page))
}

/// `GET /admin/v1/tenants/{tenant}`: the tenant, as the list lists it and
/// as its writes answer it (the bare object), to the tenant read class
/// ([`readers`]), whatever the tenant's status; one that does not exist is
/// 404 (to an instance `security_admin`: a tenant role holds no binding of
/// it, so 403 before any row is read).
pub(super) async fn read(
    peer: AdminPeer,
    State(state): State<AdminState>,
    path: Result<Path<String>, PathRejection>,
) -> Result<Json<TenantObject>, AdminHttpError> {
    let Path(tenant_id) = parameter(path)?;
    no_nul([tenant_id.as_str()])?;
    let mut transaction = read_as_one_of(&state, &peer, &readers(&tenant_id)).await?;
    let tenant = get_tenant(&mut *transaction, &tenant_id)
        .await
        .map_err(store)?;
    let mirrors = get_tenant_policy_mirrors(&mut *transaction)
        .await
        .map_err(mirrors_read)?;
    end_read(transaction).await?;
    TenantObject::new(tenant, mirrors).map(Json).map_err(store)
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
    use crate::persistence::registry::{Status, Tenant};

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

    fn update_value() -> Value {
        // Enabled, so that the body without its name is not the short
        // disable.
        json!({"name": "Tenant B", "status": "enabled", "expected_revision": 4})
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
    async fn the_update_body_takes_exactly_its_members() {
        let body: UpdateBody = parse(&update_value().to_string()).await.unwrap();
        assert_eq!(
            body.into_patch(),
            (
                TenantPatch {
                    name: Some("Tenant B".into()),
                    status: Some(Status::Enabled),
                },
                4
            )
        );
    }

    /// Every member is required, any other member is refused (the ID, the
    /// read-only `secret_namespace`, `created_at`, `revision` and policy
    /// mirrors, and the acknowledgement), and a status is one of its stored
    /// names as a JSON string.
    #[tokio::test]
    async fn a_malformed_tenant_body_is_400() {
        let mut updates = Vec::new();
        for name in update_value().as_object().unwrap().keys() {
            updates.push(without(update_value(), name));
        }
        for (name, value) in [
            ("id", json!("ten_a")),
            ("secret_namespace", json!("ns_a")),
            ("created_at", json!(1)),
            ("revision", json!(4)),
            ("single_actor_mode", json!(false)),
            ("widening_second_approver", json!(true)),
            ("acknowledge_widening", json!(false)),
            ("expected_revision", json!("4")),
            ("expected_revision", Value::Null),
            ("name", Value::Null),
            ("name", json!(1)),
            ("status", json!("Enabled")),
            ("status", json!("retired")),
            ("status", Value::Null),
        ] {
            updates.push(with(update_value(), name, value));
        }
        for body in updates {
            assert_eq!(
                parse::<PatchBody<UpdateBody>>(&body).await.unwrap_err(),
                AdminHttpError::INVALID_REQUEST,
                "{body}"
            );
        }
    }

    /// The `PATCH` body is the short disable only when it is exactly
    /// `{"status":"disabled","expected_revision":n}`; a full body, a
    /// disable among them, is the full replace.
    #[tokio::test]
    async fn a_patch_body_is_the_short_disable_or_the_full_replace() {
        let short = r#"{"status":"disabled","expected_revision":7}"#;
        let Ok(PatchBody::<UpdateBody>::Disable(body)) = parse(short).await else {
            panic!("{short}");
        };
        assert_eq!(body.expected_revision, 7);
        let full = update_value().to_string();
        let Ok(PatchBody::<UpdateBody>::Replace(body)) = parse(&full).await else {
            panic!("{full}");
        };
        assert_eq!(body.into_patch().1, 4);
        let full_disable = r#"{"name":"Tenant B","status":"disabled","expected_revision":4}"#;
        let Ok(PatchBody::<UpdateBody>::Replace(body)) = parse(full_disable).await else {
            panic!("{full_disable}");
        };
        assert_eq!(body.into_patch().0.status, Some(Status::Disabled));
        for body in [
            r#"{"status":"enabled","expected_revision":7}"#,
            r#"{"status":"disabled","expected_revision":7,"acknowledge_widening":true}"#,
            r#"{"status":"disabled","expected_revision":7,"secret_namespace":"ns"}"#,
            r#"{"status":"disabled"}"#,
            r#"{"expected_revision":7}"#,
            r#"{"name":"n","expected_revision":7}"#,
        ] {
            assert_eq!(
                parse::<PatchBody<UpdateBody>>(body).await.unwrap_err(),
                AdminHttpError::INVALID_REQUEST,
                "{body}"
            );
        }
    }

    /// The tenant `n`, whose ID has a character JSON escapes and grows with
    /// `n`, with a name of `pad` bytes more, one of them escaped.
    fn page_tenant(n: usize, pad: usize) -> TenantObject {
        let tenant = Tenant {
            id: format!("ten_\\{}{n}", "a".repeat(n)),
            name: format!("t\"{}", "x".repeat(pad)),
            secret_namespace: format!("ns-{n}"),
            status: Status::Enabled,
            created_at: UNIX_EPOCH + Duration::from_micros(1_790_000_000_123_456),
            revision: 1,
        };
        TenantObject::new(tenant, (n.is_multiple_of(2), true)).unwrap()
    }

    /// A page holds the most leading tenants whose body, as written, is at
    /// most the budget, and at least the first: for every budget at, one
    /// byte below and one byte above each prefix's written body, the page is
    /// that prefix, written exactly as measured, and its `next` is its last
    /// ID exactly when one follows it (one left out, or `more`).
    #[test]
    fn a_page_holds_the_tenants_its_written_body_fits() {
        let pads = [100, 0, 300, 50, 7, 1];
        let tenants = || -> Vec<TenantObject> {
            (pads.iter().enumerate())
                .map(|(n, pad)| page_tenant(n, *pad))
                .collect()
        };
        let count = tenants().len();
        let ids: Vec<String> = tenants().iter().map(|t| t.id().to_owned()).collect();
        for more in [false, true] {
            let written = |taken: usize| {
                let next = (more || taken < count).then(|| ids[taken - 1].clone());
                let tenants = tenants().into_iter().take(taken).collect();
                serde_json::to_vec(&TenantsPage { tenants, next })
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
                let page = trimmed(tenants(), more, budget).unwrap();
                let body = serde_json::to_vec(&page).unwrap().len();
                assert_eq!(page.tenants.len(), expected, "{more} {budget}");
                assert_eq!(body, lens[expected - 1], "{more} {budget}");
                assert!(expected == 1 || body <= budget, "{more} {budget}");
                let next = (more || expected < count).then(|| ids[expected - 1].clone());
                assert_eq!(page.next, next, "{more} {budget}");
            }
        }
        let page = trimmed(Vec::new(), false, 0).unwrap();
        assert_eq!(
            serde_json::to_string(&page).unwrap(),
            r#"{"tenants":[],"next":null}"#
        );
        assert_eq!(PAGE_ENVELOPE, r#"{"tenants":[],"next":}"#.len());
    }

    /// The object is every column of the row, in its order, the status by
    /// its stored name and the creation time in whole microseconds, then
    /// the policy's two mirrors as given.
    #[test]
    fn the_object_is_every_column_and_the_two_mirrors() {
        let tenant = Tenant {
            id: "ten_a".into(),
            name: "Tenant A".into(),
            secret_namespace: "ns_a".into(),
            status: Status::Disabled,
            created_at: UNIX_EPOCH + Duration::from_micros(1_790_000_000_123_456),
            revision: 3,
        };
        assert_eq!(
            serde_json::to_string(&TenantObject::new(tenant.clone(), (true, false)).unwrap())
                .unwrap(),
            r#"{"id":"ten_a","name":"Tenant A","secret_namespace":"ns_a","status":"disabled","created_at":1790000000123456,"revision":3,"single_actor_mode":true,"widening_second_approver":false}"#
        );
        let object = TenantObject::new(tenant, (false, true)).unwrap();
        let value = serde_json::to_value(&object).unwrap();
        assert_eq!(
            (
                &value["single_actor_mode"],
                &value["widening_second_approver"]
            ),
            (&json!(false), &json!(true))
        );
    }

    /// The read class: instance `security_admin` first, then the four
    /// tenant roles of the path's tenant, and no other role or scope (an
    /// instance `auditor` is not in it).
    #[test]
    fn the_tenant_read_class_is_security_admin_and_every_tenant_role() {
        assert_eq!(
            readers("ten_a"),
            [
                (OperatorScope::Instance, AdminRole::SecurityAdmin),
                (OperatorScope::Tenant("ten_a"), AdminRole::TrustAdmin),
                (OperatorScope::Tenant("ten_a"), AdminRole::ClientAdmin),
                (OperatorScope::Tenant("ten_a"), AdminRole::ProviderAdmin),
                (OperatorScope::Tenant("ten_a"), AdminRole::Auditor),
            ]
        );
    }

    /// A missing policy row is the policy's 503, never a 404; any other
    /// store failure keeps its own mapping.
    #[test]
    fn a_missing_policy_row_is_unavailable_not_missing() {
        assert!(matches!(
            mirrors_unavailable(RegistryError::NotFound),
            AdminWriteError::PolicyUnavailable
        ));
        assert!(matches!(
            mirrors_unavailable(RegistryError::StaleRevision),
            AdminWriteError::Registry(RegistryError::StaleRevision)
        ));
        let answer = mirrors_read(RegistryError::NotFound);
        assert_eq!(answer.status(), axum::http::StatusCode::SERVICE_UNAVAILABLE);
    }
}
