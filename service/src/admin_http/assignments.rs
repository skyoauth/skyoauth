//! The audience tenant assignment routes (S10a-2): the create of an
//! assignment of a resource server, its update (the full replace or the
//! short disable), the page of one resource server's assignments and the
//! read of one (see the module docs of [`crate::admin_http`], "Tenant
//! assignments").
//!
//! Every route is an instance `security_admin`'s, as the resource server
//! routes are, and every route checks the resource server of its path
//! after the caller's role and before anything else: one that does not
//! exist is 404, and so is an assignment of another resource server. A
//! write is the request layer ([`AdminWrite`], [`parameter`], [`no_nul`]),
//! then [`run_write`] with no ID of its own; in its transaction the route
//! checks the role (403 without it), then that the resource server exists
//! (a create) or that the assignment exists and is of that resource server
//! (an update), reading no column of either row ([`parent`]), then calls
//! the [`crate::admin`] assignment write, which
//! takes its ID from the state's generator and decides everything else: the
//! authorization again (locked), the tenant check, the revision check, the
//! class of an update (status-only or not, from the stored row), the form
//! of `constraint_versions` (a create, or an update that is not
//! disable-only; [`crate::admin`], "Constraint schemas") and the
//! audit event. So a missing resource server is 404 before the library's
//! refusals (a missing or disabled tenant, a stale revision, a
//! `constraint_versions` not in its form), and the
//! update of another server's assignment writes nothing. None is gated (a
//! create is not in IR-052, and a re-enable is in D3's open group).
//!
//! A list, and a single-object read, reads in one `REPEATABLE READ`,
//! `READ ONLY` transaction: the caller's instance `security_admin` binding,
//! then, for a list, that the resource server exists and the page, and for
//! a single read the row, whose `resource_server_id` must be the path's, so
//! all see one snapshot; a credential that authenticates no one is 401, a
//! usable one without the role 403, before any row is read. Both read
//! `constraint_versions` as text and answer a stored value that cannot be
//! rendered as `null` ([`Rendered`]), for that assignment alone.

use axum::{
    Json,
    extract::{Path, State, rejection::PathRejection},
};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;

use super::dry_run::{Preview, Target};
use super::keysets::{WireStatus, status};
use super::objects::AssignmentObject;
use super::operations::{ListParams, end_read, list_query, store};
use super::operators::{admin_request, security_admin_read};
use super::page_body::{trim, unwritable};
use super::resource_servers::parent;
use super::sources::{DisableBody, PatchBody, stored_list};
use super::write::{
    AdminWrite, Runner, WRITE_BODY_LIMIT, Written, no_acknowledgement, no_nul, parameter,
};
use super::{AdminHttpError, AdminPeer, AdminState};
use crate::admin::{
    AdminWriteError, AssignmentCreate, create_audience_tenant_assignment,
    disable_audience_tenant_assignment, update_audience_tenant_assignment,
};
use crate::ids::IdKind;
use crate::persistence::registry::{
    AssignmentPage, AudienceTenantAssignmentChanges, Profile, Rendered, ServerChild,
    check_resource_server, check_server_child, get_audience_tenant_assignment_rendered,
    list_assignment_page,
};

/// The body of a create: exactly the new assignment's `tenant_id`,
/// `allowed_profiles` (each one of the stored profile names),
/// `allowed_scopes`, `constraint_versions` (a list of any JSON values here;
/// the writer checks its form) and `status`, all required. The resource
/// server is the path's: a `resource_server_id` member is unknown (400), as
/// are an ID (the server generates it) and `acknowledge_widening` (the
/// create is never gated).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CreateBody {
    tenant_id: String,
    #[serde(deserialize_with = "stored_list")]
    allowed_profiles: Vec<Profile>,
    allowed_scopes: Vec<String>,
    constraint_versions: Vec<serde_json::Value>,
    #[serde(deserialize_with = "status")]
    status: WireStatus,
}

impl CreateBody {
    /// The new assignment of `resource_server_id`, the path's.
    fn into_create(self, resource_server_id: String) -> AssignmentCreate {
        AssignmentCreate {
            resource_server_id,
            tenant_id: self.tenant_id,
            allowed_profiles: self.allowed_profiles,
            allowed_scopes: self.allowed_scopes,
            constraint_versions: self.constraint_versions,
            status: self.status.into(),
        }
    }
}

/// The body of a full replace: the four mutable members, all required (a
/// `PATCH` replaces them all), and `expected_revision`. `resource_server_id`
/// and `tenant_id` are immutable, so they are unknown members here (400),
/// as are the ID and `acknowledge_widening`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct UpdateBody {
    #[serde(deserialize_with = "stored_list")]
    allowed_profiles: Vec<Profile>,
    allowed_scopes: Vec<String>,
    constraint_versions: Vec<serde_json::Value>,
    #[serde(deserialize_with = "status")]
    status: WireStatus,
    expected_revision: i64,
}

no_acknowledgement!(CreateBody, UpdateBody);

impl UpdateBody {
    /// The changes and the expected revision.
    fn into_changes(self) -> (AudienceTenantAssignmentChanges, i64) {
        let changes = AudienceTenantAssignmentChanges {
            allowed_profiles: self.allowed_profiles,
            allowed_scopes: self.allowed_scopes,
            constraint_versions: self.constraint_versions,
            status: self.status.into(),
        };
        (changes, self.expected_revision)
    }
}

/// One page of a resource server's assignments: each the object a write
/// answers, and the cursor of the next page (the last ID) when an
/// assignment of that resource server follows the last one listed, else
/// `null`. As for the resource server list, a full page with nothing
/// behind it has `next` `null`, and a short page is not the last unless
/// `next` is `null` (the page is also cut by [`ASSIGNMENTS_PAGE_BUDGET`]).
#[derive(Debug, Serialize)]
pub(super) struct AssignmentsPage {
    tenant_assignments: Vec<AssignmentObject>,
    next: Option<String>,
}

/// The page budget of the assignment list: 1 MiB, the most bytes a page
/// body holds, measured as [`trimmed`] writes it, except a page of one
/// assignment, listed alone whatever its size (public-api API-163). The
/// same number bounds what [`list_assignment_page`] fetches, by
/// PostgreSQL's estimate of each row. An assignment's lists have no bound
/// of their own in the database (only the write's 64 KiB body bounds them).
pub(super) const ASSIGNMENTS_PAGE_BUDGET: usize = 1_048_576;

/// The bytes of a page body besides its assignments, the commas between
/// them and its `next`: `{"tenant_assignments":[` (23), `],"next":` (9) and
/// `}` (1).
const PAGE_ENVELOPE: usize = 33;

/// No ID of the route's own (see the module docs).
const NO_IDS: [IdKind; 0] = [];

/// `POST /admin/v1/resource-servers/{rs}/tenant-assignments`: the create of
/// an assignment of `{rs}`, 201 with the assignment. Never gated. A
/// `constraint_versions` that is not a list of positive integers, strictly
/// increasing and including `1`, is 400 `invalid_request`
/// ([`AdminWriteError::InvalidConstraintSchema`], after the tenant check
/// and before the ID is generated), in a dry run too.
pub(super) async fn create<R: Runner>(
    State(state): State<AdminState>,
    path: Result<Path<String>, PathRejection>,
    write: AdminWrite<CreateBody, WRITE_BODY_LIMIT, R>,
) -> Result<R::Answer<AssignmentObject, ()>, AdminHttpError> {
    let AdminWrite { peer, body, .. } = write;
    let Path(server_id) = parameter(path)?;
    no_nul([server_id.as_str()])?;
    let server = server_id.clone();
    let preview = Preview::create(move |assignment: &AssignmentObject| {
        vec![Target::Assignment {
            server,
            assignment: assignment.id().to_owned(),
        }]
    });
    let new = body.into_create(server_id);
    R::run(&state, &peer, NO_IDS, preview, |transaction, call| {
        Box::pin(async move {
            parent(
                transaction,
                call.public_identity,
                &new.resource_server_id,
                None,
            )
            .await?;
            let request = admin_request(&call);
            let audited = create_audience_tenant_assignment(transaction, &request, &new).await?;
            Ok::<_, AdminWriteError>(Written::Created(AssignmentObject::from(audited.row)))
        })
    })
    .await
}

/// `PATCH /admin/v1/resource-servers/{rs}/tenant-assignments/{assignment}`:
/// the full replace ([`update_audience_tenant_assignment`]) or the short
/// disable ([`disable_audience_tenant_assignment`], status-only: it writes
/// `status` and the revision alone, and answers a stored
/// `constraint_versions` it cannot render as `null`), each 200 with the
/// assignment at its new revision. Never gated. A full replace that is not
/// disable-only refuses a `constraint_versions` not in its form with 400
/// `invalid_request` ([`AdminWriteError::InvalidConstraintSchema`], after
/// the tenant check); a disable-only replace and the short disable do not
/// check it. A dry run answers the same.
pub(super) async fn update<R: Runner>(
    State(state): State<AdminState>,
    path: Result<Path<(String, String)>, PathRejection>,
    write: AdminWrite<PatchBody<UpdateBody>, WRITE_BODY_LIMIT, R>,
) -> Result<R::Answer<AssignmentObject, ()>, AdminHttpError> {
    let AdminWrite { peer, body, .. } = write;
    let Path((server_id, assignment_id)) = parameter(path)?;
    no_nul([server_id.as_str(), assignment_id.as_str()])?;
    let expected_revision = match &body {
        PatchBody::Disable(body) => body.expected_revision,
        PatchBody::Replace(body) => body.expected_revision,
    };
    let target = Target::Assignment {
        server: server_id.clone(),
        assignment: assignment_id.clone(),
    };
    let preview = Preview::update(target, expected_revision);
    R::run(&state, &peer, NO_IDS, preview, |transaction, call| {
        Box::pin(async move {
            parent(
                transaction,
                call.public_identity,
                &server_id,
                Some((ServerChild::Assignment, assignment_id.as_str())),
            )
            .await?;
            let request = admin_request(&call);
            let object = match body {
                PatchBody::Disable(DisableBody {
                    expected_revision, ..
                }) => {
                    let audited = disable_audience_tenant_assignment(
                        transaction,
                        &request,
                        &assignment_id,
                        expected_revision,
                    )
                    .await?;
                    AssignmentObject::from(audited.row)
                }
                PatchBody::Replace(body) => {
                    let (changes, expected_revision) = body.into_changes();
                    let audited = update_audience_tenant_assignment(
                        transaction,
                        &request,
                        &assignment_id,
                        expected_revision,
                        &changes,
                    )
                    .await?;
                    AssignmentObject::from(audited.row)
                }
            };
            Ok::<_, AdminWriteError>(Written::Updated(object))
        })
    })
    .await
}

/// The page of `assignments`, the fetched assignments by ID, where `more`
/// says whether one follows the last of them: the leading ones whose page
/// body, `{"tenant_assignments":[<e1>,...],"next":<n>}` with each element
/// and `<n>` measured as written, is at most `budget` bytes, but always the
/// first, and `next` the last listed ID exactly when one follows it
/// ([`trim`]).
fn trimmed(
    assignments: Vec<AssignmentObject>,
    more: bool,
    budget: usize,
) -> Result<AssignmentsPage, serde_json::Error> {
    let (tenant_assignments, next) = trim(
        assignments,
        more,
        (budget, PAGE_ENVELOPE),
        AssignmentObject::id,
    )?;
    Ok(AssignmentsPage {
        tenant_assignments,
        next,
    })
}

/// `GET /admin/v1/resource-servers/{rs}/tenant-assignments`: one page of
/// the assignments of `{rs}` by ID byte-wise, enabled and disabled alike,
/// each as a write answers it; a resource server that does not exist is
/// 404. The page is bounded by `limit` and by [`ASSIGNMENTS_PAGE_BUDGET`]:
/// [`list_assignment_page`] fetches the rows that PostgreSQL's estimate fits
/// in it, then [`trimmed`] leaves out the trailing ones the page body as
/// written does not fit; `next` is set exactly when an assignment of `{rs}`
/// follows the page's last.
pub(super) async fn list(
    peer: AdminPeer,
    State(state): State<AdminState>,
    path: Result<Path<String>, PathRejection>,
    query: ListParams,
) -> Result<Json<AssignmentsPage>, AdminHttpError> {
    let Path(server_id) = parameter(path)?;
    no_nul([server_id.as_str()])?;
    let query = list_query(query)?;
    let page = query.page();
    let mut transaction = security_admin_read(&state, &peer).await?;
    check_resource_server(&mut *transaction, &server_id)
        .await
        .map_err(store)?;
    let fetch_budget = i64::try_from(ASSIGNMENTS_PAGE_BUDGET).unwrap_or(i64::MAX);
    let AssignmentPage { assignments, more } =
        list_assignment_page(&mut transaction, &server_id, page, fetch_budget)
            .await
            .map_err(store)?;
    end_read(transaction).await?;
    let assignments = assignments
        .into_iter()
        .map(AssignmentObject::from)
        .collect();
    let page = trimmed(assignments, more, ASSIGNMENTS_PAGE_BUDGET).map_err(unwritable)?;
    Ok(Json(page))
}

/// `GET /admin/v1/resource-servers/{rs}/tenant-assignments/{assignment}`:
/// the assignment, as the list lists it and as its writes answer it (the
/// bare object); a resource server that does not exist, an assignment that
/// does not exist and an assignment of another resource server are each
/// 404. [`check_server_child`] checks that first, reading no column, so
/// another server's row is never loaded.
pub(super) async fn read(
    peer: AdminPeer,
    State(state): State<AdminState>,
    path: Result<Path<(String, String)>, PathRejection>,
) -> Result<Json<AssignmentObject>, AdminHttpError> {
    let Path((server_id, assignment_id)) = parameter(path)?;
    no_nul([server_id.as_str(), assignment_id.as_str()])?;
    let mut transaction = security_admin_read(&state, &peer).await?;
    let assignment = object(&mut transaction, &server_id, &assignment_id).await?;
    end_read(transaction).await?;
    Ok(Json(assignment))
}

/// The assignment as [`read`] answers it, read on `connection` (by `read`,
/// and by a dry run).
pub(super) async fn object(
    connection: &mut PgConnection,
    server_id: &str,
    assignment_id: &str,
) -> Result<AssignmentObject, AdminHttpError> {
    check_server_child(
        &mut *connection,
        ServerChild::Assignment,
        server_id,
        assignment_id,
    )
    .await
    .map_err(store)?;
    let row: Rendered<_> = get_audience_tenant_assignment_rendered(&mut *connection, assignment_id)
        .await
        .map_err(store)?;
    Ok(AssignmentObject::from(row))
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
    use crate::persistence::registry::{AudienceTenantAssignment, Status};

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

    fn create_value() -> Value {
        json!({
            "tenant_id": "ten_a",
            "allowed_profiles": ["wif", "human_cli"],
            "allowed_scopes": ["read", "write"],
            "constraint_versions": [1, {"v": "x"}, null],
            "status": "enabled",
        })
    }

    fn update_value() -> Value {
        json!({
            "allowed_profiles": ["human_session"],
            "allowed_scopes": [],
            "constraint_versions": [],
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

    #[tokio::test]
    async fn the_bodies_take_exactly_their_members() {
        let body: CreateBody = parse(&create_value().to_string()).await.unwrap();
        assert_eq!(
            body.into_create("rsrv_1".into()),
            AssignmentCreate {
                resource_server_id: "rsrv_1".into(),
                tenant_id: "ten_a".into(),
                allowed_profiles: vec![Profile::Wif, Profile::HumanCli],
                allowed_scopes: vec!["read".into(), "write".into()],
                constraint_versions: vec![json!(1), json!({"v": "x"}), Value::Null],
                status: Status::Enabled,
            }
        );
        let body: UpdateBody = parse(&update_value().to_string()).await.unwrap();
        assert_eq!(
            body.into_changes(),
            (
                AudienceTenantAssignmentChanges {
                    allowed_profiles: vec![Profile::HumanSession],
                    allowed_scopes: Vec::new(),
                    constraint_versions: Vec::new(),
                    status: Status::Disabled,
                },
                4
            )
        );
    }

    /// Every member is required, any other member is refused (the ID, the
    /// resource server, the revision, the acknowledgement and, on an
    /// update, the immutable `tenant_id`), and a profile or a status is one
    /// of its stored names as a JSON string.
    #[tokio::test]
    async fn a_malformed_assignment_body_is_400() {
        let mut creates = Vec::new();
        for name in create_value().as_object().unwrap().keys() {
            creates.push(without(create_value(), name));
        }
        for (name, value) in [
            ("id", json!("ata_mine")),
            ("resource_server_id", json!("rsrv_1")),
            ("revision", json!(1)),
            ("expected_revision", json!(1)),
            ("acknowledge_widening", json!(true)),
            ("allowed_profiles", json!(["WIF"])),
            ("allowed_profiles", json!([{"wif": null}])),
            ("allowed_profiles", json!("wif")),
            ("allowed_profiles", Value::Null),
            ("allowed_scopes", json!([1])),
            ("allowed_scopes", Value::Null),
            ("constraint_versions", json!({})),
            ("constraint_versions", Value::Null),
            ("status", json!({"enabled": null})),
            ("status", json!("Enabled")),
            ("tenant_id", Value::Null),
            ("tenant_id", json!(1)),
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
            ("tenant_id", json!("ten_a")),
            ("resource_server_id", json!("rsrv_1")),
            ("id", json!("ata_1")),
            ("revision", json!(4)),
            ("acknowledge_widening", json!(false)),
            ("expected_revision", json!("4")),
            ("expected_revision", Value::Null),
            ("allowed_profiles", json!(["human-cli"])),
            ("status", json!("retired")),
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
        assert_eq!(body.into_changes().1, 4);
        for body in [
            r#"{"status":"enabled","expected_revision":7}"#,
            r#"{"status":"disabled","expected_revision":7,"acknowledge_widening":true}"#,
            r#"{"status":"disabled","expected_revision":7,"tenant_id":"ten_a"}"#,
            r#"{"status":"disabled","expected_revision":7,"resource_server_id":"rsrv_1"}"#,
            r#"{"status":"disabled"}"#,
            r#"{"expected_revision":7}"#,
        ] {
            assert_eq!(
                parse::<PatchBody<UpdateBody>>(body).await.unwrap_err(),
                AdminHttpError::INVALID_REQUEST,
                "{body}"
            );
        }
    }

    /// The assignment `n`, whose ID has a character JSON escapes and grows
    /// with `n`, with a pad of `pad` bytes in `constraint_versions` and a
    /// number beyond `u64` there, which is written with an exponent.
    fn page_assignment(n: usize, pad: usize) -> AudienceTenantAssignment {
        AudienceTenantAssignment {
            id: format!("ata_\\{}{n}", "a".repeat(n)),
            resource_server_id: "rsrv_1".into(),
            tenant_id: format!("ten_{n}"),
            allowed_profiles: vec![Profile::Wif],
            allowed_scopes: vec!["read".into()],
            constraint_versions: vec![json!("x".repeat(pad)), json!(1.844_674_407_370_955_2e19)],
            status: Status::Enabled,
            revision: 1,
        }
    }

    /// A page holds the most leading assignments whose body, as written, is
    /// at most the budget, and at least the first: for every budget at, one
    /// byte below and one byte above each prefix's written body, the page is
    /// that prefix, written exactly as measured, and its `next` is its last
    /// ID exactly when one follows it (one left out, or `more`). An
    /// unrenderable row is `null` and measured so.
    #[test]
    fn a_page_holds_the_assignments_its_written_body_fits() {
        let pads = [100, 0, 300, 50, 7];
        let assignments = || -> Vec<AssignmentObject> {
            let mut assignments: Vec<AssignmentObject> = (pads.iter().enumerate())
                .map(|(n, pad)| page_assignment(n, *pad).into())
                .collect();
            assignments.push(AssignmentObject::from(Rendered {
                row: page_assignment(pads.len(), 0),
                rendered: false,
            }));
            assignments
        };
        let count = assignments().len();
        let ids: Vec<String> = assignments().iter().map(|a| a.id().to_owned()).collect();
        for more in [false, true] {
            let written = |taken: usize| {
                let next = (more || taken < count).then(|| ids[taken - 1].clone());
                let tenant_assignments = assignments().into_iter().take(taken).collect();
                serde_json::to_vec(&AssignmentsPage {
                    tenant_assignments,
                    next,
                })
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
                let page = trimmed(assignments(), more, budget).unwrap();
                let body = serde_json::to_vec(&page).unwrap().len();
                assert_eq!(page.tenant_assignments.len(), expected, "{more} {budget}");
                assert_eq!(body, lens[expected - 1], "{more} {budget}");
                assert!(expected == 1 || body <= budget, "{more} {budget}");
                let next = (more || expected < count).then(|| ids[expected - 1].clone());
                assert_eq!(page.next, next, "{more} {budget}");
            }
        }
        let page = trimmed(Vec::new(), false, 0).unwrap();
        assert_eq!(
            serde_json::to_string(&page).unwrap(),
            r#"{"tenant_assignments":[],"next":null}"#
        );
        assert_eq!(PAGE_ENVELOPE, r#"{"tenant_assignments":[],"next":}"#.len());
        let last = serde_json::to_value(&assignments()[count - 1]).unwrap();
        assert_eq!(last["constraint_versions"], Value::Null);
        let first = serde_json::to_string(&assignments()[0]).unwrap();
        assert!(first.contains("1.8446744073709552e+19"), "{first}");
    }

    /// The object is every column of the row, in its order, the enums by
    /// their stored names; a row read with an unrenderable
    /// `constraint_versions` answers `null` there, never the placeholder.
    #[test]
    fn the_object_is_every_column_and_null_for_an_unrendered_list() {
        let row = AudienceTenantAssignment {
            id: "ata_1".into(),
            resource_server_id: "rsrv_1".into(),
            tenant_id: "ten_a".into(),
            allowed_profiles: vec![Profile::HumanSession, Profile::Wif],
            allowed_scopes: vec!["read".into()],
            constraint_versions: vec![json!({"v": 1})],
            status: Status::Disabled,
            revision: 3,
        };
        assert_eq!(
            serde_json::to_string(&AssignmentObject::from(row.clone())).unwrap(),
            r#"{"id":"ata_1","resource_server_id":"rsrv_1","tenant_id":"ten_a","allowed_profiles":["human_session","wif"],"allowed_scopes":["read"],"constraint_versions":[{"v":1}],"status":"disabled","revision":3}"#
        );
        let rendered = Rendered {
            row: row.clone(),
            rendered: true,
        };
        assert_eq!(
            serde_json::to_value(AssignmentObject::from(rendered)).unwrap()["constraint_versions"],
            json!([{"v": 1}])
        );
        let placeholder = Rendered {
            row: AudienceTenantAssignment {
                constraint_versions: Vec::new(),
                ..row
            },
            rendered: false,
        };
        assert_eq!(
            serde_json::to_value(AssignmentObject::from(placeholder)).unwrap()["constraint_versions"],
            Value::Null
        );
    }
}
