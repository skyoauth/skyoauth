//! The resource server routes (S10a-1): the create of a resource server,
//! its update (the full replace or the short disable), the page of resource
//! servers and the read of one (see the module docs of
//! [`crate::admin_http`], "Resource servers").
//!
//! Every route is an instance `security_admin`'s, as the egress allowlist
//! routes are. A write is the request layer ([`AdminWrite`], [`parameter`],
//! [`no_nul`]), then [`run_write`] with no ID of its own: the
//! [`crate::admin`] resource server writes take theirs from the state's
//! generator and decide everything else: the authorization, the revision
//! check, the class of an update (status-only or not, from the stored row)
//! and the audit event. None is gated (a create is not in IR-052, and a
//! re-enable is in D3's open group). A route adds no check of its own.
//! The writes under a resource server's path (`assignments`, `actions`,
//! `checkers`) share this module's [`parent`] check of the path.
//!
//! A list, and a single-object read, reads in one `REPEATABLE READ`,
//! `READ ONLY` transaction: the caller's instance `security_admin` binding,
//! then the page or the row, so both see one snapshot; a credential that
//! authenticates no one is 401, a usable one without the role 403, before
//! any row is read. Both read `constraint_versions` as text and answer a
//! stored value that cannot be rendered as `null` ([`Rendered`]), for that
//! resource server alone.

use axum::{
    Json,
    extract::{Path, State, rejection::PathRejection},
};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, Postgres, Transaction};

use super::dry_run::{Preview, Target};
use super::keysets::{WireStatus, status};
use super::objects::ResourceServerObject;
use super::operations::{ListParams, end_read, list_query, store};
use super::operators::{admin_request, security_admin_read};
use super::page_body::{trim, unwritable};
use super::sources::{DisableBody, PatchBody, stored_list};
use super::write::{
    AdminWrite, Runner, WRITE_BODY_LIMIT, Written, no_acknowledgement, no_nul, parameter,
};
use super::{AdminHttpError, AdminPeer, AdminState};
use crate::admin::{
    AdminWriteError, ResourceServerCreate, create_resource_server, disable_resource_server,
    update_resource_server,
};
use crate::ids::IdKind;
use crate::persistence::registry::{
    AdminRole, OperatorRequest, OperatorScope, Profile, Rendered, ResourceServerChanges,
    ResourceServerPage, ServerChild, authorize_operator, check_resource_server, check_server_child,
    get_resource_server_rendered, list_resource_server_page,
};

/// The body of a create: exactly the new resource server's `audience`,
/// `name`, `allowed_profiles` (each one of the stored profile names),
/// `scopes`, `constraint_versions` (a list of any JSON values here; the
/// writer checks its schema form, [`crate::admin`], "Constraint schemas")
/// and `status`, all required. No ID (the server generates it) and no
/// `acknowledge_widening` (the create is never gated): either is an unknown
/// member (400).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CreateBody {
    audience: String,
    name: String,
    #[serde(deserialize_with = "stored_list")]
    allowed_profiles: Vec<Profile>,
    scopes: Vec<String>,
    constraint_versions: Vec<serde_json::Value>,
    #[serde(deserialize_with = "status")]
    status: WireStatus,
}

impl From<CreateBody> for ResourceServerCreate {
    fn from(body: CreateBody) -> Self {
        Self {
            audience: body.audience,
            name: body.name,
            allowed_profiles: body.allowed_profiles,
            scopes: body.scopes,
            constraint_versions: body.constraint_versions,
            status: body.status.into(),
        }
    }
}

/// The body of a full replace: the five mutable members, all required (a
/// `PATCH` replaces them all), and `expected_revision`. `audience` is
/// immutable, so it is an unknown member here (400), as are the ID and
/// `acknowledge_widening`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct UpdateBody {
    name: String,
    #[serde(deserialize_with = "stored_list")]
    allowed_profiles: Vec<Profile>,
    scopes: Vec<String>,
    constraint_versions: Vec<serde_json::Value>,
    #[serde(deserialize_with = "status")]
    status: WireStatus,
    expected_revision: i64,
}

no_acknowledgement!(CreateBody, UpdateBody);

impl UpdateBody {
    /// The changes and the expected revision.
    fn into_changes(self) -> (ResourceServerChanges, i64) {
        let changes = ResourceServerChanges {
            name: self.name,
            allowed_profiles: self.allowed_profiles,
            scopes: self.scopes,
            constraint_versions: self.constraint_versions,
            status: self.status.into(),
        };
        (changes, self.expected_revision)
    }
}

/// One page of resource servers: each the object a write answers, and the
/// cursor of the next page (the last ID) when a resource server follows
/// the last one listed, else `null`. As for the trust sources list, a full
/// page with nothing behind it has `next` `null`, and a short page is not
/// the last unless `next` is `null` (the page is also cut by
/// [`RESOURCE_SERVERS_PAGE_BUDGET`]).
#[derive(Debug, Serialize)]
pub(super) struct ResourceServersPage {
    resource_servers: Vec<ResourceServerObject>,
    next: Option<String>,
}

/// The page budget of the resource server list: 1 MiB, the most bytes a
/// page body holds, measured as [`trimmed`] writes it, except a page of one
/// resource server, listed alone whatever its size (public-api API-163).
/// The same number bounds what [`list_resource_server_page`] fetches, by
/// PostgreSQL's estimate of each row. A resource server's lists have no
/// bound of their own in the database (only the write's 64 KiB body bounds
/// them), so 500 of them could otherwise make a page of tens of MiB.
pub(super) const RESOURCE_SERVERS_PAGE_BUDGET: usize = 1_048_576;

/// The bytes of a page body besides its resource servers, the commas
/// between them and its `next`: `{"resource_servers":[` (21), `],"next":`
/// (9) and `}` (1).
const PAGE_ENVELOPE: usize = 31;

/// No ID of the route's own (see the module docs).
const NO_IDS: [IdKind; 0] = [];

/// The checks a write under the path of the resource server `server_id`
/// (an assignment's, an action's or a checker's, its tenant set's
/// included) makes before its library call, in its
/// transaction: the caller is an instance `security_admin` (403
/// otherwise), then, for a create (`child` `None`), the resource server
/// exists, and for an update, the child `child` exists, is of that resource
/// server, and the server exists
/// (404 otherwise, for each; a child's resource server is immutable). Each
/// reads no column of the row it checks ([`check_resource_server`],
/// [`check_server_child`]) and takes no lock: the library call authorizes
/// again, locked, and reads the child again.
pub(super) async fn parent(
    transaction: &mut Transaction<'static, Postgres>,
    public_identity: &str,
    server_id: &str,
    child: Option<(ServerChild, &str)>,
) -> Result<(), AdminWriteError> {
    let role = OperatorRequest {
        public_identity,
        scope: OperatorScope::Instance,
        role: AdminRole::SecurityAdmin,
    };
    if authorize_operator(&mut **transaction, &role)
        .await?
        .is_none()
    {
        return Err(AdminWriteError::Unauthorized);
    }
    match child {
        None => check_resource_server(&mut **transaction, server_id).await?,
        Some((child, id)) => check_server_child(&mut **transaction, child, server_id, id).await?,
    }
    Ok(())
}

/// `POST /admin/v1/resource-servers`: the create, 201 with the resource
/// server. Never gated. A `constraint_versions` not in the schema form is
/// 400 `invalid_request` ([`AdminWriteError::InvalidConstraintSchema`],
/// before the ID is generated), in a dry run too.
pub(super) async fn create<R: Runner>(
    State(state): State<AdminState>,
    write: AdminWrite<CreateBody, WRITE_BODY_LIMIT, R>,
) -> Result<R::Answer<ResourceServerObject, ()>, AdminHttpError> {
    let AdminWrite { peer, body, .. } = write;
    let new = ResourceServerCreate::from(body);
    let preview = Preview::create(|server: &ResourceServerObject| {
        vec![Target::ResourceServer {
            server: server.id().to_owned(),
        }]
    });
    R::run(&state, &peer, NO_IDS, preview, |transaction, call| {
        Box::pin(async move {
            let request = admin_request(&call);
            let audited = create_resource_server(transaction, &request, &new).await?;
            Ok::<_, AdminWriteError>(Written::Created(ResourceServerObject::from(audited.row)))
        })
    })
    .await
}

/// `PATCH /admin/v1/resource-servers/{rs}`: the full replace
/// ([`update_resource_server`]) or the short disable
/// ([`disable_resource_server`], status-only: it writes `status` and the
/// revision alone, and answers a stored `constraint_versions` it cannot
/// render as `null`), each 200 with the resource server at its new
/// revision. Never gated. A full replace that is not disable-only refuses a
/// `constraint_versions` not in the schema form with 400 `invalid_request`
/// ([`AdminWriteError::InvalidConstraintSchema`]) and, under the resource
/// server row's lock, a schema whose version 1 leaves out a dimension an
/// enabled action requires with 409 `conflict`
/// ([`AdminWriteError::RequiredDimensionInUse`]); a disable-only replace and
/// the short disable check neither. A dry run answers the same.
pub(super) async fn update<R: Runner>(
    State(state): State<AdminState>,
    path: Result<Path<String>, PathRejection>,
    write: AdminWrite<PatchBody<UpdateBody>, WRITE_BODY_LIMIT, R>,
) -> Result<R::Answer<ResourceServerObject, ()>, AdminHttpError> {
    let AdminWrite { peer, body, .. } = write;
    let Path(server_id) = parameter(path)?;
    no_nul([server_id.as_str()])?;
    let expected_revision = match &body {
        PatchBody::Disable(body) => body.expected_revision,
        PatchBody::Replace(body) => body.expected_revision,
    };
    let target = Target::ResourceServer {
        server: server_id.clone(),
    };
    let preview = Preview::update(target, expected_revision);
    R::run(&state, &peer, NO_IDS, preview, |transaction, call| {
        Box::pin(async move {
            let request = admin_request(&call);
            let object = match body {
                PatchBody::Disable(DisableBody {
                    expected_revision, ..
                }) => {
                    let audited = disable_resource_server(
                        transaction,
                        &request,
                        &server_id,
                        expected_revision,
                    )
                    .await?;
                    ResourceServerObject::from(audited.row)
                }
                PatchBody::Replace(body) => {
                    let (changes, expected_revision) = body.into_changes();
                    let audited = update_resource_server(
                        transaction,
                        &request,
                        &server_id,
                        expected_revision,
                        &changes,
                    )
                    .await?;
                    ResourceServerObject::from(audited.row)
                }
            };
            Ok::<_, AdminWriteError>(Written::Updated(object))
        })
    })
    .await
}

/// The page of `servers`, the fetched resource servers by ID, where `more`
/// says whether one follows the last of them: the leading ones whose page
/// body, `{"resource_servers":[<e1>,...],"next":<n>}` with each element
/// and `<n>` measured as written, is at most `budget` bytes, but always the
/// first, and `next` the last listed ID exactly when one follows it
/// ([`trim`]).
fn trimmed(
    servers: Vec<ResourceServerObject>,
    more: bool,
    budget: usize,
) -> Result<ResourceServersPage, serde_json::Error> {
    let (resource_servers, next) = trim(
        servers,
        more,
        (budget, PAGE_ENVELOPE),
        ResourceServerObject::id,
    )?;
    Ok(ResourceServersPage {
        resource_servers,
        next,
    })
}

/// `GET /admin/v1/resource-servers`: one page of resource servers by ID
/// byte-wise, enabled and disabled alike, each as a write answers it. The
/// page is bounded by `limit` and by [`RESOURCE_SERVERS_PAGE_BUDGET`]:
/// [`list_resource_server_page`] fetches the rows that PostgreSQL's
/// estimate fits in it, then [`trimmed`] leaves out the trailing ones the
/// page body as written does not fit; `next` is set exactly when a resource
/// server follows the page's last.
pub(super) async fn list(
    peer: AdminPeer,
    State(state): State<AdminState>,
    query: ListParams,
) -> Result<Json<ResourceServersPage>, AdminHttpError> {
    let query = list_query(query)?;
    let page = query.page();
    let mut transaction = security_admin_read(&state, &peer).await?;
    let fetch_budget = i64::try_from(RESOURCE_SERVERS_PAGE_BUDGET).unwrap_or(i64::MAX);
    let ResourceServerPage { servers, more } =
        list_resource_server_page(&mut transaction, page, fetch_budget)
            .await
            .map_err(store)?;
    end_read(transaction).await?;
    let servers = servers
        .into_iter()
        .map(ResourceServerObject::from)
        .collect();
    let page = trimmed(servers, more, RESOURCE_SERVERS_PAGE_BUDGET).map_err(unwritable)?;
    Ok(Json(page))
}

/// `GET /admin/v1/resource-servers/{rs}`: the resource server, as the list
/// lists it and as its writes answer it (the bare object, as an operation
/// read answers its operation); one that does not exist is 404.
pub(super) async fn read(
    peer: AdminPeer,
    State(state): State<AdminState>,
    path: Result<Path<String>, PathRejection>,
) -> Result<Json<ResourceServerObject>, AdminHttpError> {
    let Path(server_id) = parameter(path)?;
    no_nul([server_id.as_str()])?;
    let mut transaction = security_admin_read(&state, &peer).await?;
    let server = object(&mut transaction, &server_id).await?;
    end_read(transaction).await?;
    Ok(Json(server))
}

/// The resource server as [`read`] answers it, read on `connection` (by
/// `read`, and by a dry run).
pub(super) async fn object(
    connection: &mut PgConnection,
    server_id: &str,
) -> Result<ResourceServerObject, AdminHttpError> {
    let row: Rendered<_> = get_resource_server_rendered(&mut *connection, server_id)
        .await
        .map_err(store)?;
    Ok(ResourceServerObject::from(row))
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
    use crate::persistence::registry::{ResourceServer, Status};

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
            "audience": "https://api.example.com",
            "name": "api",
            "allowed_profiles": ["wif", "human_cli"],
            "scopes": ["read", "write"],
            "constraint_versions": [1, {"v": "x"}, null],
            "status": "enabled",
        })
    }

    fn update_value() -> Value {
        json!({
            "name": "api 2",
            "allowed_profiles": ["human_session"],
            "scopes": [],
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
            ResourceServerCreate::from(body),
            ResourceServerCreate {
                audience: "https://api.example.com".into(),
                name: "api".into(),
                allowed_profiles: vec![Profile::Wif, Profile::HumanCli],
                scopes: vec!["read".into(), "write".into()],
                constraint_versions: vec![json!(1), json!({"v": "x"}), Value::Null],
                status: Status::Enabled,
            }
        );
        let body: UpdateBody = parse(&update_value().to_string()).await.unwrap();
        assert_eq!(
            body.into_changes(),
            (
                ResourceServerChanges {
                    name: "api 2".into(),
                    allowed_profiles: vec![Profile::HumanSession],
                    scopes: Vec::new(),
                    constraint_versions: Vec::new(),
                    status: Status::Disabled,
                },
                4
            )
        );
    }

    /// Every member is required, any other member is refused (the ID, the
    /// revision, the acknowledgement and, on an update, the immutable
    /// `audience`), and a profile or a status is one of its stored names
    /// as a JSON string.
    #[tokio::test]
    async fn a_malformed_resource_server_body_is_400() {
        let mut creates = Vec::new();
        for name in create_value().as_object().unwrap().keys() {
            creates.push(without(create_value(), name));
        }
        for (name, value) in [
            ("id", json!("rsrv_mine")),
            ("revision", json!(1)),
            ("expected_revision", json!(1)),
            ("acknowledge_widening", json!(true)),
            ("allowed_profiles", json!(["WIF"])),
            ("allowed_profiles", json!([{"wif": null}])),
            ("allowed_profiles", json!("wif")),
            ("allowed_profiles", Value::Null),
            ("scopes", json!([1])),
            ("scopes", Value::Null),
            ("constraint_versions", json!({})),
            ("constraint_versions", Value::Null),
            ("status", json!({"enabled": null})),
            ("status", json!("Enabled")),
            ("audience", Value::Null),
            ("name", json!(1)),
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
            ("audience", json!("https://api.example.com")),
            ("id", json!("rsrv_1")),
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
            r#"{"status":"disabled","expected_revision":7,"audience":"a"}"#,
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

    /// The resource server `n`, whose ID has a character JSON escapes and
    /// grows with `n`, with a pad of `pad` bytes in `constraint_versions`
    /// and a number beyond `u64` there, which is written with an exponent.
    fn page_server(n: usize, pad: usize) -> ResourceServer {
        ResourceServer {
            id: format!("rsrv_\\{}{n}", "a".repeat(n)),
            audience: format!("https://api{n}.example.com"),
            name: format!("api-{n}"),
            allowed_profiles: vec![Profile::Wif],
            scopes: vec!["read".into()],
            constraint_versions: vec![json!("x".repeat(pad)), json!(1.844_674_407_370_955_2e19)],
            status: Status::Enabled,
            revision: 1,
        }
    }

    /// A page holds the most leading resource servers whose body, as
    /// written, is at most the budget, and at least the first: for every
    /// budget at, one byte below and one byte above each prefix's written
    /// body, the page is that prefix, written exactly as measured, and its
    /// `next` is its last ID exactly when one follows it (one left out, or
    /// `more`). An unrenderable row is `null` and measured so.
    #[test]
    fn a_page_holds_the_resource_servers_its_written_body_fits() {
        let pads = [100, 0, 300, 50, 7];
        let servers = || -> Vec<ResourceServerObject> {
            let mut servers: Vec<ResourceServerObject> = (pads.iter().enumerate())
                .map(|(n, pad)| page_server(n, *pad).into())
                .collect();
            servers.push(ResourceServerObject::from(Rendered {
                row: page_server(pads.len(), 0),
                rendered: false,
            }));
            servers
        };
        let count = servers().len();
        let ids: Vec<String> = servers().iter().map(|s| s.id().to_owned()).collect();
        for more in [false, true] {
            let written = |taken: usize| {
                let next = (more || taken < count).then(|| ids[taken - 1].clone());
                let resource_servers = servers().into_iter().take(taken).collect();
                serde_json::to_vec(&ResourceServersPage {
                    resource_servers,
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
                let page = trimmed(servers(), more, budget).unwrap();
                let body = serde_json::to_vec(&page).unwrap().len();
                assert_eq!(page.resource_servers.len(), expected, "{more} {budget}");
                assert_eq!(body, lens[expected - 1], "{more} {budget}");
                assert!(expected == 1 || body <= budget, "{more} {budget}");
                let next = (more || expected < count).then(|| ids[expected - 1].clone());
                assert_eq!(page.next, next, "{more} {budget}");
            }
        }
        let page = trimmed(Vec::new(), false, 0).unwrap();
        assert_eq!(
            serde_json::to_string(&page).unwrap(),
            r#"{"resource_servers":[],"next":null}"#
        );
        assert_eq!(PAGE_ENVELOPE, r#"{"resource_servers":[],"next":}"#.len());
        let last = serde_json::to_value(&servers()[count - 1]).unwrap();
        assert_eq!(last["constraint_versions"], Value::Null);
        let first = serde_json::to_string(&servers()[0]).unwrap();
        assert!(first.contains("1.8446744073709552e+19"), "{first}");
    }

    /// The object is every column of the row, in its order, the enums by
    /// their stored names; a row read with an unrenderable
    /// `constraint_versions` answers `null` there, never the placeholder.
    #[test]
    fn the_object_is_every_column_and_null_for_an_unrendered_list() {
        let row = ResourceServer {
            id: "rsrv_1".into(),
            audience: "https://api.example.com".into(),
            name: "api".into(),
            allowed_profiles: vec![Profile::HumanSession, Profile::Wif],
            scopes: vec!["read".into()],
            constraint_versions: vec![json!({"v": 1})],
            status: Status::Disabled,
            revision: 3,
        };
        assert_eq!(
            serde_json::to_string(&ResourceServerObject::from(row.clone())).unwrap(),
            r#"{"id":"rsrv_1","audience":"https://api.example.com","name":"api","allowed_profiles":["human_session","wif"],"scopes":["read"],"constraint_versions":[{"v":1}],"status":"disabled","revision":3}"#
        );
        let rendered = Rendered {
            row: row.clone(),
            rendered: true,
        };
        assert_eq!(
            serde_json::to_value(ResourceServerObject::from(rendered)).unwrap()["constraint_versions"],
            json!([{"v": 1}])
        );
        let placeholder = Rendered {
            row: ResourceServer {
                constraint_versions: Vec::new(),
                ..row
            },
            rendered: false,
        };
        assert_eq!(
            serde_json::to_value(ResourceServerObject::from(placeholder)).unwrap()["constraint_versions"],
            Value::Null
        );
    }
}
