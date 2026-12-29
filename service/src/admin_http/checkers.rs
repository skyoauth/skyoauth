//! The checker routes (S10a-4): the create of a checker of a resource
//! server, its update (a key rotation or a status change), the addition and
//! removal of one tenant of its tenant set, the page of one resource
//! server's checkers and the read of one (see the module docs of
//! [`crate::admin_http`], "Checkers").
//!
//! Every route is an instance `security_admin`'s, as the other routes under
//! a resource server's path are, and every route checks the resource
//! server of its path after the caller's role and before anything else:
//! one that does not exist is 404, and so is a checker of another resource
//! server. A write is the request layer ([`AdminWrite`], [`parameter`],
//! [`no_nul`]), then [`run_write`] with no ID of its own; in its
//! transaction the route checks the role (403 without it), then that the
//! resource server exists (a create) or that the checker exists and is of
//! that resource server (every other write), reading no column of either
//! row ([`parent`]), then calls the [`crate::admin`] checker write, which
//! takes its ID from the state's generator and decides everything else: the
//! authorization again (locked), the key's checks (its form, then the
//! signature algorithm policy), the list-set bound, the tenant check, the
//! revision check, the class of an update and the audit events. So a
//! missing resource server is 404 before the library's refusals (a key it
//! does not accept, a stale revision, a missing or disabled tenant, a full
//! set), and a write to another server's checker writes nothing. None is
//! gated (a checker write is in D3's open group).
//!
//! The `PATCH` has no short disable: its full body is
//! `{"public_key_der":null,"status":"disabled","expected_revision":n}`,
//! which names no stored value (a `null` key keeps the stored one), so
//! `disable_resource_server_checker` is served by no route. A tenant set
//! change answers the checker at its new revision.
//!
//! A list, and a single-object read, reads in one `REPEATABLE READ`,
//! `READ ONLY` transaction: the caller's instance `security_admin` binding,
//! then, for a list, that the resource server exists and the page, and for
//! a single read that the server exists and the checker is its, then the
//! row, so all see one snapshot; a credential that authenticates no one is
//! 401, a usable one without the role 403, before any row is read. A
//! checker's columns are text within their `CHECK`s and its tenant set text
//! rows (`0003`), so its rows are read as stored and every one renders.

use axum::{
    Json,
    extract::{Path, State, rejection::PathRejection},
};
use serde::{Deserialize, Deserializer, Serialize};
use sqlx::PgConnection;

use super::dry_run::{Preview, Target};
use super::keysets::{WireStatus, status};
use super::objects::CheckerObject;
use super::operations::{ListParams, end_read, list_query, store};
use super::operators::{admin_request, der, security_admin_read};
use super::page_body::{trim, unwritable};
use super::resource_servers::parent;
use super::write::{
    AdminWrite, RemoveBody, Runner, WRITE_BODY_LIMIT, Written, no_acknowledgement, no_nul,
    parameter, required,
};
use super::{AdminHttpError, AdminPeer, AdminState};
use crate::admin::{
    AdminWriteError, CheckerChanges, CheckerCreate, add_resource_server_checker_tenant,
    create_resource_server_checker, remove_resource_server_checker_tenant,
    update_resource_server_checker,
};
use crate::ids::IdKind;
use crate::persistence::registry::{
    CheckerPage, ServerChild, check_resource_server, check_server_child,
    get_resource_server_checker, list_checker_page,
};

/// The body of a create: exactly the new checker's `public_key_der` (the
/// DER `SubjectPublicKeyInfo` of its mTLS key as canonical unpadded
/// base64url, as an operator enrollment's) and `status`, both required. The
/// resource server is the path's: a `resource_server_id` member is unknown
/// (400), as are an ID (the server generates it), an identity (the server
/// derives it from the key), a tenant set (a checker starts with none) and
/// `acknowledge_widening` (the create is never gated).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CreateBody {
    #[serde(deserialize_with = "der")]
    public_key_der: Vec<u8>,
    #[serde(deserialize_with = "status")]
    status: WireStatus,
}

impl CreateBody {
    /// The new checker of `resource_server_id`, the path's.
    fn into_create(self, resource_server_id: String) -> CheckerCreate {
        CheckerCreate {
            resource_server_id,
            public_key_der: self.public_key_der,
            status: self.status.into(),
        }
    }
}

/// The body of an update: `public_key_der` (`null` keeps the stored key, a
/// key rotates to it; required either way), `status` and
/// `expected_revision`. The tenant set has routes of its own, so
/// `allowed_tenant_ids` is an unknown member here (400), as are the
/// immutable `resource_server_id`, the ID, the identity and
/// `acknowledge_widening`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct UpdateBody {
    #[serde(deserialize_with = "rotation")]
    public_key_der: Option<Vec<u8>>,
    #[serde(deserialize_with = "status")]
    status: WireStatus,
    expected_revision: i64,
}

impl UpdateBody {
    /// The changes and the expected revision.
    fn into_changes(self) -> (CheckerChanges, i64) {
        let changes = CheckerChanges {
            public_key_der: self.public_key_der,
            status: self.status.into(),
        };
        (changes, self.expected_revision)
    }
}

/// An update's `public_key_der`: required, `null` (no rotation) or a key's
/// bytes as [`der`] reads a create's.
fn rotation<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<Vec<u8>>, D::Error> {
    /// A key's bytes, read by [`der`].
    struct Key(Vec<u8>);

    impl<'de> Deserialize<'de> for Key {
        fn deserialize<E: Deserializer<'de>>(deserializer: E) -> Result<Self, E::Error> {
            der(deserializer).map(Key)
        }
    }

    Ok(required::<D, Key>(deserializer)?.map(|Key(bytes)| bytes))
}

/// The body of a tenant addition: exactly `tenant_id`, the tenant added to
/// the set (a body member: it names another object, the tenant), and
/// `expected_revision`, the checker's. Never gated, so no
/// `acknowledge_widening`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct TenantBody {
    tenant_id: String,
    expected_revision: i64,
}

no_acknowledgement!(CreateBody, UpdateBody, TenantBody);

/// One page of a resource server's checkers: each the object a write
/// answers, and the cursor of the next page (the last ID) when a checker of
/// that resource server follows the last one listed, else `null`. As for
/// the action list, a full page with nothing behind it has `next` `null`,
/// and a short page is not the last unless `next` is `null` (the page is
/// also cut by [`CHECKERS_PAGE_BUDGET`]).
#[derive(Debug, Serialize)]
pub(super) struct CheckersPage {
    checker_identities: Vec<CheckerObject>,
    next: Option<String>,
}

/// The page budget of the checker list: 1 MiB, the most bytes a page body
/// holds, measured as [`trimmed`] writes it, except a page of one checker,
/// listed alone whatever its size (public-api API-163). The same number
/// bounds what [`list_checker_page`] fetches, by PostgreSQL's estimate of
/// each row. A checker's tenant set holds at most 1,024 tenants through the
/// service, but one written outside it can hold more.
pub(super) const CHECKERS_PAGE_BUDGET: usize = 1_048_576;

/// The bytes of a page body besides its checkers, the commas between them
/// and its `next`: `{"checker_identities":[` (23), `],"next":` (9) and `}`
/// (1).
const PAGE_ENVELOPE: usize = 33;

/// No ID of the route's own (see the module docs).
const NO_IDS: [IdKind; 0] = [];

/// The checker of a path, the object every update of it changes (its tenant
/// set's included).
fn checker(server_id: &str, checker_id: &str) -> Target {
    Target::Checker {
        server: server_id.to_owned(),
        checker: checker_id.to_owned(),
    }
}

/// `POST /admin/v1/resource-servers/{rs}/checker-identities`: the create of
/// a checker of `{rs}`, with an empty tenant set, 201 with the checker.
/// Never gated.
pub(super) async fn create<R: Runner>(
    State(state): State<AdminState>,
    path: Result<Path<String>, PathRejection>,
    write: AdminWrite<CreateBody, WRITE_BODY_LIMIT, R>,
) -> Result<R::Answer<CheckerObject, ()>, AdminHttpError> {
    let AdminWrite { peer, body, .. } = write;
    let Path(server_id) = parameter(path)?;
    no_nul([server_id.as_str()])?;
    let server = server_id.clone();
    let preview = Preview::create(move |checker: &CheckerObject| {
        vec![Target::Checker {
            server,
            checker: checker.id().to_owned(),
        }]
    })
    // The key itself is in no read: the checker shows its identity and
    // algorithm.
    .not_shown(&["public_key_der"]);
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
            let audited = create_resource_server_checker(transaction, &request, &new).await?;
            Ok::<_, AdminWriteError>(Written::Created(CheckerObject::from(audited.row)))
        })
    })
    .await
}

/// `PATCH /admin/v1/resource-servers/{rs}/checker-identities/{checker}`: a
/// rotation, a status change or both ([`update_resource_server_checker`];
/// `resource_server_checker.update`, or `.enable` or `.disable` when only
/// the status changes), 200 with the checker at its new revision, its
/// tenant set unchanged. Never gated.
pub(super) async fn update<R: Runner>(
    State(state): State<AdminState>,
    path: Result<Path<(String, String)>, PathRejection>,
    write: AdminWrite<UpdateBody, WRITE_BODY_LIMIT, R>,
) -> Result<R::Answer<CheckerObject, ()>, AdminHttpError> {
    let AdminWrite { peer, body, .. } = write;
    let Path((server_id, checker_id)) = parameter(path)?;
    no_nul([server_id.as_str(), checker_id.as_str()])?;
    // A rotation's key itself is in no read, as at the create.
    let not_shown: &'static [&'static str] = if body.public_key_der.is_some() {
        &["public_key_der"]
    } else {
        &[]
    };
    let (changes, expected_revision) = body.into_changes();
    let preview =
        Preview::update(checker(&server_id, &checker_id), expected_revision).not_shown(not_shown);
    R::run(&state, &peer, NO_IDS, preview, |transaction, call| {
        Box::pin(async move {
            parent(
                transaction,
                call.public_identity,
                &server_id,
                Some((ServerChild::Checker, checker_id.as_str())),
            )
            .await?;
            let request = admin_request(&call);
            let audited = update_resource_server_checker(
                transaction,
                &request,
                &checker_id,
                expected_revision,
                &changes,
            )
            .await?;
            Ok::<_, AdminWriteError>(Written::Updated(CheckerObject::from(audited.row)))
        })
    })
    .await
}

/// `POST /admin/v1/resource-servers/{rs}/checker-identities/{checker}/tenants`:
/// the addition of `tenant_id` to the checker's tenant set
/// ([`add_resource_server_checker_tenant`], `resource_server_checker.update`),
/// 200 with the checker at its new revision. Never gated.
pub(super) async fn add_tenant<R: Runner>(
    State(state): State<AdminState>,
    path: Result<Path<(String, String)>, PathRejection>,
    write: AdminWrite<TenantBody, WRITE_BODY_LIMIT, R>,
) -> Result<R::Answer<CheckerObject, ()>, AdminHttpError> {
    let AdminWrite { peer, body, .. } = write;
    let Path((server_id, checker_id)) = parameter(path)?;
    no_nul([server_id.as_str(), checker_id.as_str()])?;
    let TenantBody {
        tenant_id,
        expected_revision,
    } = body;
    let preview = Preview::update(checker(&server_id, &checker_id), expected_revision);
    R::run(&state, &peer, NO_IDS, preview, |transaction, call| {
        Box::pin(async move {
            parent(
                transaction,
                call.public_identity,
                &server_id,
                Some((ServerChild::Checker, checker_id.as_str())),
            )
            .await?;
            let request = admin_request(&call);
            let audited = add_resource_server_checker_tenant(
                transaction,
                &request,
                &checker_id,
                expected_revision,
                &tenant_id,
            )
            .await?;
            Ok::<_, AdminWriteError>(Written::Updated(CheckerObject::from(audited.row)))
        })
    })
    .await
}

/// `DELETE /admin/v1/resource-servers/{rs}/checker-identities/{checker}/tenants/{tenant}`:
/// the removal of `{tenant}` from the checker's tenant set
/// ([`remove_resource_server_checker_tenant`],
/// `resource_server_checker.update`), 200 with the checker at its new
/// revision; it narrows, so it applies in a disabled tenant. Never gated.
pub(super) async fn remove_tenant<R: Runner>(
    State(state): State<AdminState>,
    path: Result<Path<(String, String, String)>, PathRejection>,
    write: AdminWrite<RemoveBody, WRITE_BODY_LIMIT, R>,
) -> Result<R::Answer<CheckerObject, ()>, AdminHttpError> {
    let AdminWrite { peer, body, .. } = write;
    let Path((server_id, checker_id, tenant_id)) = parameter(path)?;
    no_nul([server_id.as_str(), checker_id.as_str(), tenant_id.as_str()])?;
    let RemoveBody { expected_revision } = body;
    let preview = Preview::update(checker(&server_id, &checker_id), expected_revision);
    R::run(&state, &peer, NO_IDS, preview, |transaction, call| {
        Box::pin(async move {
            parent(
                transaction,
                call.public_identity,
                &server_id,
                Some((ServerChild::Checker, checker_id.as_str())),
            )
            .await?;
            let request = admin_request(&call);
            let audited = remove_resource_server_checker_tenant(
                transaction,
                &request,
                &checker_id,
                expected_revision,
                &tenant_id,
            )
            .await?;
            Ok::<_, AdminWriteError>(Written::Updated(CheckerObject::from(audited.row)))
        })
    })
    .await
}

/// The page of `checkers`, the fetched checkers by ID, where `more` says
/// whether one follows the last of them: the leading ones whose page body,
/// `{"checker_identities":[<e1>,...],"next":<n>}` with each element and
/// `<n>` measured as written, is at most `budget` bytes, but always the
/// first, and `next` the last listed ID exactly when one follows it
/// ([`trim`]).
fn trimmed(
    checkers: Vec<CheckerObject>,
    more: bool,
    budget: usize,
) -> Result<CheckersPage, serde_json::Error> {
    let (checker_identities, next) =
        trim(checkers, more, (budget, PAGE_ENVELOPE), CheckerObject::id)?;
    Ok(CheckersPage {
        checker_identities,
        next,
    })
}

/// `GET /admin/v1/resource-servers/{rs}/checker-identities`: one page of
/// the checkers of `{rs}` by ID byte-wise, enabled and disabled alike, each
/// as a write answers it; a resource server that does not exist is 404.
/// The page is bounded by `limit` and by [`CHECKERS_PAGE_BUDGET`]:
/// [`list_checker_page`] fetches the rows that PostgreSQL's estimate fits
/// in it, then [`trimmed`] leaves out the trailing ones the page body as
/// written does not fit; `next` is set exactly when a checker of `{rs}`
/// follows the page's last.
pub(super) async fn list(
    peer: AdminPeer,
    State(state): State<AdminState>,
    path: Result<Path<String>, PathRejection>,
    query: ListParams,
) -> Result<Json<CheckersPage>, AdminHttpError> {
    let Path(server_id) = parameter(path)?;
    no_nul([server_id.as_str()])?;
    let query = list_query(query)?;
    let page = query.page();
    let mut transaction = security_admin_read(&state, &peer).await?;
    check_resource_server(&mut *transaction, &server_id)
        .await
        .map_err(store)?;
    let fetch_budget = i64::try_from(CHECKERS_PAGE_BUDGET).unwrap_or(i64::MAX);
    let CheckerPage { checkers, more } =
        list_checker_page(&mut transaction, &server_id, page, fetch_budget)
            .await
            .map_err(store)?;
    end_read(transaction).await?;
    let checkers = checkers.into_iter().map(CheckerObject::from).collect();
    let page = trimmed(checkers, more, CHECKERS_PAGE_BUDGET).map_err(unwritable)?;
    Ok(Json(page))
}

/// `GET /admin/v1/resource-servers/{rs}/checker-identities/{checker}`: the
/// checker, as the list lists it and as its writes answer it (the bare
/// object); a resource server that does not exist, a checker that does not
/// exist and a checker of another resource server are each 404.
/// [`check_server_child`] checks that first, reading no column, so another
/// server's row is never loaded.
pub(super) async fn read(
    peer: AdminPeer,
    State(state): State<AdminState>,
    path: Result<Path<(String, String)>, PathRejection>,
) -> Result<Json<CheckerObject>, AdminHttpError> {
    let Path((server_id, checker_id)) = parameter(path)?;
    no_nul([server_id.as_str(), checker_id.as_str()])?;
    let mut transaction = security_admin_read(&state, &peer).await?;
    let checker = object(&mut transaction, &server_id, &checker_id).await?;
    end_read(transaction).await?;
    Ok(Json(checker))
}

/// The checker as [`read`] answers it, read on `connection` (by `read`, and
/// by a dry run).
pub(super) async fn object(
    connection: &mut PgConnection,
    server_id: &str,
    checker_id: &str,
) -> Result<CheckerObject, AdminHttpError> {
    check_server_child(
        &mut *connection,
        ServerChild::Checker,
        server_id,
        checker_id,
    )
    .await
    .map_err(store)?;
    let row = get_resource_server_checker(&mut *connection, checker_id)
        .await
        .map_err(store)?;
    Ok(CheckerObject::from(row))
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
    use crate::persistence::registry::{KeyAlgorithm, ResourceServerChecker, Status};

    /// The DER `SubjectPublicKeyInfo` of an Ed25519 key: its 12-byte prefix
    /// and 32 bytes, as [`KEY_TEXT`] encodes it.
    const KEY: [u8; 44] = [
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00, 0x51, 0xf4, 0x58,
        0x9a, 0x4c, 0xc7, 0x8f, 0xa1, 0xb0, 0xb8, 0xb6, 0x2c, 0x23, 0xeb, 0x53, 0x90, 0x68, 0x97,
        0x4c, 0x29, 0xee, 0x0c, 0x6a, 0x22, 0x94, 0x40, 0x51, 0x8d, 0x91, 0x63, 0xf0, 0xe4,
    ];

    /// [`KEY`] as canonical unpadded base64url.
    const KEY_TEXT: &str = "MCowBQYDK2VwAyEAUfRYmkzHj6GwuLYsI-tTkGiXTCnuDGoilEBRjZFj8OQ";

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
        request
            .extensions_mut()
            .insert(AdminPeer::from_peer_spki(&KEY, []).unwrap());
        Ok(
            AdminWrite::<T, WRITE_BODY_LIMIT>::from_request(request, &())
                .await?
                .body,
        )
    }

    fn create_value() -> Value {
        json!({"public_key_der": KEY_TEXT, "status": "enabled"})
    }

    fn update_value() -> Value {
        json!({"public_key_der": KEY_TEXT, "status": "disabled", "expected_revision": 4})
    }

    fn tenant_value() -> Value {
        json!({"tenant_id": "ten_a", "expected_revision": 2})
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
            CheckerCreate {
                resource_server_id: "rsrv_1".into(),
                public_key_der: KEY.to_vec(),
                status: Status::Enabled,
            }
        );
        let body: UpdateBody = parse(&update_value().to_string()).await.unwrap();
        assert_eq!(
            body.into_changes(),
            (
                CheckerChanges {
                    public_key_der: Some(KEY.to_vec()),
                    status: Status::Disabled,
                },
                4
            )
        );
        let kept = with(update_value(), "public_key_der", Value::Null);
        let body: UpdateBody = parse(&kept).await.unwrap();
        assert_eq!(
            body.into_changes(),
            (
                CheckerChanges {
                    public_key_der: None,
                    status: Status::Disabled,
                },
                4
            )
        );
        let body: TenantBody = parse(&tenant_value().to_string()).await.unwrap();
        assert_eq!(
            (body.tenant_id.as_str(), body.expected_revision),
            ("ten_a", 2)
        );
        let body: RemoveBody = parse(r#"{"expected_revision":3}"#).await.unwrap();
        assert_eq!(body.expected_revision, 3);
        // A key's bytes are the request's: not checked here as a key.
        let body: CreateBody = parse(r#"{"public_key_der":"AAEC","status":"enabled"}"#)
            .await
            .unwrap();
        assert_eq!(body.public_key_der, [0, 1, 2]);
    }

    /// Every member is required (`public_key_der` of an update too, `null`
    /// or not), any other member is refused (the ID, the resource server,
    /// the identity, the algorithm, the tenant set, the revision, the
    /// acknowledgement), a key is canonical unpadded base64url, a status
    /// one of its stored names; the short disable of API-157 is not a
    /// checker's update body, and a removal's body is its revision alone.
    #[tokio::test]
    async fn a_malformed_checker_body_is_400() {
        let padded = format!("{KEY_TEXT}=");
        let standard = KEY_TEXT.replace('-', "+");
        let mut creates = Vec::new();
        for name in create_value().as_object().unwrap().keys() {
            creates.push(without(create_value(), name));
        }
        for (name, value) in [
            ("id", json!("chk_mine")),
            ("resource_server_id", json!("rsrv_1")),
            ("public_mtls_identity", json!("spki-sha256:x")),
            ("key_algorithm", json!("ed25519")),
            ("allowed_tenant_ids", json!([])),
            ("revision", json!(1)),
            ("expected_revision", json!(1)),
            ("acknowledge_widening", json!(true)),
            ("public_key_der", Value::Null),
            ("public_key_der", json!(padded)),
            ("public_key_der", json!(standard)),
            ("public_key_der", json!(KEY.to_vec())),
            ("public_key_der", json!("A")),
            ("status", json!({"enabled": null})),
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
            ("resource_server_id", json!("rsrv_1")),
            ("id", json!("chk_1")),
            ("public_mtls_identity", json!("spki-sha256:x")),
            ("allowed_tenant_ids", json!(["ten_a"])),
            ("revision", json!(4)),
            ("acknowledge_widening", json!(false)),
            ("expected_revision", json!("4")),
            ("expected_revision", Value::Null),
            ("public_key_der", json!(padded)),
            ("public_key_der", json!(1)),
            ("status", json!("retired")),
        ] {
            updates.push(with(update_value(), name, value));
        }
        updates.push(r#"{"status":"disabled","expected_revision":4}"#.to_owned());
        for body in updates {
            assert_eq!(
                parse::<UpdateBody>(&body).await.unwrap_err(),
                AdminHttpError::INVALID_REQUEST,
                "{body}"
            );
        }
        let mut tenants = Vec::new();
        for name in tenant_value().as_object().unwrap().keys() {
            tenants.push(without(tenant_value(), name));
        }
        for (name, value) in [
            ("tenant_id", Value::Null),
            ("tenant_id", json!(["ten_a"])),
            ("expected_revision", json!("2")),
            ("acknowledge_widening", json!(true)),
            ("checker_id", json!("chk_1")),
            ("resource_server_id", json!("rsrv_1")),
        ] {
            tenants.push(with(tenant_value(), name, value));
        }
        for body in tenants {
            assert_eq!(
                parse::<TenantBody>(&body).await.unwrap_err(),
                AdminHttpError::INVALID_REQUEST,
                "{body}"
            );
        }
        for body in [
            "{}",
            r#"{"expected_revision":null}"#,
            r#"{"expected_revision":"3"}"#,
            r#"{"expected_revision":3,"tenant_id":"ten_a"}"#,
            r#"{"expected_revision":3,"acknowledge_widening":false}"#,
        ] {
            assert_eq!(
                parse::<RemoveBody>(body).await.unwrap_err(),
                AdminHttpError::INVALID_REQUEST,
                "{body}"
            );
        }
    }

    /// The checker `n`, whose ID has a character JSON escapes and grows with
    /// `n`, with `tenants` tenants of 20 bytes each in its tenant set.
    fn page_checker(n: usize, tenants: usize) -> ResourceServerChecker {
        ResourceServerChecker {
            id: format!("chk_\\{}{n}", "a".repeat(n)),
            resource_server_id: "rsrv_1".into(),
            public_mtls_identity: format!("spki-sha256:{n}"),
            key_algorithm: KeyAlgorithm::Ed25519,
            allowed_tenant_ids: (0..tenants).map(|t| format!("ten_{t:016}")).collect(),
            status: Status::Enabled,
            revision: 1,
        }
    }

    /// A page holds the most leading checkers whose body, as written, is at
    /// most the budget, and at least the first: for every budget at, one
    /// byte below and one byte above each prefix's written body, the page is
    /// that prefix, written exactly as measured, and its `next` is its last
    /// ID exactly when one follows it (one left out, or `more`).
    #[test]
    fn a_page_holds_the_checkers_its_written_body_fits() {
        let tenants = [5, 0, 12, 3, 1, 7];
        let checkers = || -> Vec<CheckerObject> {
            (tenants.iter().enumerate())
                .map(|(n, count)| page_checker(n, *count).into())
                .collect()
        };
        let count = checkers().len();
        let ids: Vec<String> = checkers().iter().map(|c| c.id().to_owned()).collect();
        for more in [false, true] {
            let written = |taken: usize| {
                let next = (more || taken < count).then(|| ids[taken - 1].clone());
                let checker_identities = checkers().into_iter().take(taken).collect();
                serde_json::to_vec(&CheckersPage {
                    checker_identities,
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
                let page = trimmed(checkers(), more, budget).unwrap();
                let body = serde_json::to_vec(&page).unwrap().len();
                assert_eq!(page.checker_identities.len(), expected, "{more} {budget}");
                assert_eq!(body, lens[expected - 1], "{more} {budget}");
                assert!(expected == 1 || body <= budget, "{more} {budget}");
                let next = (more || expected < count).then(|| ids[expected - 1].clone());
                assert_eq!(page.next, next, "{more} {budget}");
            }
        }
        let page = trimmed(Vec::new(), false, 0).unwrap();
        assert_eq!(
            serde_json::to_string(&page).unwrap(),
            r#"{"checker_identities":[],"next":null}"#
        );
        assert_eq!(PAGE_ENVELOPE, r#"{"checker_identities":[],"next":}"#.len());
    }

    /// The object is every member of the model, in its order, the enums by
    /// their stored names and the tenant set as a list.
    #[test]
    fn the_object_is_every_member() {
        let row = ResourceServerChecker {
            id: "chk_1".into(),
            resource_server_id: "rsrv_1".into(),
            public_mtls_identity: "spki-sha256:abc".into(),
            key_algorithm: KeyAlgorithm::P256,
            allowed_tenant_ids: vec!["ten_a".into(), "ten_b".into()],
            status: Status::Disabled,
            revision: 3,
        };
        assert_eq!(
            serde_json::to_string(&CheckerObject::from(row)).unwrap(),
            concat!(
                r#"{"id":"chk_1","resource_server_id":"rsrv_1","#,
                r#""public_mtls_identity":"spki-sha256:abc","key_algorithm":"p256","#,
                r#""allowed_tenant_ids":["ten_a","ten_b"],"status":"disabled","revision":3}"#
            )
        );
    }
}
