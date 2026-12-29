//! The resource action routes (S10a-3): the create of an action rule of a
//! resource server, its update (the full replace), the page of one resource
//! server's actions and the read of one (see the module docs of
//! [`crate::admin_http`], "Resource actions").
//!
//! Every route is an instance `security_admin`'s, as the resource server
//! and tenant assignment routes are, and every route checks the resource
//! server of its path after the caller's role and before anything else: one
//! that does not exist is 404, and so is an action of another resource
//! server. A write is the request layer ([`AdminWrite`], [`parameter`],
//! [`no_nul`]), then [`run_write`] with no ID of its own; in its transaction
//! the route checks the role (403 without it), then that the resource
//! server exists (a create) or that the action exists and is of that
//! resource server (an update), reading no column of either row
//! ([`parent`]), then calls the [`crate::admin`] action write, which takes
//! its ID from the state's generator and decides everything else: the
//! authorization again (locked), the revision check, the class of an update
//! (status-only or not, from the stored row), the required dimensions
//! against the server's schema under the server row's lock (a create, or an
//! update that is not disable-only; [`crate::admin`], "Constraint
//! schemas") and the audit event. So a missing resource server is 404
//! before the library's refusals (a stale revision, a dimension the
//! server's schema does not define, a name the server already has), and
//! the update of another
//! server's action writes nothing. None is gated (an action write is in
//! D3's open group). The `PATCH` has no short disable (public-api API-157:
//! only the objects it names have one), so `disable_resource_action` is
//! served by no route.
//!
//! A list, and a single-object read, reads in one `REPEATABLE READ`,
//! `READ ONLY` transaction: the caller's instance `security_admin` binding,
//! then, for a list, that the resource server exists and the page, and for
//! a single read that the server exists and the action is its, then the
//! row, so all see one snapshot; a credential that authenticates no one is 401, a
//! usable one without the role 403, before any row is read. An action's
//! lists hold strings only (their domains, `0003`), so its rows are read
//! as stored and every one renders.

use axum::{
    Json,
    extract::{Path, State, rejection::PathRejection},
};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;

use super::dry_run::{Preview, Target};
use super::keysets::{WireStatus, status};
use super::objects::ActionObject;
use super::operations::{ListParams, end_read, list_query, store};
use super::operators::{admin_request, security_admin_read};
use super::page_body::{trim, unwritable};
use super::resource_servers::parent;
use super::sources::stored_list;
use super::write::{
    AdminWrite, Runner, WRITE_BODY_LIMIT, Written, no_acknowledgement, no_nul, parameter,
};
use super::{AdminHttpError, AdminPeer, AdminState};
use crate::admin::{ActionCreate, AdminWriteError, create_resource_action, update_resource_action};
use crate::ids::IdKind;
use crate::persistence::registry::{
    ActionPage, Profile, ResourceActionChanges, ServerChild, check_resource_server,
    check_server_child, get_resource_action, list_action_page,
};

/// The body of a create: exactly the new action's `action_name`,
/// `required_scopes`, `accepted_profiles` (each one of the stored profile
/// names), `required_resource_dimensions`, `live_check_required` and
/// `stream_capable` (JSON booleans), `max_stream_duration_seconds` (an
/// integer or `null`), `max_session_lease_seconds` (an integer) and
/// `status`, all required. The ranges of the two integers, and that a
/// duration needs `stream_capable`, are the database's checks (IR-103; 400,
/// nothing written). The resource server is the path's:
/// a `resource_server_id` member is unknown (400), as are an ID (the server
/// generates it) and `acknowledge_widening` (the create is never gated).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CreateBody {
    action_name: String,
    required_scopes: Vec<String>,
    #[serde(deserialize_with = "stored_list")]
    accepted_profiles: Vec<Profile>,
    required_resource_dimensions: Vec<String>,
    live_check_required: bool,
    stream_capable: bool,
    // Stated here so that the member is required: an `Option` alone would
    // read a missing member as `null`.
    #[serde(deserialize_with = "Option::deserialize")]
    max_stream_duration_seconds: Option<i32>,
    max_session_lease_seconds: i32,
    #[serde(deserialize_with = "status")]
    status: WireStatus,
}

impl CreateBody {
    /// The new action of `resource_server_id`, the path's.
    fn into_create(self, resource_server_id: String) -> ActionCreate {
        ActionCreate {
            resource_server_id,
            action_name: self.action_name,
            required_scopes: self.required_scopes,
            accepted_profiles: self.accepted_profiles,
            required_resource_dimensions: self.required_resource_dimensions,
            live_check_required: self.live_check_required,
            stream_capable: self.stream_capable,
            max_stream_duration_seconds: self.max_stream_duration_seconds,
            max_session_lease_seconds: self.max_session_lease_seconds,
            status: self.status.into(),
        }
    }
}

/// The body of an update: the eight mutable members, all required (a
/// `PATCH` replaces them all; there is no short form), and
/// `expected_revision`. `resource_server_id` and `action_name` are
/// immutable, so they are unknown members here (400), as are the ID and
/// `acknowledge_widening`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct UpdateBody {
    required_scopes: Vec<String>,
    #[serde(deserialize_with = "stored_list")]
    accepted_profiles: Vec<Profile>,
    required_resource_dimensions: Vec<String>,
    live_check_required: bool,
    stream_capable: bool,
    #[serde(deserialize_with = "Option::deserialize")]
    max_stream_duration_seconds: Option<i32>,
    max_session_lease_seconds: i32,
    #[serde(deserialize_with = "status")]
    status: WireStatus,
    expected_revision: i64,
}

no_acknowledgement!(CreateBody, UpdateBody);

impl UpdateBody {
    /// The changes and the expected revision.
    fn into_changes(self) -> (ResourceActionChanges, i64) {
        let changes = ResourceActionChanges {
            required_scopes: self.required_scopes,
            accepted_profiles: self.accepted_profiles,
            required_resource_dimensions: self.required_resource_dimensions,
            live_check_required: self.live_check_required,
            stream_capable: self.stream_capable,
            max_stream_duration_seconds: self.max_stream_duration_seconds,
            max_session_lease_seconds: self.max_session_lease_seconds,
            status: self.status.into(),
        };
        (changes, self.expected_revision)
    }
}

/// One page of a resource server's actions: each the object a write
/// answers, and the cursor of the next page (the last ID) when an action of
/// that resource server follows the last one listed, else `null`. As for the
/// assignment list, a full page with nothing behind it has `next` `null`,
/// and a short page is not the last unless `next` is `null` (the page is
/// also cut by [`ACTIONS_PAGE_BUDGET`]).
#[derive(Debug, Serialize)]
pub(super) struct ActionsPage {
    actions: Vec<ActionObject>,
    next: Option<String>,
}

/// The page budget of the action list: 1 MiB, the most bytes a page body
/// holds, measured as [`trimmed`] writes it, except a page of one action,
/// listed alone whatever its size (public-api API-163). The same number
/// bounds what [`list_action_page`] fetches, by PostgreSQL's estimate of
/// each row. An action's lists have no bound of their own in the database
/// (only the write's 64 KiB body bounds them).
pub(super) const ACTIONS_PAGE_BUDGET: usize = 1_048_576;

/// The bytes of a page body besides its actions, the commas between them
/// and its `next`: `{"actions":[` (12), `],"next":` (9) and `}` (1).
const PAGE_ENVELOPE: usize = 22;

/// No ID of the route's own (see the module docs).
const NO_IDS: [IdKind; 0] = [];

/// `POST /admin/v1/resource-servers/{rs}/actions`: the create of an action
/// of `{rs}`, 201 with the action. Never gated. A required dimension that
/// version 1 of the server's schema does not define is 409 `conflict`
/// ([`AdminWriteError::UnknownResourceDimension`], before the ID is
/// generated), in a dry run too.
pub(super) async fn create<R: Runner>(
    State(state): State<AdminState>,
    path: Result<Path<String>, PathRejection>,
    write: AdminWrite<CreateBody, WRITE_BODY_LIMIT, R>,
) -> Result<R::Answer<ActionObject, ()>, AdminHttpError> {
    let AdminWrite { peer, body, .. } = write;
    let Path(server_id) = parameter(path)?;
    no_nul([server_id.as_str()])?;
    let server = server_id.clone();
    let preview = Preview::create(move |action: &ActionObject| {
        vec![Target::Action {
            server,
            action: action.id().to_owned(),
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
            let audited = create_resource_action(transaction, &request, &new).await?;
            Ok::<_, AdminWriteError>(Written::Created(ActionObject::from(audited.row)))
        })
    })
    .await
}

/// `PATCH /admin/v1/resource-servers/{rs}/actions/{action}`: the full
/// replace ([`update_resource_action`]; `resource_action.update`, or
/// `.enable` or `.disable` when only the status changes), 200 with the
/// action at its new revision. Never gated. Unless it is disable-only, a
/// required dimension that version 1 of the server's schema does not define
/// is 409 `conflict` ([`AdminWriteError::UnknownResourceDimension`]), an
/// enable included; a dry run answers the same.
pub(super) async fn update<R: Runner>(
    State(state): State<AdminState>,
    path: Result<Path<(String, String)>, PathRejection>,
    write: AdminWrite<UpdateBody, WRITE_BODY_LIMIT, R>,
) -> Result<R::Answer<ActionObject, ()>, AdminHttpError> {
    let AdminWrite { peer, body, .. } = write;
    let Path((server_id, action_id)) = parameter(path)?;
    no_nul([server_id.as_str(), action_id.as_str()])?;
    let (changes, expected_revision) = body.into_changes();
    let target = Target::Action {
        server: server_id.clone(),
        action: action_id.clone(),
    };
    let preview = Preview::update(target, expected_revision);
    R::run(&state, &peer, NO_IDS, preview, |transaction, call| {
        Box::pin(async move {
            parent(
                transaction,
                call.public_identity,
                &server_id,
                Some((ServerChild::Action, action_id.as_str())),
            )
            .await?;
            let request = admin_request(&call);
            let audited = update_resource_action(
                transaction,
                &request,
                &action_id,
                expected_revision,
                &changes,
            )
            .await?;
            Ok::<_, AdminWriteError>(Written::Updated(ActionObject::from(audited.row)))
        })
    })
    .await
}

/// The page of `actions`, the fetched actions by ID, where `more` says
/// whether one follows the last of them: the leading ones whose page body,
/// `{"actions":[<e1>,...],"next":<n>}` with each element and `<n>` measured
/// as written, is at most `budget` bytes, but always the first, and `next`
/// the last listed ID exactly when one follows it ([`trim`]).
fn trimmed(
    actions: Vec<ActionObject>,
    more: bool,
    budget: usize,
) -> Result<ActionsPage, serde_json::Error> {
    let (actions, next) = trim(actions, more, (budget, PAGE_ENVELOPE), ActionObject::id)?;
    Ok(ActionsPage { actions, next })
}

/// `GET /admin/v1/resource-servers/{rs}/actions`: one page of the actions
/// of `{rs}` by ID byte-wise, enabled and disabled alike, each as a write
/// answers it; a resource server that does not exist is 404. The page is
/// bounded by `limit` and by [`ACTIONS_PAGE_BUDGET`]: [`list_action_page`]
/// fetches the rows that PostgreSQL's estimate fits in it, then [`trimmed`]
/// leaves out the trailing ones the page body as written does not fit;
/// `next` is set exactly when an action of `{rs}` follows the page's last.
pub(super) async fn list(
    peer: AdminPeer,
    State(state): State<AdminState>,
    path: Result<Path<String>, PathRejection>,
    query: ListParams,
) -> Result<Json<ActionsPage>, AdminHttpError> {
    let Path(server_id) = parameter(path)?;
    no_nul([server_id.as_str()])?;
    let query = list_query(query)?;
    let page = query.page();
    let mut transaction = security_admin_read(&state, &peer).await?;
    check_resource_server(&mut *transaction, &server_id)
        .await
        .map_err(store)?;
    let fetch_budget = i64::try_from(ACTIONS_PAGE_BUDGET).unwrap_or(i64::MAX);
    let ActionPage { actions, more } =
        list_action_page(&mut transaction, &server_id, page, fetch_budget)
            .await
            .map_err(store)?;
    end_read(transaction).await?;
    let actions = actions.into_iter().map(ActionObject::from).collect();
    let page = trimmed(actions, more, ACTIONS_PAGE_BUDGET).map_err(unwritable)?;
    Ok(Json(page))
}

/// `GET /admin/v1/resource-servers/{rs}/actions/{action}`: the action, as
/// the list lists it and as its writes answer it (the bare object); a
/// resource server that does not exist, an action that does not exist and
/// an action of another resource server are each 404.
/// [`check_server_child`] checks that first, reading no column, so another
/// server's row is never loaded.
pub(super) async fn read(
    peer: AdminPeer,
    State(state): State<AdminState>,
    path: Result<Path<(String, String)>, PathRejection>,
) -> Result<Json<ActionObject>, AdminHttpError> {
    let Path((server_id, action_id)) = parameter(path)?;
    no_nul([server_id.as_str(), action_id.as_str()])?;
    let mut transaction = security_admin_read(&state, &peer).await?;
    let action = object(&mut transaction, &server_id, &action_id).await?;
    end_read(transaction).await?;
    Ok(Json(action))
}

/// The action as [`read`] answers it, read on `connection` (by `read`, and
/// by a dry run).
pub(super) async fn object(
    connection: &mut PgConnection,
    server_id: &str,
    action_id: &str,
) -> Result<ActionObject, AdminHttpError> {
    check_server_child(&mut *connection, ServerChild::Action, server_id, action_id)
        .await
        .map_err(store)?;
    let row = get_resource_action(&mut *connection, action_id)
        .await
        .map_err(store)?;
    Ok(ActionObject::from(row))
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
    use crate::persistence::registry::{ResourceAction, Status};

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
            "action_name": "orders.read",
            "required_scopes": ["read", "orders"],
            "accepted_profiles": ["wif", "human_cli"],
            "required_resource_dimensions": ["region"],
            "live_check_required": true,
            "stream_capable": true,
            "max_stream_duration_seconds": 3600,
            "max_session_lease_seconds": 7,
            "status": "enabled",
        })
    }

    fn update_value() -> Value {
        json!({
            "required_scopes": [],
            "accepted_profiles": ["human_session"],
            "required_resource_dimensions": [],
            "live_check_required": false,
            "stream_capable": false,
            "max_stream_duration_seconds": null,
            "max_session_lease_seconds": 15,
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
            ActionCreate {
                resource_server_id: "rsrv_1".into(),
                action_name: "orders.read".into(),
                required_scopes: vec!["read".into(), "orders".into()],
                accepted_profiles: vec![Profile::Wif, Profile::HumanCli],
                required_resource_dimensions: vec!["region".into()],
                live_check_required: true,
                stream_capable: true,
                max_stream_duration_seconds: Some(3600),
                max_session_lease_seconds: 7,
                status: Status::Enabled,
            }
        );
        let body: UpdateBody = parse(&update_value().to_string()).await.unwrap();
        assert_eq!(
            body.into_changes(),
            (
                ResourceActionChanges {
                    required_scopes: Vec::new(),
                    accepted_profiles: vec![Profile::HumanSession],
                    required_resource_dimensions: Vec::new(),
                    live_check_required: false,
                    stream_capable: false,
                    max_stream_duration_seconds: None,
                    max_session_lease_seconds: 15,
                    status: Status::Disabled,
                },
                4
            )
        );
    }

    /// The ranges of the stream settings, and that a duration needs
    /// `stream_capable`, are the database's checks, not the body's: a body
    /// with a value out of range or contradicting itself parses, as sent,
    /// and is refused only when written (`tests/admin_http_resource_actions.rs`).
    #[tokio::test]
    async fn the_stream_ranges_are_not_the_body_check() {
        for sent in [
            (true, Some(0), 0),
            (true, Some(3601), 16),
            (false, Some(1), -1),
            (true, Some(i32::MAX), i32::MAX),
            (false, None, i32::MIN),
        ] {
            let (stream_capable, duration, lease) = sent;
            let mut create = create_value();
            create["stream_capable"] = json!(stream_capable);
            create["max_stream_duration_seconds"] = json!(duration);
            create["max_session_lease_seconds"] = json!(lease);
            let body: CreateBody = parse(&create.to_string()).await.unwrap();
            let create = body.into_create("rsrv_1".into());
            assert_eq!(
                (
                    create.stream_capable,
                    create.max_stream_duration_seconds,
                    create.max_session_lease_seconds
                ),
                sent
            );
            let mut update = update_value();
            update["stream_capable"] = json!(stream_capable);
            update["max_stream_duration_seconds"] = json!(duration);
            update["max_session_lease_seconds"] = json!(lease);
            let body: UpdateBody = parse(&update.to_string()).await.unwrap();
            let (changes, _) = body.into_changes();
            assert_eq!(
                (
                    changes.stream_capable,
                    changes.max_stream_duration_seconds,
                    changes.max_session_lease_seconds
                ),
                sent
            );
        }
    }

    /// Every member is required, any other member is refused (the ID, the
    /// resource server, the revision, the acknowledgement and, on an
    /// update, the immutable `action_name`), a profile or a status is one
    /// of its stored names as a JSON string, `live_check_required` and
    /// `stream_capable` JSON booleans, `max_session_lease_seconds` a JSON
    /// integer of the `i32` range and `max_stream_duration_seconds` one or
    /// `null` (left out it is missing, not `null`); the short disable of
    /// API-157 is not an update body.
    #[tokio::test]
    async fn a_malformed_action_body_is_400() {
        let mut creates = Vec::new();
        for name in create_value().as_object().unwrap().keys() {
            creates.push(without(create_value(), name));
        }
        for (name, value) in [
            ("id", json!("act_mine")),
            ("resource_server_id", json!("rsrv_1")),
            ("revision", json!(1)),
            ("expected_revision", json!(1)),
            ("acknowledge_widening", json!(true)),
            ("accepted_profiles", json!(["WIF"])),
            ("accepted_profiles", json!([{"wif": null}])),
            ("accepted_profiles", json!("wif")),
            ("accepted_profiles", Value::Null),
            ("required_scopes", json!([1])),
            ("required_scopes", Value::Null),
            ("required_resource_dimensions", json!("region")),
            ("required_resource_dimensions", Value::Null),
            ("live_check_required", json!("true")),
            ("live_check_required", json!(1)),
            ("live_check_required", Value::Null),
            ("stream_capable", json!("true")),
            ("stream_capable", json!(0)),
            ("stream_capable", Value::Null),
            ("max_stream_duration_seconds", json!("60")),
            ("max_stream_duration_seconds", json!(60.5)),
            ("max_stream_duration_seconds", json!(2_147_483_648_i64)),
            ("max_stream_duration_seconds", json!(false)),
            ("max_session_lease_seconds", json!("15")),
            ("max_session_lease_seconds", json!(7.5)),
            ("max_session_lease_seconds", json!(-2_147_483_649_i64)),
            ("max_session_lease_seconds", Value::Null),
            ("status", json!({"enabled": null})),
            ("status", json!("Enabled")),
            ("action_name", Value::Null),
            ("action_name", json!(1)),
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
            ("action_name", json!("orders.read")),
            ("resource_server_id", json!("rsrv_1")),
            ("id", json!("act_1")),
            ("revision", json!(4)),
            ("acknowledge_widening", json!(false)),
            ("expected_revision", json!("4")),
            ("expected_revision", Value::Null),
            ("accepted_profiles", json!(["human-cli"])),
            ("live_check_required", json!("false")),
            ("stream_capable", Value::Null),
            ("max_stream_duration_seconds", json!("null")),
            ("max_session_lease_seconds", Value::Null),
            ("max_session_lease_seconds", json!(1e1)),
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
    }

    /// The action `n`, whose ID has a character JSON escapes and grows with
    /// `n`, with a pad of `pad` bytes in `required_scopes`.
    fn page_action(n: usize, pad: usize) -> ResourceAction {
        ResourceAction {
            id: format!("act_\\{}{n}", "a".repeat(n)),
            resource_server_id: "rsrv_1".into(),
            action_name: format!("action-{n}"),
            required_scopes: vec!["s".repeat(pad + 1)],
            accepted_profiles: vec![Profile::Wif],
            required_resource_dimensions: vec!["region".into()],
            live_check_required: n.is_multiple_of(2),
            stream_capable: n.is_multiple_of(3),
            max_stream_duration_seconds: n.is_multiple_of(3).then_some(3600),
            max_session_lease_seconds: 15,
            status: Status::Enabled,
            revision: 1,
        }
    }

    /// A page holds the most leading actions whose body, as written, is at
    /// most the budget, and at least the first: for every budget at, one
    /// byte below and one byte above each prefix's written body, the page is
    /// that prefix, written exactly as measured, and its `next` is its last
    /// ID exactly when one follows it (one left out, or `more`).
    #[test]
    fn a_page_holds_the_actions_its_written_body_fits() {
        let pads = [100, 0, 300, 50, 7, 1];
        let actions = || -> Vec<ActionObject> {
            (pads.iter().enumerate())
                .map(|(n, pad)| page_action(n, *pad).into())
                .collect()
        };
        let count = actions().len();
        let ids: Vec<String> = actions().iter().map(|a| a.id().to_owned()).collect();
        for more in [false, true] {
            let written = |taken: usize| {
                let next = (more || taken < count).then(|| ids[taken - 1].clone());
                let actions = actions().into_iter().take(taken).collect();
                serde_json::to_vec(&ActionsPage { actions, next })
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
                let page = trimmed(actions(), more, budget).unwrap();
                let body = serde_json::to_vec(&page).unwrap().len();
                assert_eq!(page.actions.len(), expected, "{more} {budget}");
                assert_eq!(body, lens[expected - 1], "{more} {budget}");
                assert!(expected == 1 || body <= budget, "{more} {budget}");
                let next = (more || expected < count).then(|| ids[expected - 1].clone());
                assert_eq!(page.next, next, "{more} {budget}");
            }
        }
        let page = trimmed(Vec::new(), false, 0).unwrap();
        assert_eq!(
            serde_json::to_string(&page).unwrap(),
            r#"{"actions":[],"next":null}"#
        );
        assert_eq!(PAGE_ENVELOPE, r#"{"actions":[],"next":}"#.len());
    }

    /// The object is every column of the row, in the model's order (the
    /// stream settings after `live_check_required`), the enums by their
    /// stored names, `live_check_required` and `stream_capable` JSON
    /// booleans, the two integers JSON integers and a duration of none
    /// `null`.
    #[test]
    fn the_object_is_every_column() {
        let row = ResourceAction {
            id: "act_1".into(),
            resource_server_id: "rsrv_1".into(),
            action_name: "orders.read".into(),
            required_scopes: vec!["read".into()],
            accepted_profiles: vec![Profile::HumanSession, Profile::Wif],
            required_resource_dimensions: vec!["region".into(), "team".into()],
            live_check_required: true,
            stream_capable: true,
            max_stream_duration_seconds: Some(3600),
            max_session_lease_seconds: 1,
            status: Status::Disabled,
            revision: 3,
        };
        assert_eq!(
            serde_json::to_string(&ActionObject::from(row.clone())).unwrap(),
            concat!(
                r#"{"id":"act_1","resource_server_id":"rsrv_1","action_name":"orders.read","#,
                r#""required_scopes":["read"],"accepted_profiles":["human_session","wif"],"#,
                r#""required_resource_dimensions":["region","team"],"live_check_required":true,"#,
                r#""stream_capable":true,"max_stream_duration_seconds":3600,"#,
                r#""max_session_lease_seconds":1,"status":"disabled","revision":3}"#
            )
        );
        let row = ResourceAction {
            live_check_required: false,
            stream_capable: false,
            max_stream_duration_seconds: None,
            max_session_lease_seconds: 15,
            ..row
        };
        assert_eq!(
            serde_json::to_string(&ActionObject::from(row)).unwrap(),
            concat!(
                r#"{"id":"act_1","resource_server_id":"rsrv_1","action_name":"orders.read","#,
                r#""required_scopes":["read"],"accepted_profiles":["human_session","wif"],"#,
                r#""required_resource_dimensions":["region","team"],"live_check_required":false,"#,
                r#""stream_capable":false,"max_stream_duration_seconds":null,"#,
                r#""max_session_lease_seconds":15,"status":"disabled","revision":3}"#
            )
        );
    }
}
