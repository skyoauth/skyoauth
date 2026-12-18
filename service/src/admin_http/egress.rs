//! The instance egress allowlist routes: the create of an entry, its status
//! change (an enable or a disable), the page of entries and the read of one
//! (see the module docs of [`crate::admin_http`], "Egress allowlist").
//!
//! Every route is an instance `security_admin`'s, as the operator routes
//! are. A write is the request layer ([`AdminWrite`], [`parameter`],
//! [`no_nul`]), then [`run_write`] with no ID of its own: the
//! [`crate::admin`] egress writes take theirs from the state's generator
//! and decide everything else: the authorization, the gate
//! (`acknowledge_widening`, the policy row, the mode: applied at once with
//! the toggle off or under `single_actor_mode`, else a pending instance
//! operation), the destination rule, the revision check and the audit
//! events. A route adds no check of its own.
//!
//! A list, and a single-object read, reads in one `REPEATABLE READ`,
//! `READ ONLY` transaction: the caller's instance `security_admin` binding,
//! then the page or the row, so both see one snapshot; a credential that
//! authenticates no one is 401, a usable one without the role 403, before
//! any row is read.

use axum::{
    Json,
    extract::{
        Path, Query, State,
        rejection::{PathRejection, QueryRejection},
    },
};
use serde::{Deserialize, Serialize};

use super::keysets::{WireStatus, status};
use super::objects::EgressEntryObject;
use super::operations::{ListQuery, OperationBody, end_read, list_query, next, store};
use super::operators::{admin_request, gated, security_admin_read};
use super::sources::stored;
use super::write::{AdminWrite, Written, no_nul, parameter, run_write};
use super::{AdminHttpError, AdminPeer, AdminState};
use crate::admin::{
    AdminWriteError, EgressEntryCreate, create_egress_entry, disable_egress_entry,
    enable_egress_entry,
};
use crate::ids::IdKind;
use crate::persistence::registry::{
    EgressPurpose, get_egress_allowlist_entry, list_egress_allowlist_entries,
};

/// The body of a create: the entry's `purpose` (one of the three stored
/// names), its `exact_destination` and its `status`, all required, and
/// `acknowledge_widening`, which may be left out (false). No ID: the server
/// generates it. Whether the destination passes the destination rule is the
/// write's check (400), after the authorization and the gate's steps.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CreateBody {
    #[serde(deserialize_with = "stored")]
    purpose: EgressPurpose,
    exact_destination: String,
    #[serde(deserialize_with = "status")]
    status: WireStatus,
    #[serde(default)]
    acknowledge_widening: bool,
}

/// The body of an enable or a disable: the new `status` and the entry's
/// `expected_revision`, both required, and `acknowledge_widening`, which
/// may be left out (false) and which only an enable reads. An entry's
/// `purpose` and `exact_destination` are immutable, so `status` is its one
/// mutable member.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StatusBody {
    #[serde(deserialize_with = "status")]
    status: WireStatus,
    expected_revision: i64,
    #[serde(default)]
    acknowledge_widening: bool,
}

/// One page of egress allowlist entries.
#[derive(Debug, Serialize)]
pub(super) struct EntriesPage {
    egress_allowlist: Vec<EgressEntryObject>,
    next: Option<String>,
}

/// No ID of the route's own (see the module docs).
const NO_IDS: [IdKind; 0] = [];

/// `POST /admin/v1/egress-allowlist`: an entry's create, 201 with the entry
/// when it applied, 202 with the pending `egress_allowlist_entry_create`
/// operation otherwise.
pub(super) async fn create(
    State(state): State<AdminState>,
    write: AdminWrite<CreateBody>,
) -> Result<Written<EgressEntryObject, OperationBody>, AdminHttpError> {
    let AdminWrite { peer, body } = write;
    let CreateBody {
        purpose,
        exact_destination,
        status,
        acknowledge_widening,
    } = body;
    let new = EgressEntryCreate {
        purpose,
        exact_destination,
        status: status.into(),
    };
    run_write(&state, &peer, NO_IDS, |transaction, call| {
        Box::pin(async move {
            let request = admin_request(&call);
            let written =
                create_egress_entry(transaction, &request, &new, acknowledge_widening).await?;
            gated(transaction, written, |audited| {
                Ok(Written::Created(EgressEntryObject::from(audited.row)))
            })
            .await
        })
    })
    .await
}

/// `PATCH /admin/v1/egress-allowlist/{entry}`: `"enabled"` is the gated
/// enable (200 applied, 202 pending `egress_allowlist_entry_enable`),
/// `"disabled"` the disable, never gated (200), which reads no
/// `acknowledge_widening`.
pub(super) async fn update(
    State(state): State<AdminState>,
    path: Result<Path<String>, PathRejection>,
    write: AdminWrite<StatusBody>,
) -> Result<Written<EgressEntryObject, OperationBody>, AdminHttpError> {
    let AdminWrite { peer, body } = write;
    let Path(entry_id) = parameter(path)?;
    no_nul([entry_id.as_str()])?;
    let StatusBody {
        status,
        expected_revision,
        acknowledge_widening,
    } = body;
    run_write(&state, &peer, NO_IDS, |transaction, call| {
        Box::pin(async move {
            let request = admin_request(&call);
            match status {
                WireStatus::Enabled => {
                    let written = enable_egress_entry(
                        transaction,
                        &request,
                        &entry_id,
                        expected_revision,
                        acknowledge_widening,
                    )
                    .await?;
                    gated(transaction, written, |audited| {
                        Ok(Written::Updated(EgressEntryObject::from(audited.row)))
                    })
                    .await
                }
                WireStatus::Disabled => {
                    let audited =
                        disable_egress_entry(transaction, &request, &entry_id, expected_revision)
                            .await?;
                    Ok::<_, AdminWriteError>(Written::Updated(EgressEntryObject::from(audited.row)))
                }
            }
        })
    })
    .await
}

/// `GET /admin/v1/egress-allowlist`: one page of entries by ID, disabled
/// ones included.
pub(super) async fn list(
    peer: AdminPeer,
    State(state): State<AdminState>,
    query: Result<Query<ListQuery>, QueryRejection>,
) -> Result<Json<EntriesPage>, AdminHttpError> {
    let query = list_query(query)?;
    let page = query.page();
    let mut transaction = security_admin_read(&state, &peer).await?;
    let rows = list_egress_allowlist_entries(&mut *transaction, page)
        .await
        .map_err(store)?;
    end_read(transaction).await?;
    let ids: Vec<&str> = rows.iter().map(|row| row.id.as_str()).collect();
    let next = next(page, &ids);
    let egress_allowlist = rows.into_iter().map(EgressEntryObject::from).collect();
    Ok(Json(EntriesPage {
        egress_allowlist,
        next,
    }))
}

/// `GET /admin/v1/egress-allowlist/{entry}`: the entry, as the list lists
/// it and as its create, enable and disable answer it (the bare object, as
/// an operation read answers its operation); an entry that does not exist
/// is 404.
pub(super) async fn read(
    peer: AdminPeer,
    State(state): State<AdminState>,
    path: Result<Path<String>, PathRejection>,
) -> Result<Json<EgressEntryObject>, AdminHttpError> {
    let Path(entry_id) = parameter(path)?;
    no_nul([entry_id.as_str()])?;
    let mut transaction = security_admin_read(&state, &peer).await?;
    let row = get_egress_allowlist_entry(&mut *transaction, &entry_id)
        .await
        .map_err(store)?;
    end_read(transaction).await?;
    Ok(Json(EgressEntryObject::from(row)))
}

#[cfg(test)]
pub(super) mod tests {
    use super::{EgressEntryObject, EntriesPage};

    /// The page of `egress_allowlist` and `next`, as [`super::list`] builds
    /// one (the shared bodies' test in `operations.rs`).
    pub(in crate::admin_http) fn page(
        egress_allowlist: Vec<EgressEntryObject>,
        next: Option<String>,
    ) -> EntriesPage {
        EntriesPage {
            egress_allowlist,
            next,
        }
    }
}
