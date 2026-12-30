//! The keyset version writes (S4-3): the create of a version of a tenant's
//! keyset, and its enable or disable (see the module docs of
//! [`crate::admin_http`], "Keyset versions").
//!
//! The tenant and the keyset are the path's, never the body's: the body
//! names neither. A create is exactly: the peer, the query, `Content-Type`
//! and path, the credential ([`AdminWrite`] checks it before it reads the
//! body, in a bounded read transaction of its own, ended before the upload
//! is validated, so a credential that authenticates no one takes no
//! validation worker and no connection is held while the validation waits
//! for one), the body's bytes ([`AdminWrite`] with the upload's bound, the
//! window), [`validate_upload`] of
//! the raw set against the state's allowed algorithms on the Stage A pool,
//! outside any transaction, then [`run_write`] with
//! [`submit_create_version`] and the same allowed set. An enable is
//! [`submit_enable_version`] and a disable [`disable_version`], which is
//! never gated. The gate (`widening_second_approver`, `single_actor_mode`)
//! is the library's: it decides whether a create or an enable applies at
//! once (201 or 200) or waits for a second approver (202).
//!
//! The versions read (`GET .../keysets/{keyset}/versions`, [`list`]) is
//! one page of the keyset's versions by ID, each the object a write
//! answers ([`KeysetVersionObject`]), in one `REPEATABLE READ`, `READ ONLY`
//! transaction: the caller's `trust_admin` binding on the path's tenant
//! (401 for a credential that authenticates no one, 403 for a usable one
//! without it, both before any row is read), then the keyset in that
//! tenant (404), then the page, so all three see one snapshot. The page is
//! read without the key sets and holds at most `limit` versions and its
//! body, as written, at most [`VERSIONS_PAGE_BUDGET`] bytes (1 MiB) except
//! a page of one version, listed alone whatever its size. Its `next` is set
//! exactly when a version follows.
//!
//! The single version read (`GET .../versions/{version}`, [`read`]) answers
//! the version as the page lists it, with the versions read's checks in its
//! order (the binding, the keyset, then the version on that keyset: 404),
//! in one such transaction, and never reads the key set either.

use std::str::FromStr;
use std::time::SystemTime;

use axum::{
    Json,
    extract::{Path, State, rejection::PathRejection},
};
use serde::de::{self, Deserializer, Unexpected};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::{PgConnection, Postgres, Transaction};

use super::dry_run::{Preview, Target};
use super::objects::KeysetVersionObject;
use super::operations::{ListParams, OperationBody, end_read, list_query, read_as, store};
use super::page_body::{trim, unwritable};
use super::write::{
    AdminWrite, KEYSET_UPLOAD_BODY_LIMIT, Runner, WRITE_BODY_LIMIT, Written, acknowledgement,
    failed, no_nul, parameter, required,
};
use super::{AdminHttpError, AdminPeer, AdminState};
use crate::ids::IdKind;
use crate::operation::{Gated, Submission, from_microseconds};
use crate::persistence::registry::{
    AdminRole, EARLIEST_MICROSECONDS, JsonObject, LATEST_MICROSECONDS, OperatorScope,
    RegistryError, Status, TrustKeysetVersion, get_trust_keyset, get_trust_keyset_version_summary,
    list_trust_keyset_version_summaries,
};
use crate::trust::keyset::read_version_identity;
use crate::trust::{
    KeysetAudit, KeysetWriteError, NewKeysetVersion, disable_version,
    submit_create_version_with_flagged_event, submit_enable_version_with_flagged_event,
    validate_upload,
};

/// A version's `status` on the wire, as [`status`] reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WireStatus {
    Enabled,
    Disabled,
}

/// The `deserialize_with` of a body's `status`: a JSON string, parsed as
/// the registry parses a stored status ([`Status`]'s `FromStr`), so the
/// strings `"enabled"` and `"disabled"` and nothing else. No derived
/// `Deserialize`: serde's enum forms (`{"enabled":null}` and the like) are
/// not a string, and a malformed body (400).
/// The operator role binding's enable and disable (`operators`) read their
/// `status` with it too.
pub(super) fn status<'de, D: Deserializer<'de>>(deserializer: D) -> Result<WireStatus, D::Error> {
    let text = String::deserialize(deserializer)?;
    match Status::from_str(&text) {
        Ok(Status::Enabled) => Ok(WireStatus::Enabled),
        Ok(Status::Disabled) => Ok(WireStatus::Disabled),
        Err(_) => Err(de::Error::invalid_value(
            Unexpected::Str(&text),
            &r#""enabled" or "disabled""#,
        )),
    }
}

impl From<WireStatus> for Status {
    fn from(status: WireStatus) -> Self {
        match status {
            WireStatus::Enabled => Self::Enabled,
            WireStatus::Disabled => Self::Disabled,
        }
    }
}

/// The body of a create: the raw JWK set (`public_jwks`, an object, which
/// [`validate_upload`] checks), the window (`effective_at` and
/// `expires_at`, whole microseconds since the Unix epoch, as
/// `OperationBody.expires_at`; `expires_at` is `null` for no expiry, and
/// required), the `status` and the `provenance` (an object), all required,
/// and `acknowledge_widening`, which may be left out (false). No tenant,
/// keyset or version ID: the path names the first two, the server
/// generates the third.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CreateBody {
    public_jwks: JsonObject,
    effective_at: i64,
    #[serde(deserialize_with = "required")]
    expires_at: Option<i64>,
    #[serde(deserialize_with = "status")]
    status: WireStatus,
    provenance: JsonObject,
    #[serde(default)]
    acknowledge_widening: bool,
}

/// The body of an enable or a disable: the new `status` and the version's
/// `expected_revision`, both required, and `acknowledge_widening`, which
/// may be left out (false) and which only an enable needs. A version's
/// window, keys and provenance are immutable, so `status` is its one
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

acknowledgement!(CreateBody, StatusBody);

/// A submitted time: whole microseconds since the Unix epoch, within the
/// range the registry stores ([`EARLIEST_MICROSECONDS`] to
/// [`LATEST_MICROSECONDS`]); outside it, 400 `invalid_request`, from the
/// request's bytes (the registry would refuse it at the write, or at the
/// approve of a pending create). A grant's `valid_until` too (`grants`).
pub(super) fn time(microseconds: i64) -> Result<SystemTime, AdminHttpError> {
    if !(EARLIEST_MICROSECONDS..=LATEST_MICROSECONDS).contains(&microseconds) {
        return Err(AdminHttpError::INVALID_REQUEST);
    }
    from_microseconds(microseconds).ok_or(AdminHttpError::INVALID_REQUEST)
}

/// A create's window: both times in range ([`time`]), and an `expires_at`,
/// when set, after `effective_at`. An empty window is 400 from the
/// request's bytes, whatever the gate: the `0004` validity check would
/// refuse it at the insert, and only at the approve of a pending create
/// (D7).
fn window(
    effective_at: i64,
    expires_at: Option<i64>,
) -> Result<(SystemTime, Option<SystemTime>), AdminHttpError> {
    let start = time(effective_at)?;
    let end = expires_at.map(time).transpose()?;
    if expires_at.is_some_and(|expires_at| expires_at <= effective_at) {
        return Err(AdminHttpError::INVALID_REQUEST);
    }
    Ok((start, end))
}

/// The answer of a gated write: the applied version, as `applied` wraps it
/// (201 for a create, 200 for an enable), or the pending operation (202),
/// read back in the write's transaction.
async fn written(
    transaction: &mut Transaction<'static, Postgres>,
    tenant_id: &str,
    gated: Gated<TrustKeysetVersion>,
    applied: fn(KeysetVersionObject) -> Written<KeysetVersionObject, OperationBody>,
) -> Result<Written<KeysetVersionObject, OperationBody>, KeysetWriteError> {
    match gated {
        Gated::Applied(version) => KeysetVersionObject::try_from(version)
            .map(applied)
            .map_err(KeysetWriteError::Registry),
        Gated::Pending(pending) => OperationBody::pending(transaction, Some(tenant_id), &pending)
            .await
            .map(Written::Pending)
            .map_err(KeysetWriteError::Registry),
    }
}

/// The version `version_id` of `tenant_id` belongs to the path's
/// `keyset_id`: a version of another keyset of the tenant is
/// [`RegistryError::NotFound`] (404), and the write, already done in the
/// transaction, is rolled back with it. Run after the library call, which
/// authorized the caller for the tenant first (so the 404 tells no
/// unauthorized caller that the version exists); the keyset of a version is
/// immutable.
async fn in_keyset(
    transaction: &mut Transaction<'static, Postgres>,
    tenant_id: &str,
    version_id: &str,
    keyset_id: &str,
) -> Result<(), KeysetWriteError> {
    let identity = read_version_identity(transaction, tenant_id, version_id).await?;
    if identity.keyset_id == keyset_id {
        Ok(())
    } else {
        Err(KeysetWriteError::Registry(RegistryError::NotFound))
    }
}

/// Whether a status change's `err` can only come after the library read
/// the version (its identity, its revision or its keys), and so after it
/// authorized the caller for the tenant: a moved revision, the overlap
/// check, the cap and the stored keys' checks, the signature algorithm
/// policy's included (a status change takes no upload, so its only
/// [`KeysetWriteError::Upload`] is a stored key the policy refuses, checked
/// once the keys are parsed; `docs/proposals/signature-algorithm-policy.md`,
/// section 5, F2). Every other error can come
/// before (a refused or retryable authorization, the flag, the policy row,
/// the tenant's status) or says the version is missing; it is answered as
/// it is, without the keyset check, which would otherwise turn it into a
/// 404 that tells an unauthorized caller what the tenant holds.
fn after_the_version_read(err: &KeysetWriteError) -> bool {
    match err {
        KeysetWriteError::Overlap(_)
        | KeysetWriteError::TooManyEnabledVersions
        | KeysetWriteError::StoredVersion { .. }
        | KeysetWriteError::StoredFingerprintMismatch
        | KeysetWriteError::Upload(_) => true,
        KeysetWriteError::Registry(err) => match err {
            RegistryError::StaleRevision => true,
            RegistryError::NotFound
            | RegistryError::AlreadyExists { .. }
            | RegistryError::Invariant { .. }
            | RegistryError::Guard
            | RegistryError::UnreadableTimestamp { .. }
            | RegistryError::Retry(_)
            | RegistryError::Other(_)
            | RegistryError::ReservedActorId
            | RegistryError::RequiredPredicate { .. }
            | RegistryError::TemplateMisfit => false,
        },
        KeysetWriteError::Unauthorized
        | KeysetWriteError::PrivateMemberInProvenance
        | KeysetWriteError::UnsupportedIsolation
        | KeysetWriteError::WorkerUnavailable
        | KeysetWriteError::ValidationBusy
        | KeysetWriteError::WideningNotAcknowledged
        | KeysetWriteError::PolicyUnavailable
        | KeysetWriteError::TenantDisabled => false,
    }
}

/// A status change's `result`, held to the path's keyset ([`in_keyset`]):
/// on `Ok`, and on an error [`after_the_version_read`], a version of
/// another keyset of the tenant is 404, the bytes of a missing one, so
/// neither a success nor such an error says that it exists. Any other
/// error is returned as it is.
async fn on_the_path<T>(
    transaction: &mut Transaction<'static, Postgres>,
    (tenant_id, keyset_id, version_id): (&str, &str, &str),
    result: Result<T, KeysetWriteError>,
) -> Result<T, KeysetWriteError> {
    match result {
        Ok(value) => {
            in_keyset(transaction, tenant_id, version_id, keyset_id).await?;
            Ok(value)
        }
        Err(err) if after_the_version_read(&err) => {
            in_keyset(transaction, tenant_id, version_id, keyset_id).await?;
            Err(err)
        }
        Err(err) => Err(err),
    }
}

/// `POST /admin/v1/tenants/{tenant}/keysets/{keyset}/versions`: 201 with
/// the version when the create applied, 202 with the pending operation when
/// it needs a second approver.
pub(super) async fn create<R: Runner>(
    State(state): State<AdminState>,
    path: Result<Path<(String, String)>, PathRejection>,
    write: AdminWrite<CreateBody, KEYSET_UPLOAD_BODY_LIMIT, R>,
) -> Result<R::Answer<KeysetVersionObject, OperationBody>, AdminHttpError> {
    let AdminWrite { peer, body, .. } = write;
    let Path((tenant_id, keyset_id)) = parameter(path)?;
    no_nul([tenant_id.as_str(), keyset_id.as_str()])?;
    let CreateBody {
        public_jwks,
        effective_at,
        expires_at,
        status,
        provenance,
        acknowledge_widening,
    } = body;
    let (effective_at, expires_at) = window(effective_at, expires_at)?;
    let keys = validate_upload(Value::Object(public_jwks), state.allowed)
        .await
        .map_err(|err| failed(&err))?;
    // The last ID is the signature algorithm policy's flagged-use event's,
    // written only when an applied create uses a flagged key.
    let kinds = [
        IdKind::TrustKeysetVersion,
        IdKind::AdministrativeOperation,
        IdKind::AuditEvent,
        IdKind::AuditEvent,
    ];
    // The upload's keys are what the version's fingerprint names; no read
    // answers them.
    let (tenant, keyset) = (tenant_id.clone(), keyset_id.clone());
    let preview = Preview::create(move |version: &KeysetVersionObject| {
        vec![Target::KeysetVersion {
            tenant,
            keyset,
            version: version.id().to_owned(),
        }]
    })
    .not_shown(&["public_jwks"]);
    R::run(&state, &peer, kinds, preview, |transaction, call| {
        Box::pin(async move {
            let [version_id, operation_id, event_id, flagged_event_id] = &call.ids;
            let submission = Submission {
                public_identity: call.public_identity,
                acknowledge_widening,
                operation_id,
                event_id,
                now: call.now,
            };
            let new = NewKeysetVersion {
                id: version_id,
                tenant_id: &tenant_id,
                keyset_id: &keyset_id,
                keys: &keys,
                effective_at,
                expires_at,
                status: status.into(),
                provenance: &provenance,
            };
            let gated = submit_create_version_with_flagged_event(
                transaction,
                &submission,
                &new,
                call.allowed,
                Some(flagged_event_id),
            )
            .await?;
            written(transaction, &tenant_id, gated, Written::Created).await
        })
    })
    .await
}

/// `PATCH /admin/v1/tenants/{tenant}/keysets/{keyset}/versions/{version}`:
/// `"enabled"` is the gated enable (200 applied, 202 pending), `"disabled"`
/// the disable, never gated (200).
pub(super) async fn update<R: Runner>(
    State(state): State<AdminState>,
    path: Result<Path<(String, String, String)>, PathRejection>,
    write: AdminWrite<StatusBody, WRITE_BODY_LIMIT, R>,
) -> Result<R::Answer<KeysetVersionObject, OperationBody>, AdminHttpError> {
    let AdminWrite { peer, body, .. } = write;
    let Path((tenant_id, keyset_id, version_id)) = parameter(path)?;
    no_nul([tenant_id.as_str(), keyset_id.as_str(), version_id.as_str()])?;
    let StatusBody {
        status,
        expected_revision,
        acknowledge_widening,
    } = body;
    let target = Target::KeysetVersion {
        tenant: tenant_id.clone(),
        keyset: keyset_id.clone(),
        version: version_id.clone(),
    };
    let preview = Preview::update(target, expected_revision);
    match status {
        WireStatus::Enabled => {
            // The last ID is the flagged-use event's, as for a create.
            let kinds = [
                IdKind::AdministrativeOperation,
                IdKind::AuditEvent,
                IdKind::AuditEvent,
            ];
            R::run(&state, &peer, kinds, preview, |transaction, call| {
                Box::pin(async move {
                    let [operation_id, event_id, flagged_event_id] = &call.ids;
                    let submission = Submission {
                        public_identity: call.public_identity,
                        acknowledge_widening,
                        operation_id,
                        event_id,
                        now: call.now,
                    };
                    let target = (tenant_id.as_str(), version_id.as_str(), expected_revision);
                    let result = submit_enable_version_with_flagged_event(
                        transaction,
                        &submission,
                        target,
                        Some(flagged_event_id),
                    )
                    .await;
                    let ids = (tenant_id.as_str(), keyset_id.as_str(), version_id.as_str());
                    let gated = on_the_path(transaction, ids, result).await?;
                    written(transaction, &tenant_id, gated, Written::Updated).await
                })
            })
            .await
        }
        WireStatus::Disabled => {
            let kinds = [IdKind::AuditEvent];
            R::run(&state, &peer, kinds, preview, |transaction, call| {
                Box::pin(async move {
                    let [event_id] = &call.ids;
                    let audit = KeysetAudit {
                        event_id,
                        now: call.now,
                    };
                    let result = disable_version(
                        transaction,
                        call.public_identity,
                        &tenant_id,
                        &version_id,
                        expected_revision,
                        &audit,
                    )
                    .await;
                    let ids = (tenant_id.as_str(), keyset_id.as_str(), version_id.as_str());
                    let version = on_the_path(transaction, ids, result).await?;
                    written(
                        transaction,
                        &tenant_id,
                        Gated::Applied(version),
                        Written::Updated,
                    )
                    .await
                })
            })
            .await
        }
    }
}

/// One page of a keyset's versions: each the object a write answers, and
/// the cursor of the next page (the last ID) when a version follows the
/// last one listed, else `null`. As the operation lists, and unlike the
/// operator lists, a full page with nothing behind it has `next` `null`,
/// and a short page is not the last unless `next` is `null` (the page is
/// also cut by [`VERSIONS_PAGE_BUDGET`]).
#[derive(Debug, Serialize)]
pub(super) struct VersionsPage {
    versions: Vec<KeysetVersionObject>,
    next: Option<String>,
}

/// The page budget of the versions read: 1 MiB, the most bytes a page body
/// holds, measured as [`trimmed`] writes it, except a page of one version,
/// listed alone whatever its size (one version's `provenance` is
/// at most the create's 128 KiB body bound, unless written outside the
/// service). The same number bounds what
/// [`list_trust_keyset_version_summaries`] fetches, by each version's
/// `provenance` as PostgreSQL prints the `jsonb` text, an estimate only.
/// With the limit of 500 versions, a page could otherwise load and answer
/// tens of MiB (S4 write router, open item (c)).
pub(super) const VERSIONS_PAGE_BUDGET: usize = 1_048_576;

/// The bytes of a page body besides its versions, the commas between them
/// and its `next`: `{"versions":[` (13), `],"next":` (9) and `}` (1).
const PAGE_ENVELOPE: usize = 23;

/// The page of `versions`, the fetched versions by ID, where `more` says
/// whether a version follows the last of them: the leading versions whose
/// page body, `{"versions":[<e1>,...],"next":<n>}` with each element and
/// `<n>` measured as written, is at most `budget` bytes, but always the
/// first, and `next` the last listed ID exactly when a version follows it
/// ([`trim`]).
fn trimmed(
    versions: Vec<KeysetVersionObject>,
    more: bool,
    budget: usize,
) -> Result<VersionsPage, serde_json::Error> {
    let (versions, next) = trim(
        versions,
        more,
        (budget, PAGE_ENVELOPE),
        KeysetVersionObject::id,
    )?;
    Ok(VersionsPage { versions, next })
}

/// The transaction of the versions read (see the module docs), and of the
/// trust sources reads (`sources`), once the caller holds an enabled
/// `trust_admin` binding on `tenant_id` in it: 401 or 403 before any row of
/// the tenant is read, as [`read_as`](super::operations::read_as) says
/// (403 on a tenant that does not exist too: no binding names one). The
/// tenant's status is not read: a disabled tenant's versions and sources
/// stay readable, as its versions' and sources' disable stays allowed
/// (inferred: a read narrows nothing).
pub(super) async fn trust_admin_read(
    state: &AdminState,
    peer: &AdminPeer,
    tenant_id: &str,
) -> Result<Transaction<'static, Postgres>, AdminHttpError> {
    let [(scope, role)] = trust_admin(tenant_id);
    read_as(state, peer, scope, role).await
}

/// The read class of [`trust_admin_read`]: the `trust_admin` of
/// `tenant_id`.
pub(super) fn trust_admin(tenant_id: &str) -> [(OperatorScope<'_>, AdminRole); 1] {
    [(OperatorScope::Tenant(tenant_id), AdminRole::TrustAdmin)]
}

/// `GET /admin/v1/tenants/{tenant}/keysets/{keyset}/versions`: one page of
/// the keyset's versions by ID byte-wise, enabled and disabled alike, each
/// as a write answers it; a keyset the path's tenant does not hold is 404.
/// The page is read without the key sets and bounded by `limit` and by
/// [`VERSIONS_PAGE_BUDGET`]: [`list_trust_keyset_version_summaries`]
/// fetches the versions whose `provenance`, by PostgreSQL's estimate, fits
/// in it, then [`trimmed`] leaves out the trailing ones the page body as
/// written does not fit; `next` is set exactly when a version follows the
/// page's last.
pub(super) async fn list(
    peer: AdminPeer,
    State(state): State<AdminState>,
    path: Result<Path<(String, String)>, PathRejection>,
    query: ListParams,
) -> Result<Json<VersionsPage>, AdminHttpError> {
    let Path((tenant_id, keyset_id)) = parameter(path)?;
    no_nul([tenant_id.as_str(), keyset_id.as_str()])?;
    let query = list_query(query)?;
    let page = query.page();
    let mut transaction = trust_admin_read(&state, &peer, &tenant_id).await?;
    get_trust_keyset(&mut *transaction, &tenant_id, &keyset_id)
        .await
        .map_err(store)?;
    let fetch_budget = i64::try_from(VERSIONS_PAGE_BUDGET).unwrap_or(i64::MAX);
    let summaries = list_trust_keyset_version_summaries(
        &mut transaction,
        &tenant_id,
        &keyset_id,
        page,
        fetch_budget,
    )
    .await
    .map_err(store)?;
    end_read(transaction).await?;
    let versions = (summaries.versions)
        .into_iter()
        .map(KeysetVersionObject::try_from)
        .collect::<Result<_, _>>()
        .map_err(store)?;
    // Not the lists' `next`: a full page with nothing behind it ends here.
    let page = trimmed(versions, summaries.more, VERSIONS_PAGE_BUDGET).map_err(unwritable)?;
    Ok(Json(page))
}

/// `GET /admin/v1/tenants/{tenant}/keysets/{keyset}/versions/{version}`:
/// the version, as the versions read lists it and as a create, an enable, a
/// disable and the approve of a version answer it (the bare object, never
/// the key set: [`get_trust_keyset_version_summary`] does not select it).
/// The checks are the versions read's, in its order: the binding (401,
/// 403), then the keyset in the path's tenant (404), then the version on
/// that keyset (404: a version of another keyset or tenant is the bytes of
/// a missing one).
pub(super) async fn read(
    peer: AdminPeer,
    State(state): State<AdminState>,
    path: Result<Path<(String, String, String)>, PathRejection>,
) -> Result<Json<KeysetVersionObject>, AdminHttpError> {
    let Path((tenant_id, keyset_id, version_id)) = parameter(path)?;
    no_nul([tenant_id.as_str(), keyset_id.as_str(), version_id.as_str()])?;
    let mut transaction = trust_admin_read(&state, &peer, &tenant_id).await?;
    let version = object(&mut transaction, &tenant_id, &keyset_id, &version_id).await?;
    end_read(transaction).await?;
    Ok(Json(version))
}

/// The version as [`read`] answers it, read on `connection` (by `read`, and
/// by a dry run).
pub(super) async fn object(
    connection: &mut PgConnection,
    tenant_id: &str,
    keyset_id: &str,
    version_id: &str,
) -> Result<KeysetVersionObject, AdminHttpError> {
    get_trust_keyset(&mut *connection, tenant_id, keyset_id)
        .await
        .map_err(store)?;
    let ids = (tenant_id, keyset_id, version_id);
    let summary = get_trust_keyset_version_summary(&mut *connection, ids)
        .await
        .map_err(store)?;
    KeysetVersionObject::try_from(summary).map_err(store)
}

#[cfg(test)]
mod tests {
    use axum::{
        body::Body,
        extract::{FromRequest, Request},
        http::header,
    };
    use serde::de::DeserializeOwned;

    use super::*;
    use crate::admin_http::AdminPeer;
    use crate::admin_http::write::AcknowledgeWidening;
    use crate::persistence::registry::TrustKeysetVersionSummary;

    /// `body` as the request layer reads a write body with the bound
    /// `LIMIT` (with a peer).
    async fn parse<T: DeserializeOwned + AcknowledgeWidening + Send, const LIMIT: usize>(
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
        Ok(AdminWrite::<T, LIMIT>::from_request(request, &())
            .await?
            .body)
    }

    /// A create body, as the create route reads it.
    async fn create_body(body: &str) -> Result<CreateBody, AdminHttpError> {
        parse::<CreateBody, KEYSET_UPLOAD_BODY_LIMIT>(body).await
    }

    /// A status body, as the update route reads it.
    async fn status_body(body: &str) -> Result<StatusBody, AdminHttpError> {
        parse::<StatusBody, WRITE_BODY_LIMIT>(body).await
    }

    const JWKS: &str = r#"{"keys":[{"kty":"EC","kid":"k1","crv":"P-256","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4","y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"}]}"#;

    /// A create body with `members` (JSON text, each `"name":value`)
    /// joined into one object.
    fn object(members: &[&str]) -> String {
        format!("{{{}}}", members.join(","))
    }

    /// The members of a valid create body, `acknowledge_widening` left out.
    fn create_members() -> Vec<String> {
        vec![
            format!(r#""public_jwks":{JWKS}"#),
            r#""effective_at":1790000000123456"#.to_owned(),
            r#""expires_at":null"#.to_owned(),
            r#""status":"enabled""#.to_owned(),
            r#""provenance":{"supplied_by":"operator"}"#.to_owned(),
        ]
    }

    /// A valid create body with `name`'s member replaced by `value` (`None`:
    /// left out), and `extra` members added.
    fn create_with(name: &str, value: Option<&str>, extra: &[&str]) -> String {
        let mut members: Vec<String> = create_members()
            .into_iter()
            .filter_map(|member| {
                if member.starts_with(&format!("\"{name}\":")) {
                    value.map(|value| format!(r#""{name}":{value}"#))
                } else {
                    Some(member)
                }
            })
            .collect();
        members.extend(extra.iter().map(|member| (*member).to_owned()));
        let members: Vec<&str> = members.iter().map(String::as_str).collect();
        object(&members)
    }

    /// A valid create body of exactly `size` bytes: its provenance padded.
    fn create_of_size(size: usize) -> String {
        let empty = create_with("provenance", Some(r#"{"pad":""}"#), &[]);
        let pad = "a".repeat(size - empty.len());
        let body = create_with("provenance", Some(&format!(r#"{{"pad":"{pad}"}}"#)), &[]);
        assert_eq!(body.len(), size);
        body
    }

    #[tokio::test]
    async fn a_create_body_and_its_optional_acknowledgement() {
        let body = create_body(&create_with("status", Some(r#""enabled""#), &[]))
            .await
            .unwrap();
        assert_eq!(body.public_jwks["keys"][0]["kid"], "k1");
        assert_eq!(body.effective_at, 1_790_000_000_123_456);
        assert_eq!(body.expires_at, None);
        assert_eq!(body.status, WireStatus::Enabled);
        assert_eq!(body.provenance["supplied_by"], "operator");
        assert!(!body.acknowledge_widening);
        let body = create_body(&create_with(
            "expires_at",
            Some("1790000000123457"),
            &[r#""acknowledge_widening":true"#, r#""status":"disabled""#],
        ))
        .await;
        // `status` twice: refused below; here it replaces nothing.
        assert_eq!(body.unwrap_err(), AdminHttpError::INVALID_REQUEST);
        let body = create_body(&create_with(
            "status",
            Some(r#""disabled""#),
            &[r#""acknowledge_widening":true"#],
        ))
        .await
        .unwrap();
        assert_eq!(body.status, WireStatus::Disabled);
        assert!(body.acknowledge_widening);
        let body = create_body(&create_with(
            "expires_at",
            Some("-5"),
            &[r#""acknowledge_widening":false"#],
        ))
        .await
        .unwrap();
        assert_eq!(body.expires_at, Some(-5));
        assert!(!body.acknowledge_widening);
        // Member order is free; the extremes of an `i64` parse (the window
        // refuses them later).
        let body = create_body(&format!(
            r#"{{"provenance":{{}},"status":"enabled","expires_at":9223372036854775807,"effective_at":-9223372036854775808,"public_jwks":{JWKS}}}"#
        ))
        .await
        .unwrap();
        assert_eq!(body.effective_at, i64::MIN);
        assert_eq!(body.expires_at, Some(i64::MAX));
    }

    #[tokio::test]
    async fn a_malformed_create_body_is_400() {
        let mut bodies = Vec::new();
        // Each required member missing, `expires_at` (nullable) included.
        for name in [
            "public_jwks",
            "effective_at",
            "expires_at",
            "status",
            "provenance",
        ] {
            bodies.push(create_with(name, None, &[]));
        }
        // Unknown and read-only members: the path's tenant and keyset, the
        // server's ID, fingerprint and revision, an update's revision.
        for extra in [
            r#""tenant_id":"ten_a""#,
            r#""keyset_id":"ks_1""#,
            r#""id":"tkv_1""#,
            r#""fingerprint":"fp""#,
            r#""revision":1"#,
            r#""expected_revision":0"#,
            r#""keys":[]"#,
            r#""Status":"enabled""#,
        ] {
            bodies.push(create_with("status", Some(r#""enabled""#), &[extra]));
        }
        // Repeated members.
        for repeated in [
            r#""status":"enabled""#,
            r#""effective_at":1"#,
            r#""acknowledge_widening":true,"acknowledge_widening":true"#,
        ] {
            bodies.push(create_with("status", Some(r#""enabled""#), &[repeated]));
        }
        bodies.push(create_with(
            "public_jwks",
            Some(r#"{"keys":[{"kid":"a","kid":"b"}]}"#),
            &[],
        ));
        // Wrong types, and `null` for a member that is not nullable.
        for (name, value) in [
            ("effective_at", r#""1790000000123456""#),
            ("effective_at", "1.5"),
            ("effective_at", "1e3"),
            ("effective_at", "9223372036854775808"),
            ("effective_at", "-9223372036854775809"),
            ("effective_at", "null"),
            ("expires_at", r#""never""#),
            ("expires_at", "2.0"),
            ("expires_at", "9223372036854775808"),
            ("status", "null"),
            ("status", "1"),
            ("status", r#""Enabled""#),
            ("status", r#""ENABLED""#),
            ("status", r#""pending""#),
            ("status", r#""""#),
            ("status", r#"["enabled"]"#),
            // serde's enum forms, not a string.
            ("status", r#"{"enabled":null}"#),
            ("status", r#"{"disabled":null}"#),
            ("status", r#"{"enabled":[]}"#),
            ("status", "{}"),
            ("status", "true"),
            ("status", "0.5"),
            ("provenance", "null"),
            ("provenance", "[]"),
            ("provenance", r#""operator""#),
            ("public_jwks", "null"),
            ("public_jwks", "[]"),
            ("public_jwks", r#""{\"keys\":[]}""#),
        ] {
            bodies.push(create_with(name, Some(value), &[]));
        }
        for flag in ["null", r#""true""#, "1"] {
            let member = format!(r#""acknowledge_widening":{flag}"#);
            bodies.push(create_with("status", Some(r#""enabled""#), &[&member]));
        }
        // A NUL in any string, at any depth.
        bodies.push(create_with(
            "provenance",
            Some(r#"{"supplied_by":"a\u0000b"}"#),
            &[],
        ));
        bodies.push(create_with("provenance", Some(r#"{"a\u0000":1}"#), &[]));
        bodies.push(create_with(
            "public_jwks",
            Some(r#"{"keys":[{"kty":"EC","kid":"\u0000"}]}"#),
            &[],
        ));
        // Not one JSON object.
        bodies.push(format!("[{}]", create_with("status", None, &[])));
        bodies.push(format!(r#"[{JWKS},1790000000123456,null,"enabled",{{}}]"#));
        bodies.push("null".to_owned());
        bodies.push("{}".to_owned());
        bodies.push(String::new());
        for body in bodies {
            assert_eq!(
                create_body(&body).await.unwrap_err(),
                AdminHttpError::INVALID_REQUEST,
                "{body}"
            );
        }
    }

    /// The create's bound is the upload's, 128 KiB on the raw bytes: exactly
    /// the bound is read, one byte more is 400; the default bound would
    /// refuse a body the upload's takes.
    #[tokio::test]
    async fn the_create_body_is_bounded_at_128_kib() {
        assert_eq!(KEYSET_UPLOAD_BODY_LIMIT, 128 * 1024);
        let at = create_body(&create_of_size(KEYSET_UPLOAD_BODY_LIMIT))
            .await
            .unwrap();
        assert_eq!(at.status, WireStatus::Enabled);
        assert!(
            create_body(&create_of_size(WRITE_BODY_LIMIT + 1))
                .await
                .is_ok()
        );
        assert_eq!(
            create_body(&create_of_size(KEYSET_UPLOAD_BODY_LIMIT + 1))
                .await
                .unwrap_err(),
            AdminHttpError::INVALID_REQUEST
        );
        let default =
            parse::<CreateBody, WRITE_BODY_LIMIT>(&create_of_size(WRITE_BODY_LIMIT + 1)).await;
        assert_eq!(default.unwrap_err(), AdminHttpError::INVALID_REQUEST);
    }

    /// The window: each time within the registry's range, both ends
    /// included, and a set `expires_at` after `effective_at`.
    #[test]
    fn the_window_is_in_range_and_not_empty() {
        let at = |micros: i64| from_microseconds(micros).unwrap();
        assert_eq!(window(0, None), Ok((SystemTime::UNIX_EPOCH, None)));
        assert_eq!(window(-5, Some(7)), Ok((at(-5), Some(at(7)))));
        assert_eq!(window(1, Some(2)), Ok((at(1), Some(at(2)))));
        assert_eq!(
            window(EARLIEST_MICROSECONDS, Some(LATEST_MICROSECONDS)),
            Ok((at(EARLIEST_MICROSECONDS), Some(at(LATEST_MICROSECONDS))))
        );
        assert_eq!(
            window(LATEST_MICROSECONDS, None),
            Ok((at(LATEST_MICROSECONDS), None))
        );
        for (effective_at, expires_at) in [
            (EARLIEST_MICROSECONDS - 1, None),
            (i64::MIN, None),
            (i64::MAX, None),
            (0, Some(i64::MAX)),
            (0, Some(EARLIEST_MICROSECONDS - 1)),
            (0, Some(0)),
            (1, Some(0)),
            (LATEST_MICROSECONDS, Some(LATEST_MICROSECONDS)),
        ] {
            assert_eq!(
                window(effective_at, expires_at),
                Err(AdminHttpError::INVALID_REQUEST),
                "{effective_at} {expires_at:?}"
            );
        }
        assert_eq!(EARLIEST_MICROSECONDS, -210_866_803_200_000_000);
        assert_eq!(LATEST_MICROSECONDS, i64::MAX - 1);
    }

    /// The object of a disabled version `n` whose ID has a character JSON
    /// escapes and grows with `n`, and whose `provenance` holds a pad of
    /// `pad` bytes and a number beyond `u64`, which is written with an
    /// exponent.
    fn page_version(n: usize, pad: usize) -> KeysetVersionObject {
        let provenance = serde_json::json!({"pad": "x".repeat(pad), "big": 1.8446744073709552e19});
        KeysetVersionObject::try_from(TrustKeysetVersionSummary {
            id: format!("tkv_\\{}{n}", "a".repeat(n)),
            tenant_id: "ten_a".into(),
            keyset_id: "ks_1".into(),
            fingerprint: "fp".into(),
            effective_at: from_microseconds(1_790_000_000_123_456).unwrap(),
            expires_at: None,
            status: Status::Disabled,
            provenance: provenance.as_object().unwrap().clone(),
            revision: 1,
        })
        .unwrap()
    }

    /// A page holds the most leading versions whose body, as the page is
    /// written (the envelope, each element, the commas and `next`), is at
    /// most the budget, and at least the first: for every budget at, one
    /// byte below and one byte above each prefix's written body, the page
    /// is that prefix, written exactly as measured, and its `next` is its
    /// last ID exactly when a version follows it (one left out, or `more`).
    #[test]
    fn a_page_holds_the_versions_its_written_body_fits() {
        let pads = [100, 0, 300, 50, 7];
        let count = pads.len();
        let versions = || -> Vec<KeysetVersionObject> {
            (pads.iter().enumerate())
                .map(|(n, pad)| page_version(n, *pad))
                .collect()
        };
        let ids: Vec<String> = versions().iter().map(|v| v.id().to_owned()).collect();
        for more in [false, true] {
            let written = |taken: usize| {
                let next = (more || taken < count).then(|| ids[taken - 1].clone());
                let versions = versions().into_iter().take(taken).collect();
                serde_json::to_vec(&VersionsPage { versions, next })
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
                let page = trimmed(versions(), more, budget).unwrap();
                let body = serde_json::to_vec(&page).unwrap().len();
                assert_eq!(page.versions.len(), expected, "{more} {budget}");
                assert_eq!(body, lens[expected - 1], "{more} {budget}");
                assert!(expected == 1 || body <= budget, "{more} {budget}");
                let next = (more || expected < count).then(|| ids[expected - 1].clone());
                assert_eq!(page.next, next, "{more} {budget}");
            }
        }
        // No version: the envelope and `null`.
        let page = trimmed(Vec::new(), false, 0).unwrap();
        assert_eq!(
            serde_json::to_string(&page).unwrap(),
            r#"{"versions":[],"next":null}"#
        );
        assert_eq!(PAGE_ENVELOPE, r#"{"versions":[],"next":}"#.len());
        assert_eq!(VERSIONS_PAGE_BUDGET, 1_048_576);
        // The number beyond `u64` is written with an exponent.
        let one = serde_json::to_string(&page_version(0, 0)).unwrap();
        assert!(one.contains(r#""big":1.8446744073709552e+19"#), "{one}");
    }

    #[test]
    fn the_wire_status_maps_to_the_stored_one() {
        assert_eq!(Status::from(WireStatus::Enabled), Status::Enabled);
        assert_eq!(Status::from(WireStatus::Disabled), Status::Disabled);
    }

    #[tokio::test]
    async fn a_status_body_and_its_optional_acknowledgement() {
        let body = status_body(r#"{"status":"enabled","expected_revision":3}"#)
            .await
            .unwrap();
        assert_eq!(body.status, WireStatus::Enabled);
        assert_eq!(body.expected_revision, 3);
        assert!(!body.acknowledge_widening);
        let body = status_body(
            r#"{"acknowledge_widening":true,"expected_revision":-1,"status":"disabled"}"#,
        )
        .await
        .unwrap();
        assert_eq!(body.status, WireStatus::Disabled);
        assert_eq!(body.expected_revision, -1);
        assert!(body.acknowledge_widening);
    }

    /// Any member but the three is refused, not ignored: a version's other
    /// members are immutable.
    #[tokio::test]
    async fn a_malformed_status_body_is_400() {
        for body in [
            "{}",
            r#"{"status":"enabled"}"#,
            r#"{"expected_revision":1}"#,
            r#"{"acknowledge_widening":true,"expected_revision":1}"#,
            r#"{"status":"enabled","expected_revision":1,"effective_at":1}"#,
            r#"{"status":"enabled","expected_revision":1,"expires_at":null}"#,
            r#"{"status":"enabled","expected_revision":1,"provenance":{}}"#,
            r#"{"status":"enabled","expected_revision":1,"public_jwks":{}}"#,
            r#"{"status":"enabled","expected_revision":1,"tenant_id":"ten_a"}"#,
            r#"{"status":"enabled","expected_revision":1,"keyset_id":"ks_1"}"#,
            r#"{"status":"enabled","expected_revision":1,"revision":2}"#,
            r#"{"status":"enabled","status":"disabled","expected_revision":1}"#,
            r#"{"status":"enabled","expected_revision":1,"expected_revision":1}"#,
            r#"{"status":null,"expected_revision":1}"#,
            r#"{"status":true,"expected_revision":1}"#,
            r#"{"status":"Enabled","expected_revision":1}"#,
            r#"{"status":"pending","expected_revision":1}"#,
            // serde's enum forms, and other non-strings.
            r#"{"status":{"enabled":null},"expected_revision":1}"#,
            r#"{"status":{"disabled":null},"expected_revision":1}"#,
            r#"{"status":{"enabled":[]},"expected_revision":1}"#,
            r#"{"status":{},"expected_revision":1}"#,
            r#"{"status":1,"expected_revision":1}"#,
            r#"{"status":["disabled"],"expected_revision":1}"#,
            r#"{"status":"enabled","expected_revision":null}"#,
            r#"{"status":"enabled","expected_revision":"1"}"#,
            r#"{"status":"enabled","expected_revision":1.0}"#,
            r#"{"status":"enabled","expected_revision":9223372036854775808}"#,
            r#"{"status":"enabled","expected_revision":1,"acknowledge_widening":null}"#,
            r#"{"status":"enabled","expected_revision":1,"acknowledge_widening":"yes"}"#,
            r#"{"status":"enabled","expected_revision":1,"\u0000":1}"#,
            r#"{"status":"enab\u0000led","expected_revision":1}"#,
            r#"["enabled",1]"#,
            r#"["enabled",1,true]"#,
            "null",
        ] {
            assert_eq!(
                status_body(body).await.unwrap_err(),
                AdminHttpError::INVALID_REQUEST,
                "{body}"
            );
        }
    }
}
