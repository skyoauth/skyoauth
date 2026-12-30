//! The routes of the public access-token signer's keys: the page of keys,
//! the read of one, the enrollment and the change of a key's state (see the
//! module docs of [`crate::admin_http`], "Issuer keys").
//!
//! Every route is an instance `security_admin`'s, as the operator routes
//! are. A write is the request layer ([`AdminWrite`], [`parameter`],
//! [`no_nul`]), then [`run_write`] with no ID of its own: the
//! [`crate::admin`] issuer key writes take theirs from the state's generator
//! and decide everything else: the authorization, the key's form, the
//! publication wait, the audit sink's part (IR-053), the revision check and
//! the audit events. No write is gated by a second approver. A route adds no
//! check of its own.
//!
//! A read is one `REPEATABLE READ`, `READ ONLY` transaction, as every
//! admin read is.
//!
//! # The alert
//!
//! A promotion or a disable is never refused for the audit sink. When the
//! sink is not set and validated, the route logs one line with the alert
//! `issuer_key.audit_sink_not_ready`, the key and the audit chain head (the
//! write's last event), after its `COMMIT`; a dry run logs none.
//!
//! [`run_write`]: super::write::run_write

use std::sync::{Arc, OnceLock};
use std::time::SystemTime;

use axum::{
    Json,
    extract::{Path, State, rejection::PathRejection},
};
use serde::{Deserialize, Deserializer, Serialize, de};
use sqlx::PgConnection;

use super::dry_run::{Preview, Target};
use super::keysets::{WireStatus, status, time};
use super::objects::IssuerKeyObject;
use super::operations::{ListParams, end_read, list_query, next, store};
use super::operators::{admin_request, der, security_admin_read};
use super::write::{
    AdminWrite, Runner, WRITE_BODY_LIMIT, Written, no_acknowledgement, no_nul, parameter,
};
use super::{AdminHttpError, AdminPeer, AdminState};
use crate::admin::{
    AdminWriteError, IssuerKeyEnrollment, disable_issuer_key, enroll_issuer_key,
    promote_issuer_key, retire_issuer_key,
};
use crate::audit_sink::hex;
use crate::ids::IdKind;
use crate::jwk::Algorithm;
use crate::persistence::registry::{AuditEvent, get_issuer_key, list_issuer_keys};

/// The body of an enrollment: `algorithm` (`ES256` or `ES384`),
/// `public_key_der` (the DER `SubjectPublicKeyInfo`, unpadded base64url),
/// `signing_key_reference` (the plain name of the private key's file) and,
/// optionally, `valid_until` (whole microseconds since the Unix epoch). No
/// ID: the server generates the `kid`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CreateBody {
    #[serde(deserialize_with = "algorithm")]
    algorithm: Algorithm,
    #[serde(deserialize_with = "der")]
    public_key_der: Vec<u8>,
    signing_key_reference: String,
    #[serde(default)]
    valid_until: Option<i64>,
}

/// The body of a change: exactly one of `signing_state` (`"active"`, a
/// promotion, or `"retired"`) and `status` (`"disabled"`), and the key's
/// `expected_revision`. No key is enabled again, and `standby` is only what
/// an enrollment gives.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct UpdateBody {
    #[serde(default, deserialize_with = "next_state")]
    signing_state: Option<NextState>,
    #[serde(default, deserialize_with = "present_status")]
    status: Option<WireStatus>,
    expected_revision: i64,
}

no_acknowledgement!(CreateBody, UpdateBody);

/// The signing states a change may name.
#[derive(Debug, Clone, Copy)]
enum NextState {
    Active,
    Retired,
}

/// The one change an [`UpdateBody`] names.
#[derive(Debug, Clone, Copy)]
enum Change {
    Promote,
    Retire,
    Disable,
}

/// The `deserialize_with` of an enrollment's `algorithm`: an algorithm name
/// this server knows. Whether it is one an issuer key may have is the
/// write's check.
fn algorithm<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Algorithm, D::Error> {
    let text = String::deserialize(deserializer)?;
    Algorithm::from_name(&text)
        .ok_or_else(|| de::Error::invalid_value(de::Unexpected::Str(&text), &"ES256 or ES384"))
}

/// The `deserialize_with` of a change's `signing_state`: a string, so `null`
/// is refused.
fn next_state<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<NextState>, D::Error> {
    let text = String::deserialize(deserializer)?;
    match text.as_str() {
        "active" => Ok(Some(NextState::Active)),
        "retired" => Ok(Some(NextState::Retired)),
        _ => Err(de::Error::invalid_value(
            de::Unexpected::Str(&text),
            &r#""active" or "retired""#,
        )),
    }
}

/// The `deserialize_with` of a change's `status`: [`status`], so `null` is
/// refused.
fn present_status<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<WireStatus>, D::Error> {
    status(deserializer).map(Some)
}

/// One page of issuer keys.
#[derive(Debug, Serialize)]
pub(super) struct KeysPage {
    issuer_keys: Vec<IssuerKeyObject>,
    next: Option<String>,
}

/// No ID of the route's own (see the module docs).
const NO_IDS: [IdKind; 0] = [];

/// The audit chain head a write without a ready sink left.
type Head = Arc<OnceLock<(i64, [u8; 32])>>;

/// Keeps `event`, the write's last, when the sink was not ready.
fn note(head: &Head, sink_ready: bool, event: &AuditEvent) {
    if !sink_ready {
        // Each write runs once, so the cell is empty.
        let _ = head.set((event.sequence, event.hash));
    }
}

/// `POST /admin/v1/issuer-keys`: a key's enrollment as a standby, 201 with
/// the key.
pub(super) async fn create<R: Runner>(
    State(state): State<AdminState>,
    write: AdminWrite<CreateBody, WRITE_BODY_LIMIT, R>,
) -> Result<R::Answer<IssuerKeyObject, ()>, AdminHttpError> {
    let AdminWrite { peer, body, .. } = write;
    let CreateBody {
        algorithm,
        public_key_der,
        signing_key_reference,
        valid_until,
    } = body;
    let valid_until: Option<SystemTime> = valid_until.map(time).transpose()?;
    let new = IssuerKeyEnrollment {
        algorithm,
        public_key: public_key_der,
        signing_key_reference,
        valid_until,
    };
    let preview = Preview::create(|key: &IssuerKeyObject| {
        vec![Target::IssuerKey {
            kid: key.id().to_owned(),
        }]
    });
    let forwarding = !state.sink_forwarder_failed;
    R::run(&state, &peer, NO_IDS, preview, |transaction, call| {
        Box::pin(async move {
            let request = admin_request(&call);
            let audited = enroll_issuer_key(transaction, &request, &new, call.clock).await?;
            if !forwarding {
                // The row's validation is an earlier start's: the refusal
                // rolls the enrollment back.
                return Err(AdminWriteError::AuditSinkRequired);
            }
            Ok::<_, AdminWriteError>(Written::Created(IssuerKeyObject::try_from(audited.row)?))
        })
    })
    .await
}

/// `PATCH /admin/v1/issuer-keys/{kid}`: a promotion (which also retires the
/// key that was active), the retirement of a standby, or a disable; 200 with
/// the key of the path.
pub(super) async fn update<R: Runner>(
    State(state): State<AdminState>,
    path: Result<Path<String>, PathRejection>,
    write: AdminWrite<UpdateBody, WRITE_BODY_LIMIT, R>,
) -> Result<R::Answer<IssuerKeyObject, ()>, AdminHttpError> {
    let AdminWrite { peer, body, .. } = write;
    let Path(kid) = parameter(path)?;
    no_nul([kid.as_str()])?;
    let UpdateBody {
        signing_state,
        status,
        expected_revision,
    } = body;
    let change = match (signing_state, status) {
        (Some(NextState::Active), None) => Change::Promote,
        (Some(NextState::Retired), None) => Change::Retire,
        (None, Some(WireStatus::Disabled)) => Change::Disable,
        _ => return Err(AdminHttpError::INVALID_REQUEST),
    };
    let target = Target::IssuerKey { kid: kid.clone() };
    let preview = Preview::update(target, expected_revision);
    let preview = match change {
        Change::Promote => preview.retiring_active_issuer_key(),
        Change::Retire | Change::Disable => preview,
    };
    let head = Head::default();
    let noted = Arc::clone(&head);
    let logged_kid = kid.clone();
    let forwarding = !state.sink_forwarder_failed;
    let answer = R::run(&state, &peer, NO_IDS, preview, |transaction, call| {
        Box::pin(async move {
            let request = admin_request(&call);
            let row = match change {
                Change::Promote => {
                    let written = promote_issuer_key(
                        transaction,
                        &request,
                        &kid,
                        expected_revision,
                        call.clock,
                    )
                    .await?;
                    let ready = forwarding && written.sink_ready;
                    note(&noted, ready, &written.promoted.event);
                    written.promoted.row
                }
                Change::Retire => {
                    retire_issuer_key(transaction, &request, &kid, expected_revision)
                        .await?
                        .row
                }
                Change::Disable => {
                    let written =
                        disable_issuer_key(transaction, &request, &kid, expected_revision).await?;
                    let ready = forwarding && written.sink_ready;
                    note(&noted, ready, &written.disabled.event);
                    written.disabled.row
                }
            };
            Ok::<_, AdminWriteError>(Written::Updated(IssuerKeyObject::try_from(row)?))
        })
    })
    .await?;
    if R::COMMITS
        && let Some((sequence, hash)) = head.get()
    {
        tracing::warn!(
            alert = "issuer_key.audit_sink_not_ready",
            kid = %logged_kid.escape_debug(),
            head_sequence = sequence,
            head_hash = hex(hash),
            "an issuer key was promoted or disabled while the audit sink is not set and validated"
        );
    }
    Ok(answer)
}

/// `GET /admin/v1/issuer-keys`: one page of keys by `kid`, retired and
/// disabled ones included.
pub(super) async fn list(
    peer: AdminPeer,
    State(state): State<AdminState>,
    query: ListParams,
) -> Result<Json<KeysPage>, AdminHttpError> {
    let query = list_query(query)?;
    let page = query.page();
    let mut transaction = security_admin_read(&state, &peer).await?;
    let rows = list_issuer_keys(&mut *transaction, page)
        .await
        .map_err(store)?;
    end_read(transaction).await?;
    let ids: Vec<&str> = rows.iter().map(|row| row.kid.as_str()).collect();
    let next = next(page, &ids);
    let issuer_keys = rows
        .into_iter()
        .map(IssuerKeyObject::try_from)
        .collect::<Result<_, _>>()
        .map_err(store)?;
    Ok(Json(KeysPage { issuer_keys, next }))
}

/// `GET /admin/v1/issuer-keys/{kid}`: the key, as the list lists it and as
/// its writes answer it; a key that does not exist is 404.
pub(super) async fn read(
    peer: AdminPeer,
    State(state): State<AdminState>,
    path: Result<Path<String>, PathRejection>,
) -> Result<Json<IssuerKeyObject>, AdminHttpError> {
    let Path(kid) = parameter(path)?;
    no_nul([kid.as_str()])?;
    let mut transaction = security_admin_read(&state, &peer).await?;
    let key = object(&mut transaction, &kid).await?;
    end_read(transaction).await?;
    Ok(Json(key))
}

/// The key as [`read`] answers it, read on `connection` (by `read`, and by a
/// dry run).
pub(super) async fn object(
    connection: &mut PgConnection,
    kid: &str,
) -> Result<IssuerKeyObject, AdminHttpError> {
    let row = get_issuer_key(&mut *connection, kid).await.map_err(store)?;
    IssuerKeyObject::try_from(row).map_err(store)
}
