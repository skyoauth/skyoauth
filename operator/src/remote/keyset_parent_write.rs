//! The trust keyset writes (`docs/proposals/operator-cli-remote.md`,
//! "Commands", "HTTP" and "D3 gated writes"; identity-registry IR-052,
//! "Keyset parent writes"): `remote keysets create` and `update`, each over
//! one connection ([`write_keyset_parent`]): the instance read, then the
//! write, the connection's last ([`Session::write`], with
//! `Connection: close`). A keyset, the parent of its versions, is a
//! tenant's, named in its path with the tenant. Every body is the client's
//! own, built from its flags:
//!
//! - A create: `POST /admin/v1/tenants/{tenant}/keysets` with exactly
//!   `{"name":"<N>","status":"enabled"|"disabled"}`,
//!   `,"acknowledge_widening":true` before its `}` for
//!   `--acknowledge-widening`. The ID is the service's: no flag sends it.
//!   Its answer: 201 `{"result":"applied","object":<keyset>}` or 202
//!   `{"result":"pending","operation":<operation>}` of kind
//!   [`KEYSET_PARENT_CREATE_KIND`].
//! - An update: `PATCH /admin/v1/tenants/{tenant}/keysets/{keyset}` with
//!   exactly `{"name":"<N>","status":...,"expected_revision":N}`, and
//!   `"acknowledge_widening":true` for the flag: the service's full replace
//!   (both members required; it has no short disable of a keyset). Its
//!   answer: 200 applied or, for a re-enable (the stored keyset disabled,
//!   the status sent `enabled`), 202 pending of kind
//!   [`KEYSET_PARENT_ENABLE_KIND`].
//!
//! The name is written as a JSON string with the service's escapes
//! (`push_string`), every other character as is, the body at most
//! [`MAX_BODY_BYTES`] in all ([`KeysetBodyTooLarge`], exit 3, nothing
//! sent). A name the column stores ([`KeysetName`], at most
//! [`MAX_KEYSET_NAME_BYTES`](super::config::MAX_KEYSET_NAME_BYTES) bytes,
//! none of them a control character, so each escaped to at most two)
//! always leaves the widest body (an acknowledged update at revision
//! 2^63 - 1) within the bound, and no other name is ever stored. So no
//! name the service can store is refused here.
//!
//! The gate is the service's (`service/src/trust/keyset_parent.rs`, "The
//! gate"): every create widens, enabled or disabled, and is refused without
//! `acknowledge_widening` (422 `widening_not_acknowledged`); an update is
//! classified on the stored row, which the client does not read: a
//! re-enable widens and is refused without the flag, every other update (a
//! new name, a disable, an enabled keyset written unchanged) applies at
//! once and does not read the flag. So a 200 to an update sent without the
//! flag is the service's, whatever status it sends.
//!
//! An applied `object` must be of the keyset read's exact shape
//! ([`Object::is_keyset`]), its `tenant_id` the `--tenant`, its `name` and
//! `status` those sent, its `revision` the one the service writes: 1 for a
//! create (its `id` the server's), the successor of `--expected-revision`
//! (from 1: [`ExpectedRevision::is_stored`]) for an update, whose `id` is
//! the `--keyset`. A pending `operation` must be of the operation read's
//! exact shape, its `tenant_id` the `--tenant`, of the write's kind, its
//! `outcome` `pending`, its own `revision` 1, its `expected_revision` 0 for
//! a create and `--expected-revision` for a re-enable, its `plan` (a JSON
//! object's text) exactly the service's four members of its kind
//! ([`KeysetParentPlan`]): a create's `name` and `status` those sent (its
//! `keyset_id` the server's), a re-enable's `keyset_id` the `--keyset` and
//! its `name` the one sent (its `prior_name`, the stored name, is compared
//! with nothing). Any other 2xx, or one of another shape, is
//! [`RemoteError::WriteFailed`] with [`ReadFailure::Shape`]: exit 5, the
//! write may have been applied.
//!
//! A status the service never answers to the write, whole or failed after
//! it, contradicts it: exit 5 of [`ReadFailure::Unacknowledged`] for any
//! 2xx (success) status to a create sent without `--acknowledge-widening`;
//! else of [`ReadFailure::UnacceptedBody`] for any 2xx to a create or an
//! update whose name the column never stores (not a [`KeysetName`]: empty,
//! over 2048 bytes, or with a space or a control character, a NUL among
//! them, which the service also refuses in any string of a body; the name
//! is sent all the same, [`KeysetParentWrite::sends_unaccepted_body`], the
//! service's refusal the caller's answer); else of
//! [`ReadFailure::UnacknowledgedPending`] for the 202 (pending) to an
//! update sent with the status `enabled` and without the flag (the service
//! queues only an acknowledged re-enable), and of
//! [`ReadFailure::NeverPending`] for the 202 to an update sent with the
//! status `disabled` (never gated: the service applies it at once). The
//! command line refuses a name the column never stores before any
//! connection (exit 2). A name is unique among a tenant's keysets
//! (`UNIQUE (tenant_id, name)`), but an update can change it, so a create
//! repeated after its keyset was given another name makes a second keyset.
//! No error holds a byte of the body, of the answer or of the command
//! line.

use std::fmt;

use super::{
    body::MAX_BODY_BYTES,
    client::{Deadline, ReadFailure, RemoteError, Session, Step},
    config::{ExpectedRevision, KeysetName, PathValue},
    decide::Remote,
    dry_run::{self, Expected, Preview},
    http::{Request, Seen},
    json::{self, Value},
    reads::{MAX_ID_BYTES, Object, is_stored_id},
    source_write::{Written, classified, is_integer, stored_successor, text},
};
use crate::recovery::canonical::push_string;

/// The kind of the pending operation of a trust keyset create.
pub const KEYSET_PARENT_CREATE_KIND: &str = "trust_keyset_create";
/// The kind of the pending operation of a trust keyset re-enable.
pub const KEYSET_PARENT_ENABLE_KIND: &str = "trust_keyset_enable";

/// Which trust keyset write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeysetParentVerb {
    /// `remote keysets create`.
    Create,
    /// `remote keysets update`.
    Update,
}

/// A create's or an update's `--name` whose body is larger than the
/// route's bound, [`MAX_BODY_BYTES`]: exit 3, nothing sent. Only a name the
/// column never stores can be refused so (the module docs). The message
/// names the flag, never its value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeysetBodyTooLarge;

impl fmt::Display for KeysetBodyTooLarge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "--name: the body built from the flags is larger than {MAX_BODY_BYTES} bytes"
        )
    }
}

impl std::error::Error for KeysetBodyTooLarge {}

/// One trust keyset write of `tenant`, its body built. `Debug` prints the
/// type's name only.
pub struct KeysetParentWrite {
    tenant: PathValue,
    /// The keyset of an update; `None` for a create.
    keyset: Option<(PathValue, ExpectedRevision)>,
    body: Vec<u8>,
    sent: Sent,
    acknowledge_widening: bool,
}

impl fmt::Debug for KeysetParentWrite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeysetParentWrite(..)")
    }
}

/// The members a write sends.
struct Sent {
    name: String,
    enabled: bool,
}

impl Sent {
    /// The stored name of the status sent.
    const fn status(&self) -> &'static str {
        if self.enabled { "enabled" } else { "disabled" }
    }
}

impl KeysetParentWrite {
    /// The create of a trust keyset of `tenant` named `name`, `enabled` or
    /// disabled, `"acknowledge_widening":true` appended for
    /// `acknowledge_widening`.
    ///
    /// # Errors
    ///
    /// [`KeysetBodyTooLarge`]: nothing is sent.
    pub fn create(
        tenant: PathValue,
        name: &str,
        enabled: bool,
        acknowledge_widening: bool,
    ) -> Result<Self, KeysetBodyTooLarge> {
        Self::new(tenant, None, name, enabled, acknowledge_widening)
    }

    /// The full replace of the trust keyset `keyset` of `tenant`: its name
    /// `name`, `enabled` or disabled, acknowledged for
    /// `acknowledge_widening`. A stored keyset is at a revision from 1
    /// ([`ExpectedRevision::is_stored`]): the command line refuses an
    /// `expected_revision` of 0 before any connection.
    ///
    /// # Errors
    ///
    /// [`KeysetBodyTooLarge`]: nothing is sent.
    pub fn update(
        tenant: PathValue,
        keyset: PathValue,
        name: &str,
        enabled: bool,
        expected_revision: ExpectedRevision,
        acknowledge_widening: bool,
    ) -> Result<Self, KeysetBodyTooLarge> {
        let keyset = Some((keyset, expected_revision));
        Self::new(tenant, keyset, name, enabled, acknowledge_widening)
    }

    /// The write of `name` and `enabled` to `keyset` (a create without
    /// one): its body exactly `{"name":"<N>","status":"<S>"}`, with
    /// `,"expected_revision":N` for an update and then
    /// `,"acknowledge_widening":true` for `acknowledge_widening` before its
    /// `}`; at most the route's bound.
    fn new(
        tenant: PathValue,
        keyset: Option<(PathValue, ExpectedRevision)>,
        name: &str,
        enabled: bool,
        acknowledge_widening: bool,
    ) -> Result<Self, KeysetBodyTooLarge> {
        let sent = Sent {
            name: name.to_owned(),
            enabled,
        };
        let mut body = String::from("{\"name\":");
        push_string(&mut body, name);
        body.push_str(&format!(",\"status\":\"{}\"", sent.status()));
        if let Some((_, expected_revision)) = &keyset {
            body.push_str(&format!(
                ",\"expected_revision\":{}",
                expected_revision.get()
            ));
        }
        if acknowledge_widening {
            body.push_str(",\"acknowledge_widening\":true");
        }
        body.push('}');
        if body.len() > MAX_BODY_BYTES {
            return Err(KeysetBodyTooLarge);
        }
        Ok(Self {
            tenant,
            keyset,
            body: body.into_bytes(),
            sent,
            acknowledge_widening,
        })
    }

    /// Which write.
    #[must_use]
    pub const fn verb(&self) -> KeysetParentVerb {
        if self.keyset.is_some() {
            KeysetParentVerb::Update
        } else {
            KeysetParentVerb::Create
        }
    }

    /// Whether the write is a create sent without `--acknowledge-widening`,
    /// which the service refuses before it writes anything (422
    /// `widening_not_acknowledged`). An update sent without the flag may be
    /// applied (the module docs): it is not one.
    #[must_use]
    pub const fn is_unacknowledged(&self) -> bool {
        self.keyset.is_none() && !self.acknowledge_widening
    }

    /// Whether the write sends a name the column never stores (the module
    /// docs). It is sent all the same; its unknown outcome is reconciled by
    /// checking the name, not by the reads of a write the service may have
    /// applied.
    #[must_use]
    pub fn sends_unaccepted_body(&self) -> bool {
        KeysetName::parse(&self.sent.name).is_err()
    }

    /// The write's request.
    pub(crate) fn request(&self) -> Request {
        let body = self.body.clone();
        match &self.keyset {
            None => Request::keyset_create(&self.tenant, body),
            Some((keyset, _)) => Request::keyset_update(&self.tenant, keyset, body),
        }
    }

    /// What the write's dry run must answer: the keyset created or the
    /// `--keyset` updated, or the operation a create or an update to
    /// `enabled` (the one that may enable it) would leave pending.
    fn expected(&self) -> Expected<'_> {
        let tenant = Some(&self.tenant);
        match &self.keyset {
            None => {
                Expected::create("trust_keyset").or_pending(KEYSET_PARENT_CREATE_KIND, tenant, 0)
            }
            Some((keyset, expected_revision)) => {
                let update = Expected::update("trust_keyset", keyset);
                if self.sent.enabled {
                    update.or_pending(KEYSET_PARENT_ENABLE_KIND, tenant, expected_revision.get())
                } else {
                    update
                }
            }
        }
    }

    /// The write's dry run at `remote` (public-api API-164): its request
    /// at the dry-run path, its answer checked against what the write would
    /// do (the `dry_run` module). Nothing is changed.
    ///
    /// # Errors
    ///
    /// [`RemoteError`]: a refusal (exit 1), an answer that is not a dry
    /// run's ([`ReadFailure::NotDryRun`], exit 5), else exit 6.
    pub fn dry_run(
        &self,
        remote: &Remote<'_>,
        progress: &mut dyn FnMut(Step),
    ) -> Result<Preview, RemoteError> {
        dry_run::run(remote, self.request(), &self.expected(), progress)
    }

    /// The write's answer of `status` with `body`, checked (the module
    /// docs): applied (the keyset) or pending (the operation).
    ///
    /// # Errors
    ///
    /// [`RemoteError::WriteFailed`] with [`ReadFailure::Shape`] for any
    /// other status or shape: exit 5. Any 2xx to a write the service
    /// refuses before it writes anything is exit 5 too, of that refusal's
    /// failure: [`ReadFailure::Unacknowledged`] for a create sent without
    /// `--acknowledge-widening`, else [`ReadFailure::UnacceptedBody`] for a
    /// name the column never stores; and a 202 to an update is exit 5 of
    /// [`ReadFailure::UnacknowledgedPending`] when it sends `enabled`
    /// without the flag, of [`ReadFailure::NeverPending`] when it sends
    /// `disabled`.
    pub fn answer(&self, status: u16, body: &[u8]) -> Result<Written, RemoteError> {
        if let Some(failure) = self.contradicted(Seen::of(status)) {
            return Err(RemoteError::WriteFailed(failure));
        }
        let applied_status = if self.keyset.is_some() { 200 } else { 201 };
        classified(
            (status, body),
            applied_status,
            |value| self.is_applied(value),
            |value| self.is_pending(value),
        )
    }

    /// Why the service refuses this write before it writes anything, if
    /// it does, so that a 2xx (success) status to it contradicts the
    /// service: [`ReadFailure::Unacknowledged`] for a create sent without
    /// `--acknowledge-widening` ([`Self::is_unacknowledged`]), else
    /// [`ReadFailure::UnacceptedBody`] for a name the column never stores
    /// ([`Self::sends_unaccepted_body`]: the service checks every `0004`
    /// check of the name before it queues an operation, and an applied
    /// write's statement refuses it).
    fn refused(&self) -> Option<ReadFailure> {
        if self.is_unacknowledged() {
            Some(ReadFailure::Unacknowledged)
        } else if self.sends_unaccepted_body() {
            Some(ReadFailure::UnacceptedBody)
        } else {
            None
        }
    }

    /// The failure that a response of the status `seen` (whole, or what
    /// was received of it) shows: for a write the service refuses
    /// ([`Self::refused`]), any 2xx (success) status, that refusal's; for an
    /// update, the 202 (pending), which the service answers only to an
    /// acknowledged re-enable (`submit_update_keyset`,
    /// `service/src/trust/keyset_parent.rs`):
    /// [`ReadFailure::UnacknowledgedPending`] when it sends `enabled`
    /// without the flag, [`ReadFailure::NeverPending`] when it sends
    /// `disabled` (with the flag or without: the service does not read it);
    /// else none. A 200, or a status cut off before its digits tell it is
    /// 202 (`HTTP/1.1 20`), may be the service's to such an update.
    fn contradicted(&self, seen: Seen) -> Option<ReadFailure> {
        match (self.refused(), seen) {
            (Some(failure), Seen::Success | Seen::Pending) => Some(failure),
            (None, Seen::Pending) if self.keyset.is_some() => {
                if !self.sent.enabled {
                    Some(ReadFailure::NeverPending)
                } else if !self.acknowledge_widening {
                    Some(ReadFailure::UnacknowledgedPending)
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    /// The failure `error` of the write once sent, `seen` what its
    /// response had shown of its status ([`Session::write_seen`]): a status
    /// that contradicts the service ([`Self::contradicted`]) whatever failed
    /// after it (a 204, a cut-off, a body over the cap) is that failure,
    /// exit 5 as any; else `error`.
    fn failed(&self, error: RemoteError, seen: Seen) -> RemoteError {
        self.contradicted(seen)
            .map_or(error, RemoteError::WriteFailed)
    }

    /// Whether `value` is the keyset the write applied, of the `--tenant`,
    /// its `name` and `status` those sent, at the revision the service
    /// writes: 1 for a create (a new row; its `id` is the server's), one
    /// more than a stored `--expected-revision` for an update, whose `id` is
    /// the `--keyset`.
    fn is_applied(&self, value: &Value) -> bool {
        let (keyset, revision) = match &self.keyset {
            None => (None, Some(1)),
            Some((keyset, expected_revision)) => {
                (Some(keyset), stored_successor(*expected_revision))
            }
        };
        Object::is_keyset(value, &self.tenant)
            && text(value, "name") == Some(self.sent.name.as_str())
            && text(value, "status") == Some(self.sent.status())
            && keyset.is_none_or(|keyset| text(value, "id") == Some(keyset.as_str()))
            && revision.is_some_and(|revision| is_integer(value, "revision", revision))
    }

    /// Whether `value` is the pending operation of the write, as the
    /// service inserts it: of the `--tenant`, of the write's kind, `outcome`
    /// `pending`, its own `revision` 1, its `expected_revision` 0 for a
    /// create (no target revision) and `--expected-revision` for a
    /// re-enable (a stored keyset's, from 1:
    /// [`ExpectedRevision::is_stored`]), its `plan` exactly the service's
    /// members of its kind ([`KeysetParentPlan::parse`]), of the name sent,
    /// a create's of the status sent, a re-enable's of `keyset_id`
    /// `--keyset`. Only an acknowledged create, and an acknowledged update
    /// that sends `enabled`, can be pending.
    fn is_pending(&self, value: &Value) -> bool {
        if !self.acknowledge_widening {
            return false;
        }
        let (kind, expected_revision) = match &self.keyset {
            None => (KEYSET_PARENT_CREATE_KIND, 0),
            Some((_, expected_revision)) if self.sent.enabled && expected_revision.is_stored() => {
                (KEYSET_PARENT_ENABLE_KIND, expected_revision.get())
            }
            Some(_) => return false,
        };
        Object::is_operation(value, Some(&self.tenant))
            && text(value, "kind") == Some(kind)
            && text(value, "outcome") == Some("pending")
            && is_integer(value, "revision", 1)
            && is_integer(value, "expected_revision", expected_revision)
            && text(value, "plan")
                .and_then(|plan| KeysetParentPlan::parse(plan, kind))
                .is_some_and(|plan| {
                    plan.name == self.sent.name
                        && match &self.keyset {
                            None => plan.status.as_deref() == Some(self.sent.status()),
                            Some((keyset, _)) => plan.keyset_id == keyset.as_str(),
                        }
                })
    }
}

/// The plan of a trust keyset operation, either kind
/// (`service/src/operation/keyset_plan.rs`, `CreateKeysetPlan` and
/// `EnableKeysetPlan`).
pub(super) struct KeysetParentPlan {
    keyset_id: String,
    name: String,
    /// A create's `status`; `None` for a re-enable, `enabled` by its kind.
    status: Option<String>,
}

impl KeysetParentPlan {
    /// The plan of the text `plan` of an operation of `kind` when it is
    /// exactly the service's four members of that kind in their canonical
    /// order, each a string: a create's `keyset_id` (a stored ID,
    /// [`is_stored_id`], at most [`MAX_ID_BYTES`]), `name` (one the column
    /// stores, [`KeysetName`]: the service checks it before it queues the
    /// operation), `requester_credential_id` (a stored ID, the requester's
    /// admin credential ID, compared with nothing) and `status` (`enabled`
    /// or `disabled`); a re-enable's `keyset_id`, `name`, `prior_name` (the
    /// stored name, one the column stores, compared with nothing) and
    /// `requester_credential_id`. Else `None`, as for any other kind.
    pub(super) fn parse(plan: &str, kind: &str) -> Option<Self> {
        let Some(Value::Object(members)) = json::parse(plan.as_bytes()) else {
            return None;
        };
        let [
            (keyset, Value::String(keyset_id)),
            (named, Value::String(name)),
            (third, Value::String(third_value)),
            (fourth, Value::String(fourth_value)),
        ] = <[_; 4]>::try_from(members).ok()?
        else {
            return None;
        };
        let is_id = |id: &str| is_stored_id(id, MAX_ID_BYTES);
        let is_name = |name: &str| KeysetName::parse(name).is_ok();
        let common =
            keyset == "keyset_id" && is_id(&keyset_id) && named == "name" && is_name(&name);
        let status = match kind {
            KEYSET_PARENT_CREATE_KIND => (third == "requester_credential_id"
                && is_id(&third_value)
                && fourth == "status"
                && matches!(fourth_value.as_str(), "enabled" | "disabled"))
            .then_some(Some(fourth_value)),
            KEYSET_PARENT_ENABLE_KIND => (third == "prior_name"
                && is_name(&third_value)
                && fourth == "requester_credential_id"
                && is_id(&fourth_value))
            .then_some(None),
            _ => None,
        }?;
        common.then_some(Self {
            keyset_id,
            name,
            status,
        })
    }

    /// Whether the keyset `object` (of the keyset's shape) is the plan's:
    /// its `id` the plan's `keyset_id`, its `name` the plan's, and a
    /// create's `status` the plan's (a re-enable's is `enabled`, which the
    /// caller checks with the revision). An approve's object
    /// ([`super::decide`]).
    pub(super) fn is_keyset(&self, object: &Value) -> bool {
        text(object, "id") == Some(self.keyset_id.as_str())
            && text(object, "name") == Some(self.name.as_str())
            && self
                .status
                .as_deref()
                .is_none_or(|status| text(object, "status") == Some(status))
    }
}

/// Sends `write` at `remote` over one connection: the instance read, then
/// the write with `Connection: close`. `progress` is told each step as it
/// starts. The checked answer ([`KeysetParentWrite::answer`]).
///
/// # Errors
///
/// [`RemoteError`]: a refusal (exit 1), a write's unknown outcome
/// ([`RemoteError::is_unknown`], exit 5), else exit 6: nothing was changed.
pub fn write_keyset_parent(
    remote: &Remote<'_>,
    write: &KeysetParentWrite,
    progress: &mut dyn FnMut(Step),
) -> Result<Written, RemoteError> {
    let deadline = Deadline::new(remote.waits);
    let mut session = Session::connect_within(
        remote.tls,
        remote.endpoint,
        remote.server_name,
        deadline,
        progress,
    )?;
    // A refusal or another instance is exit 1; every other failure of this
    // read is exit 6: the write is not sent.
    session.read_instance(remote.instance_id, false, progress)?;
    let (status, answer) = session
        .write_seen(&write.request(), progress)
        .map_err(|(error, seen)| write.failed(error, seen))?;
    write.answer(status, answer.as_bytes())
}

#[cfg(test)]
mod tests;
