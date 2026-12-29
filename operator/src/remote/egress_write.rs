//! The egress allowlist writes (S9b PR 4b;
//! `docs/proposals/operator-cli-remote.md`, "Commands", "HTTP" and "D3
//! gated writes"): `remote egress-allowlist create`, `enable` and
//! `disable`, each over one connection ([`write_egress`]): the instance
//! read, then the write, the connection's last ([`Session::write`], with
//! `Connection: close`). An entry is the instance's: no tenant.
//!
//! - A create: `POST /admin/v1/egress-allowlist`, its body the client's
//!   own, exactly `{"purpose":"<P>","exact_destination":"<D>",
//!   "status":"enabled"|"disabled"}`, `,"acknowledge_widening":true`
//!   before its `}` for `--acknowledge-widening`; the destination written
//!   as a JSON string with the service's escapes (`push_string`), every
//!   other character as is, at most [`MAX_BODY_BYTES`] in all
//!   ([`EgressBodyTooLarge`], exit 3, nothing sent). The destination rule
//!   is the service's (its 400 is the answer). Its answer: 201
//!   `{"result":"applied","object":<entry>}` or 202
//!   `{"result":"pending","operation":<operation>}` of kind
//!   [`EGRESS_CREATE_KIND`].
//! - An enable: `PATCH /admin/v1/egress-allowlist/{entry}` with exactly
//!   `{"status":"enabled","expected_revision":N}`, and
//!   `"acknowledge_widening":true` for the flag. Its answer: 200 applied or
//!   202 pending of kind [`EGRESS_ENABLE_KIND`].
//! - A disable: the same `PATCH` with exactly
//!   `{"status":"disabled","expected_revision":N}`, never gated and never
//!   acknowledged: its answer is 200 applied only.
//!
//! An applied `object` must be of the entry read's exact shape
//! ([`Object::is_egress_entry`]): a create's `purpose`,
//! `exact_destination` and `status` those sent, its `revision` 1 (its `id`
//! the server's); an enable's or a disable's `id` the `--entry`, its
//! `status` the one written, its `revision` the successor of
//! `--expected-revision` (from 1: [`ExpectedRevision::is_stored`]); an
//! enable's `purpose` and `exact_destination` are compared with nothing
//! (the client read nothing before). A pending `operation` must be of the
//! operation read's exact shape, the instance's (`tenant_id` `null`), of
//! the write's kind, its `outcome` `pending`, its own `revision` 1, its
//! `expected_revision` 0 for a create and `--expected-revision` for an
//! enable, its `plan` (a JSON object's text) exactly the service's five
//! members ([`EgressPlan`]): a create's `purpose`, `exact_destination`
//! and `status` those sent, an enable's `entry_id` the `--entry` (its
//! other members are the stored entry's, compared with nothing). Any other
//! 2xx, or one of another shape, is [`RemoteError::WriteFailed`] with
//! [`ReadFailure::Shape`]: exit 5. So is a complete answer with a 2xx
//! (success) status to a create whose destination the column cannot hold
//! ([`is_destination`]: empty, over 2048 bytes, or with an ASCII
//! whitespace or a control character), with the flag or without: the
//! service refuses it (400 `invalid_request`, 422
//! `widening_not_acknowledged` first without the flag), so no 2xx is its
//! answer. A response failed after its 2xx status line is not checked so:
//! it keeps the failure below, or its own. Else a response with a 2xx status
//! to a create or an enable sent without `--acknowledge-widening`, whole
//! or failed after its status line, is exit 5 of
//! [`ReadFailure::Unacknowledged`]: the service refuses every such write
//! (a disabled entry's create included) before it reads or writes an
//! entry. The 202 (pending) status to a disable, whole or failed after
//! it, is exit 5 of [`ReadFailure::NeverPending`]. No error holds
//! a byte of the body, of the answer or of the command line.

use std::fmt;

use super::{
    body::MAX_BODY_BYTES,
    client::{Deadline, ReadFailure, RemoteError, Session, Step},
    config::{EgressPurpose, ExpectedRevision, PathValue},
    decide::Remote,
    dry_run::{self, Expected, Preview},
    http::{Request, Seen},
    json::{self, Value},
    reads::{MAX_ID_BYTES, Object, is_destination, is_stored_id},
    source_write::{Written, classified, is_integer, stored_successor, text},
};
use crate::recovery::canonical::push_string;

/// The kind of the pending operation of an egress allowlist entry create.
pub const EGRESS_CREATE_KIND: &str = "egress_allowlist_entry_create";
/// The kind of the pending operation of an egress allowlist entry enable.
pub const EGRESS_ENABLE_KIND: &str = "egress_allowlist_entry_enable";

/// A create's body, built from its flags, is larger than
/// [`MAX_BODY_BYTES`], the route's bound: exit 3, nothing sent. The
/// message names the flag, never its value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EgressBodyTooLarge;

impl fmt::Display for EgressBodyTooLarge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "--exact-destination: the body built from the flags is larger than {MAX_BODY_BYTES} \
             bytes"
        )
    }
}

impl std::error::Error for EgressBodyTooLarge {}

/// One egress allowlist write, its body built. `Debug` prints the type's
/// name only.
pub struct EgressWrite {
    target: Target,
}

impl fmt::Debug for EgressWrite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EgressWrite(..)")
    }
}

/// What the write sends.
enum Target {
    /// A create, its body and the members it sent.
    Create {
        body: Vec<u8>,
        purpose: EgressPurpose,
        exact_destination: String,
        enabled: bool,
        acknowledge_widening: bool,
    },
    /// The enable (`enabled`) or the disable of `entry`.
    Status {
        entry: PathValue,
        enabled: bool,
        expected_revision: ExpectedRevision,
        acknowledge_widening: bool,
    },
}

/// The stored name of a status.
const fn status_name(enabled: bool) -> &'static str {
    if enabled { "enabled" } else { "disabled" }
}

impl EgressWrite {
    /// The create of an entry of `purpose` and `exact_destination`,
    /// `enabled` or disabled, `"acknowledge_widening":true` appended for
    /// `acknowledge_widening` (the module docs).
    ///
    /// # Errors
    ///
    /// [`EgressBodyTooLarge`]: nothing is sent.
    pub fn create(
        purpose: EgressPurpose,
        exact_destination: &str,
        enabled: bool,
        acknowledge_widening: bool,
    ) -> Result<Self, EgressBodyTooLarge> {
        let mut body = format!(
            "{{\"purpose\":\"{}\",\"exact_destination\":",
            purpose.as_str()
        );
        push_string(&mut body, exact_destination);
        body.push_str(&format!(",\"status\":\"{}\"", status_name(enabled)));
        if acknowledge_widening {
            body.push_str(",\"acknowledge_widening\":true");
        }
        body.push('}');
        if body.len() > MAX_BODY_BYTES {
            return Err(EgressBodyTooLarge);
        }
        Ok(Self {
            target: Target::Create {
                body: body.into_bytes(),
                purpose,
                exact_destination: exact_destination.to_owned(),
                enabled,
                acknowledge_widening,
            },
        })
    }

    /// The enable of the entry `entry`, acknowledged for
    /// `acknowledge_widening`. A stored entry is at a revision from 1
    /// ([`ExpectedRevision::is_stored`]): the command line refuses an
    /// `expected_revision` of 0 before any connection.
    #[must_use]
    pub const fn enable(
        entry: PathValue,
        expected_revision: ExpectedRevision,
        acknowledge_widening: bool,
    ) -> Self {
        Self {
            target: Target::Status {
                entry,
                enabled: true,
                expected_revision,
                acknowledge_widening,
            },
        }
    }

    /// The disable of the entry `entry`: never acknowledged. As for
    /// [`Self::enable`], the command line refuses an `expected_revision` of
    /// 0.
    #[must_use]
    pub const fn disable(entry: PathValue, expected_revision: ExpectedRevision) -> Self {
        Self {
            target: Target::Status {
                entry,
                enabled: false,
                expected_revision,
                acknowledge_widening: false,
            },
        }
    }

    /// Whether the write is a create or an enable sent without
    /// `--acknowledge-widening`, which the service refuses before it reads
    /// or writes an entry (422 `widening_not_acknowledged`).
    #[must_use]
    pub const fn is_unacknowledged(&self) -> bool {
        matches!(
            self.target,
            Target::Create {
                acknowledge_widening: false,
                ..
            } | Target::Status {
                enabled: true,
                acknowledge_widening: false,
                ..
            }
        )
    }

    /// The write's request.
    pub(crate) fn request(&self) -> Request {
        match &self.target {
            Target::Create { body, .. } => Request::egress_allowlist_create(body.clone()),
            Target::Status {
                entry,
                enabled,
                expected_revision,
                acknowledge_widening,
            } => Request::egress_allowlist_patch(
                entry,
                *enabled,
                *expected_revision,
                *acknowledge_widening,
            ),
        }
    }

    /// What the write's dry run must answer: the entry created or the
    /// `--entry` updated, or the operation a create or an enable (a disable
    /// is never gated) would leave pending.
    fn expected(&self) -> Expected<'_> {
        const KIND: &str = "egress_allowlist_entry";
        match &self.target {
            Target::Create { .. } => Expected::create(KIND).or_pending(EGRESS_CREATE_KIND, None, 0),
            Target::Status {
                entry,
                enabled: true,
                expected_revision,
                ..
            } => Expected::update(KIND, entry).or_pending(
                EGRESS_ENABLE_KIND,
                None,
                expected_revision.get(),
            ),
            Target::Status { entry, .. } => Expected::update(KIND, entry),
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
    /// docs): applied (the entry) or pending (the operation).
    ///
    /// # Errors
    ///
    /// [`RemoteError::WriteFailed`] with [`ReadFailure::Shape`] for any
    /// other status or shape, and for any complete 2xx answer to a create
    /// whose destination the column cannot hold (`is_destination`,
    /// `remote/reads.rs`): exit 5. Else any 2xx to a create or an enable
    /// sent without `--acknowledge-widening` is exit 5 of
    /// [`ReadFailure::Unacknowledged`], a 202 to a disable of
    /// [`ReadFailure::NeverPending`].
    pub fn answer(&self, status: u16, body: &[u8]) -> Result<Written, RemoteError> {
        let seen = Seen::of(status);
        if self.is_unheld() && matches!(seen, Seen::Success | Seen::Pending) {
            return Err(RemoteError::WriteFailed(ReadFailure::Shape));
        }
        if let Some(failure) = self.contradicted(seen) {
            return Err(RemoteError::WriteFailed(failure));
        }
        let applied_status = match self.target {
            Target::Create { .. } => 201,
            Target::Status { .. } => 200,
        };
        classified(
            (status, body),
            applied_status,
            |value| self.is_applied(value),
            |value| self.is_pending(value),
        )
    }

    /// Whether the write is a create whose destination the column cannot
    /// hold ([`is_destination`]), which the service refuses (400
    /// `invalid_request` with the flag, 422 `widening_not_acknowledged`
    /// first without it): no 2xx is its answer, so a complete 2xx answer is
    /// not of the route's shape. A response cut after its 2xx status line
    /// is not checked so: its failure is [`Self::failed`]'s.
    fn is_unheld(&self) -> bool {
        matches!(
            &self.target,
            Target::Create { exact_destination, .. } if !is_destination(exact_destination)
        )
    }

    /// The failure that a response of the status `seen` (whole, or what
    /// was received of it) shows: any 2xx (success) status to a create or
    /// an enable sent without `--acknowledge-widening`
    /// ([`Self::is_unacknowledged`]: `service/src/admin/egress.rs`, the
    /// gate's `widening_mode` before any entry is read),
    /// [`ReadFailure::Unacknowledged`]; the 202 (pending) to a disable,
    /// which the service applies at once and never queues (it takes no
    /// flag), [`ReadFailure::NeverPending`]; else none. A 201, 200 or 202
    /// to a write sent with the flag is the service's.
    const fn contradicted(&self, seen: Seen) -> Option<ReadFailure> {
        match (&self.target, seen) {
            (_, Seen::Success | Seen::Pending) if self.is_unacknowledged() => {
                Some(ReadFailure::Unacknowledged)
            }
            (Target::Status { enabled: false, .. }, Seen::Pending) => {
                Some(ReadFailure::NeverPending)
            }
            _ => None,
        }
    }

    /// The failure `error` of the write once sent, `seen` what its
    /// response had shown of its status ([`Session::write_seen`]): a status
    /// that contradicts the service ([`Self::contradicted`]) whatever failed
    /// after it is that failure, exit 5 as any; else `error`.
    fn failed(&self, error: RemoteError, seen: Seen) -> RemoteError {
        self.contradicted(seen)
            .map_or(error, RemoteError::WriteFailed)
    }

    /// Whether `value` is the entry the write applied: a create's new row
    /// at revision 1 of the members sent; an enable's or a disable's
    /// `--entry` of the status written at the successor of a stored
    /// `--expected-revision`.
    fn is_applied(&self, value: &Value) -> bool {
        if !Object::is_egress_entry(value) {
            return false;
        }
        match &self.target {
            Target::Create {
                purpose,
                exact_destination,
                enabled,
                ..
            } => {
                text(value, "purpose") == Some(purpose.as_str())
                    && text(value, "exact_destination") == Some(exact_destination.as_str())
                    && text(value, "status") == Some(status_name(*enabled))
                    && is_integer(value, "revision", 1)
            }
            Target::Status {
                entry,
                enabled,
                expected_revision,
                ..
            } => {
                text(value, "id") == Some(entry.as_str())
                    && text(value, "status") == Some(status_name(*enabled))
                    && stored_successor(*expected_revision)
                        .is_some_and(|revision| is_integer(value, "revision", revision))
            }
        }
    }

    /// Whether `value` is the pending operation of the write, as the
    /// service inserts it: the instance's, of the write's kind, `outcome`
    /// `pending`, its own `revision` 1, its `expected_revision` 0 for a
    /// create and the stored `--expected-revision` for an enable, its
    /// `plan` the service's five members ([`EgressPlan::parse`]) of the
    /// members sent (a create) or of `entry_id` `--entry` (an enable). A
    /// disable is never gated.
    fn is_pending(&self, value: &Value) -> bool {
        let expected = match &self.target {
            Target::Create { .. } => (EGRESS_CREATE_KIND, 0),
            Target::Status {
                enabled: true,
                expected_revision,
                ..
            } if expected_revision.is_stored() => (EGRESS_ENABLE_KIND, expected_revision.get()),
            Target::Status { .. } => return false,
        };
        Object::is_operation(value, None)
            && text(value, "kind") == Some(expected.0)
            && text(value, "outcome") == Some("pending")
            && is_integer(value, "revision", 1)
            && is_integer(value, "expected_revision", expected.1)
            && text(value, "plan")
                .and_then(EgressPlan::parse)
                .is_some_and(|plan| self.is_planned(&plan))
    }

    /// Whether `plan` is the write's: a create's `purpose`,
    /// `exact_destination` and `status` those sent; an enable's `entry_id`
    /// the `--entry`.
    fn is_planned(&self, plan: &EgressPlan) -> bool {
        match &self.target {
            Target::Create {
                purpose,
                exact_destination,
                enabled,
                ..
            } => {
                plan.purpose == purpose.as_str()
                    && plan.exact_destination == *exact_destination
                    && plan.status == status_name(*enabled)
            }
            Target::Status { entry, .. } => plan.entry_id == entry.as_str(),
        }
    }
}

/// The plan of an egress operation, either kind
/// (`service/src/operation/egress_plan.rs`, `EgressEntryPlan`).
pub(super) struct EgressPlan {
    entry_id: String,
    purpose: String,
    exact_destination: String,
    status: String,
}

impl EgressPlan {
    /// The plan of the text `plan` when it is exactly the service's five
    /// members in their canonical order: `entry_id` (a string of 1 to
    /// [`MAX_ID_BYTES`] bytes with no NUL, [`is_stored_id`], as an entry's
    /// `id`),
    /// `exact_destination` (a string the column can hold,
    /// [`is_destination`], as an entry's),
    /// `purpose` (a stored name), `requester_credential_id` (a stored ID,
    /// the same, the requester's admin credential ID,
    /// compared with nothing) and `status`
    /// (`enabled` or `disabled`); else `None`.
    pub(super) fn parse(plan: &str) -> Option<Self> {
        let Some(Value::Object(members)) = json::parse(plan.as_bytes()) else {
            return None;
        };
        let [
            (entry, Value::String(entry_id)),
            (destination, Value::String(exact_destination)),
            (named, Value::String(purpose)),
            (requester, Value::String(credential)),
            (stated, Value::String(status)),
        ] = <[_; 5]>::try_from(members).ok()?
        else {
            return None;
        };
        let is_id = |id: &str| is_stored_id(id, MAX_ID_BYTES);
        (entry == "entry_id"
            && is_id(&entry_id)
            && destination == "exact_destination"
            && is_destination(&exact_destination)
            && named == "purpose"
            && EgressPurpose::parse(&purpose).is_some()
            && requester == "requester_credential_id"
            && is_id(&credential)
            && stated == "status"
            && matches!(status.as_str(), "enabled" | "disabled"))
        .then_some(Self {
            entry_id,
            purpose,
            exact_destination,
            status,
        })
    }

    /// Whether the entry `object` (of the entry's shape) is the plan's:
    /// its `id` the plan's `entry_id`, its `purpose` and
    /// `exact_destination` the plan's (immutable, and an enable's plan holds
    /// the stored ones), and for a create (`created`) its `status` the
    /// plan's. An approve's object ([`super::decide`]).
    pub(super) fn is_entry(&self, object: &Value, created: bool) -> bool {
        text(object, "id") == Some(self.entry_id.as_str())
            && text(object, "purpose") == Some(self.purpose.as_str())
            && text(object, "exact_destination") == Some(self.exact_destination.as_str())
            && (!created || text(object, "status") == Some(self.status.as_str()))
    }
}

/// Sends `write` at `remote` over one connection: the instance read, then
/// the write with `Connection: close`. `progress` is told each step as it
/// starts. The checked answer ([`EgressWrite::answer`]).
///
/// # Errors
///
/// [`RemoteError`]: a refusal (exit 1), a write's unknown outcome
/// ([`RemoteError::is_unknown`], exit 5), else exit 6: nothing was changed.
pub fn write_egress(
    remote: &Remote<'_>,
    write: &EgressWrite,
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
