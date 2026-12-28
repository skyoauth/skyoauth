//! The action writes (S10b-3; `docs/proposals/workload-admin-routes.md`,
//! "S10b", and `docs/proposals/operator-cli-remote.md`, "Commands" and
//! "HTTP"): `remote actions create` and `update`, each over one connection
//! ([`write_action`]): the instance read, then the write, the connection's
//! last ([`Session::write`], with `Connection: close`). An action is a
//! resource server's, named in its path; its `action_name` is a member of a
//! create's body, and immutable.
//!
//! - A create: `POST /admin/v1/resource-servers/{rs}/actions`, its body the
//!   `--body` file as [`super::body`] checks it, sent as given.
//! - An update: `PATCH .../actions/{action}`, its body the file with
//!   `"expected_revision":N` appended: always the full replacement of the
//!   eight mutable members. The service has no short disable of an action
//!   (`service/src/admin_http/actions.rs`: `disable_resource_action` is
//!   served by no route), so there is no `disable` command: a disable is an
//!   update whose body's `status` is `disabled`, its other members as they
//!   are to stay.
//!
//! Neither is gated (`service/src/admin_http/actions.rs`: an action write
//! is in D3's open group), so no write takes `--acknowledge-widening` and
//! its answer is `{"result":"applied","object":<action>}` only: 201 for a
//! create, 200 for an update. The `object` must be of the action read's
//! exact shape, its `resource_server_id` the `--resource-server`
//! ([`Object::is_action`]), its `id` the `--action` (an update), its
//! `revision` the one the service writes: 1 for a create,
//! `--expected-revision` plus one for an update (from 1:
//! [`ExpectedRevision::is_stored`]), and its `action_name` (a create's) and
//! `status` each the body's, its `required_scopes`, `accepted_profiles` and
//! `required_resource_dimensions` the body's lists, element for element,
//! in order and with their duplicates, and its `live_check_required`,
//! `stream_capable`, `max_stream_duration_seconds` and
//! `max_session_lease_seconds` the body's ([`ActionCopied`]: the service
//! copies them and stores each list as given). Any other 2xx, or one of another shape, is
//! [`RemoteError::WriteFailed`] with [`ReadFailure::Shape`]: exit 5, the
//! write may have been applied. A create or update whose body the service
//! refuses ([`ActionBody::Unaccepted`]: a member it requires left out or in
//! another form, or one it does not take, `{"status":"disabled"}` alone
//! included, or a value its table refuses, such as a scope with a space)
//! is still sent, the service's refusal the caller's answer; any 2xx
//! (success) status to it, whole or failed after it, is exit 5 of
//! [`ReadFailure::UnacceptedBody`]. The 202 (pending) status to any other,
//! whole or failed after it, is exit 5 of [`ReadFailure::NeverPending`]:
//! the service applies each write at once and never queues one. No error
//! holds a byte of the body, of the answer or of the command line.

use std::fmt;

use super::{
    body::{ActionBody, ActionCopied, BodyError, action_create_body, action_update_body},
    client::{Deadline, ReadFailure, RemoteError, Session, Step},
    config::{ExpectedRevision, PathValue},
    decide::Remote,
    dry_run::{self, Expected, Preview},
    http::{Request, Seen},
    json::Value,
    reads::Object,
    resource_server_write::holds_list,
    source_write::{Written, classified, is_integer, stored_successor, text},
};

/// Which action write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ActionVerb {
    /// `remote actions create`.
    Create,
    /// `remote actions update`.
    Update,
}

/// One action write, its body built and checked. `Debug` prints the type's
/// name only.
pub struct ActionWrite {
    /// The resource server the action is of (`--resource-server`).
    server: PathValue,
    /// The action updated (`--action`), none for a create.
    action: Option<PathValue>,
    /// The revision the service writes: 1 for a create, the successor of a
    /// stored `--expected-revision` for an update (none for 0, which no
    /// stored action has).
    revision: Option<i64>,
    /// The body sent (an update's with its revision appended).
    body: Vec<u8>,
    /// What the service reads of the body.
    read: ActionBody,
}

impl fmt::Debug for ActionWrite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ActionWrite(..)")
    }
}

impl ActionWrite {
    /// The create of an action of the resource server `server` from the
    /// `--body` file `file`.
    ///
    /// # Errors
    ///
    /// [`BodyError`]: nothing is sent.
    pub fn create(server: PathValue, file: &[u8]) -> Result<Self, BodyError> {
        let (body, read) = action_create_body(file)?;
        Ok(Self {
            server,
            action: None,
            revision: Some(1),
            body,
            read,
        })
    }

    /// The update of the action `action` of the resource server `server`
    /// from the `--body` file `file`, `"expected_revision":N` appended. A
    /// stored action is at a revision from 1
    /// ([`ExpectedRevision::is_stored`]): the command line refuses an
    /// `expected_revision` of 0 before any connection.
    ///
    /// # Errors
    ///
    /// [`BodyError`]: nothing is sent.
    pub fn update(
        server: PathValue,
        action: PathValue,
        file: &[u8],
        expected_revision: ExpectedRevision,
    ) -> Result<Self, BodyError> {
        let (body, read) = action_update_body(file, expected_revision)?;
        Ok(Self {
            server,
            action: Some(action),
            revision: stored_successor(expected_revision),
            body,
            read,
        })
    }

    /// Which write.
    #[must_use]
    pub const fn verb(&self) -> ActionVerb {
        if self.action.is_some() {
            ActionVerb::Update
        } else {
            ActionVerb::Create
        }
    }

    /// Whether the write's body is one the service never applies as sent
    /// (`ActionBody::Unaccepted`: a member it requires missing, one in a
    /// form it refuses, one it does not take, or a value its table
    /// refuses). It is sent all
    /// the same; its unknown outcome is reconciled by checking the body, not
    /// by the reads of a write the service may have applied.
    #[must_use]
    pub const fn sends_unaccepted_body(&self) -> bool {
        self.refused().is_some()
    }

    /// The write's request.
    pub(crate) fn request(&self) -> Request {
        match &self.action {
            None => Request::action_create(&self.server, self.body.clone()),
            Some(action) => Request::action_update(&self.server, action, self.body.clone()),
        }
    }

    /// What the write's dry run must answer: the action created, or the
    /// `--action` updated; never pending.
    fn expected(&self) -> Expected<'_> {
        match &self.action {
            None => Expected::create("resource_action"),
            Some(action) => Expected::update("resource_action", action),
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
    /// docs): the applied action.
    ///
    /// # Errors
    ///
    /// [`RemoteError::WriteFailed`] with [`ReadFailure::Shape`] for any
    /// other status or shape: exit 5; with [`ReadFailure::UnacceptedBody`]
    /// for any 2xx to a body the service refuses (`Self::refused`); with
    /// [`ReadFailure::NeverPending`] for a 202 to any other.
    pub fn answer(&self, status: u16, body: &[u8]) -> Result<Written, RemoteError> {
        if let Some(failure) = self.contradicted(Seen::of(status)) {
            return Err(RemoteError::WriteFailed(failure));
        }
        let applied_status = if self.action.is_some() { 200 } else { 201 };
        classified(
            (status, body),
            applied_status,
            |value| self.is_applied(value),
            |_| false,
        )
    }

    /// Whether `value` is the action the write applied, of the
    /// `--resource-server`, at the revision the service writes: 1 for a
    /// create (a new row), one more than a stored `--expected-revision` for
    /// an update, the `--action` for an update; and holding what the body
    /// sent that the service copies ([`ActionCopied`]).
    fn is_applied(&self, value: &Value) -> bool {
        let ActionBody::Copied(copied) = &self.read else {
            return false;
        };
        Object::is_action(value, &self.server)
            && holds(value, copied)
            && (self.action.as_ref())
                .is_none_or(|action| text(value, "id") == Some(action.as_str()))
            && self
                .revision
                .is_some_and(|revision| is_integer(value, "revision", revision))
    }

    /// The failure the service's answer to this write cannot avoid, if it
    /// is a 2xx: [`ReadFailure::UnacceptedBody`] for a body the service
    /// never applies as sent ([`ActionBody::Unaccepted`]); else none.
    const fn refused(&self) -> Option<ReadFailure> {
        match self.read {
            ActionBody::Unaccepted => Some(ReadFailure::UnacceptedBody),
            ActionBody::Copied(_) => None,
        }
    }

    /// The failure that a response of the status `seen` (whole, or what
    /// was received of it) shows: for a write the service refuses
    /// ([`Self::refused`]), any 2xx (success) status, that refusal's; else
    /// the 202 (pending), which the service never answers to an action
    /// write (`create` and `update` in `service/src/admin_http/actions.rs`:
    /// `Written::Created` and `Written::Updated` only),
    /// [`ReadFailure::NeverPending`]; else none.
    const fn contradicted(&self, seen: Seen) -> Option<ReadFailure> {
        match (self.refused(), seen) {
            (Some(failure), Seen::Success | Seen::Pending) => Some(failure),
            (None, Seen::Pending) => Some(ReadFailure::NeverPending),
            _ => None,
        }
    }

    /// The failure `error` of the write once sent, `seen` what its
    /// response had shown of its status ([`Session::write_seen`]): a status
    /// [`Self::contradicted`] refuses, whatever failed after it, is that
    /// failure, exit 5 as any; else `error`.
    fn failed(&self, error: RemoteError, seen: Seen) -> RemoteError {
        self.contradicted(seen)
            .map_or(error, RemoteError::WriteFailed)
    }
}

/// Whether the action `value` holds what the body sent that the service
/// copies (`copied`): each string member, each list the list sent
/// ([`holds_list`]: element for element, in order), and each boolean and
/// integer the one sent (a duration `null` for none).
fn holds(value: &Value, copied: &ActionCopied) -> bool {
    copied
        .strings
        .iter()
        .all(|(name, sent)| text(value, name) == Some(sent.as_str()))
        && (copied.lists.iter()).all(|(name, sent)| holds_list(value, name, sent))
        && value.member("live_check_required") == Some(&Value::Bool(copied.live_check_required))
        && value.member("stream_capable") == Some(&Value::Bool(copied.stream_capable))
        && match copied.max_stream_duration_seconds {
            Some(seconds) => is_integer(value, "max_stream_duration_seconds", seconds),
            None => value.member("max_stream_duration_seconds") == Some(&Value::Null),
        }
        && is_integer(
            value,
            "max_session_lease_seconds",
            copied.max_session_lease_seconds,
        )
}

/// Sends `write` at `remote` over one connection: the instance read, then
/// the write with `Connection: close`. `progress` is told each step as it
/// starts. The checked answer ([`ActionWrite::answer`]).
///
/// # Errors
///
/// [`RemoteError`]: a refusal (exit 1), a write's unknown outcome
/// ([`RemoteError::is_unknown`], exit 5), else exit 6: nothing was changed.
pub fn write_action(
    remote: &Remote<'_>,
    write: &ActionWrite,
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
