//! The resource server writes (S10b-1;
//! `docs/proposals/workload-admin-routes.md`, "S10b", and
//! `docs/proposals/operator-cli-remote.md`, "Commands" and "HTTP"):
//! `remote resource-servers create`, `update` and `disable`, each over one
//! connection ([`write_resource_server`]): the instance read, then the
//! write, the connection's last ([`Session::write`], with
//! `Connection: close`). A resource server is the instance's: no tenant.
//!
//! - A create: `POST /admin/v1/resource-servers`, its body the `--body`
//!   file as [`super::body`] checks it, sent as given.
//! - An update: `PATCH /admin/v1/resource-servers/{rs}`, its body the file
//!   with `"expected_revision":N` appended.
//! - A disable: the same `PATCH` with exactly
//!   `{"status":"disabled","expected_revision":N}`.
//!
//! None is gated (`service/src/admin_http/resource_servers.rs`: a create is
//! not in IR-052, a re-enable is in D3's open group), so no write takes
//! `--acknowledge-widening` and its answer is `{"result":"applied",
//! "object":<resource server>}` only: 201 for a create, 200 for an update
//! and a disable. The `object` must be of the resource server read's exact
//! shape ([`Object::is_resource_server`]), its `id` the `--resource-server`
//! (an update, a disable), its `status` `disabled` (the short disable: a
//! disable, or an update whose body file is exactly
//! `{"status":"disabled"}`), its `constraint_versions` an array (a create
//! and an update's full replacement: the service answers the list it
//! stored), or `null` only in the short disable's answer (a stored value
//! the service cannot render), its `revision` the one the service writes:
//! 1 for a create, `--expected-revision` plus one for an update and a
//! disable (from 1: [`ExpectedRevision::is_stored`]), and, for a create
//! and a full update, its `audience` (a create's), `name` and `status`
//! each the body's, its `allowed_profiles` and `scopes` the body's
//! lists, element for element, in order and with their duplicates, and its
//! `constraint_versions` as many elements as the body's
//! ([`WorkloadCopied`]: the service copies them and stores each list as
//! given). Any other 2xx, or one of another shape, is
//! [`RemoteError::WriteFailed`] with [`ReadFailure::Shape`]: exit 5, the
//! write may have been applied. A create or full update whose body the
//! service refuses ([`WorkloadBody::Unaccepted`]: a member it requires left
//! out or in another form, or one it does not take) is still sent, the
//! service's refusal the caller's answer; any 2xx (success) status to it, whole
//! or failed after it, is exit 5 of [`ReadFailure::UnacceptedBody`]. The
//! 202 (pending) status to any other, whole or failed after it, is exit 5
//! of [`ReadFailure::NeverPending`]: the service applies each write at once
//! and never queues one. No error holds a byte of the body, of the answer
//! or of the command line.

use std::fmt;

use super::{
    body::{BodyError, WorkloadBody, WorkloadCopied, server_create_body, server_update_body},
    client::{Deadline, ReadFailure, RemoteError, Session, Step},
    config::{ExpectedRevision, PathValue},
    decide::Remote,
    dry_run::{self, Expected, Preview},
    http::{Request, Seen},
    json::Value,
    reads::Object,
    source_write::{Written, classified, is_integer, stored_successor, text},
};

/// Which resource server write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ServerVerb {
    /// `remote resource-servers create`.
    Create,
    /// `remote resource-servers update`.
    Update,
    /// `remote resource-servers disable`.
    Disable,
}

/// One resource server write, its body built and checked. `Debug` prints
/// the type's name only.
pub struct ServerWrite {
    target: Target,
}

impl fmt::Debug for ServerWrite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ServerWrite(..)")
    }
}

/// What the write sends.
enum Target {
    /// A create, its body and what the service reads of it
    /// ([`server_create_body`]).
    Create { body: Vec<u8>, read: WorkloadBody },
    /// An update of `server`, its body (the revision appended to it) and
    /// what the service reads of it ([`server_update_body`]): the short
    /// disable or a full replacement.
    Update {
        server: PathValue,
        expected_revision: ExpectedRevision,
        body: Vec<u8>,
        read: WorkloadBody,
    },
    /// The short disable of `server`.
    Disable {
        server: PathValue,
        expected_revision: ExpectedRevision,
    },
}

impl ServerWrite {
    /// The create of a resource server from the `--body` file `file`.
    ///
    /// # Errors
    ///
    /// [`BodyError`]: nothing is sent.
    pub fn create(file: &[u8]) -> Result<Self, BodyError> {
        let (body, read) = server_create_body(file)?;
        Ok(Self {
            target: Target::Create { body, read },
        })
    }

    /// The update of the resource server `server` from the `--body` file
    /// `file`, `"expected_revision":N` appended. A stored resource server
    /// is at a revision from 1 ([`ExpectedRevision::is_stored`]): the
    /// command line refuses an `expected_revision` of 0 before any
    /// connection.
    ///
    /// # Errors
    ///
    /// [`BodyError`]: nothing is sent.
    pub fn update(
        server: PathValue,
        file: &[u8],
        expected_revision: ExpectedRevision,
    ) -> Result<Self, BodyError> {
        let (body, read) = server_update_body(file, expected_revision)?;
        Ok(Self {
            target: Target::Update {
                server,
                expected_revision,
                body,
                read,
            },
        })
    }

    /// The short disable of the resource server `server`. As for
    /// [`Self::update`], the command line refuses an `expected_revision` of
    /// 0.
    #[must_use]
    pub const fn disable(server: PathValue, expected_revision: ExpectedRevision) -> Self {
        Self {
            target: Target::Disable {
                server,
                expected_revision,
            },
        }
    }

    /// Which write.
    #[must_use]
    pub const fn verb(&self) -> ServerVerb {
        match self.target {
            Target::Create { .. } => ServerVerb::Create,
            Target::Update { .. } => ServerVerb::Update,
            Target::Disable { .. } => ServerVerb::Disable,
        }
    }

    /// Whether the write sends the service's short disable: a disable, or
    /// an update whose body file is exactly `{"status":"disabled"}`
    /// (`WorkloadBody::ShortDisable`). Its applied state is a disabled
    /// resource server, whatever else it holds.
    #[must_use]
    pub const fn is_short_disable(&self) -> bool {
        matches!(
            self.target,
            Target::Disable { .. }
                | Target::Update {
                    read: WorkloadBody::ShortDisable,
                    ..
                }
        )
    }

    /// Whether the write is a create or full update whose body the service
    /// never applies as sent (`WorkloadBody::Unaccepted`: a
    /// member it requires missing, one in a form it refuses, or one it does
    /// not take). It is sent all the same; its unknown outcome is
    /// reconciled by checking the body, not by the reads of a write the
    /// service may have applied.
    #[must_use]
    pub const fn sends_unaccepted_body(&self) -> bool {
        self.refused().is_some()
    }

    /// The write's request.
    pub(crate) fn request(&self) -> Request {
        match &self.target {
            Target::Create { body, .. } => Request::resource_server_create(body.clone()),
            Target::Update { server, body, .. } => {
                Request::resource_server_update(server, body.clone())
            }
            Target::Disable {
                server,
                expected_revision,
            } => Request::resource_server_disable(server, *expected_revision),
        }
    }

    /// What the write's dry run must answer: the resource server created,
    /// or the `--resource-server` updated; never pending.
    fn expected(&self) -> Expected<'_> {
        match &self.target {
            Target::Create { .. } => Expected::create("resource_server"),
            Target::Update { server, .. } | Target::Disable { server, .. } => {
                Expected::update("resource_server", server)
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
    /// docs): the applied resource server.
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
        let applied_status = match self.target {
            Target::Create { .. } => 201,
            Target::Update { .. } | Target::Disable { .. } => 200,
        };
        classified(
            (status, body),
            applied_status,
            |value| self.is_applied(value),
            |_| false,
        )
    }

    /// Whether `value` is the resource server the write applied, at the
    /// revision the service writes: 1 for a create (a new row), one more
    /// than a stored `--expected-revision` for an update and a disable. Its
    /// `constraint_versions` is an array, except for the short disable,
    /// whose answer, always a disabled resource server, holds `null` for a
    /// stored value the service cannot render. What a create or a full
    /// update sends that the service copies ([`WorkloadCopied`]) is the
    /// resource server's: each string member, each list element for
    /// element, in order, and as many `constraint_versions` as sent.
    fn is_applied(&self, value: &Value) -> bool {
        if !Object::is_resource_server(value) {
            return false;
        }
        let (server, revision, read) = match &self.target {
            Target::Create { read, .. } => (None, Some(1), Some(read)),
            Target::Update {
                server,
                expected_revision,
                read,
                ..
            } => (
                Some(server),
                stored_successor(*expected_revision),
                Some(read),
            ),
            Target::Disable {
                server,
                expected_revision,
            } => (Some(server), stored_successor(*expected_revision), None),
        };
        let shown = match read {
            Some(WorkloadBody::Copied(copied)) => holds(value, copied, "scopes"),
            Some(WorkloadBody::Unaccepted) => false,
            None | Some(WorkloadBody::ShortDisable) => text(value, "status") == Some("disabled"),
        };
        let short_disable = self.is_short_disable();
        let has_versions = matches!(value.member("constraint_versions"), Some(Value::Array(_)));
        shown
            && server.is_none_or(|server| text(value, "id") == Some(server.as_str()))
            && (has_versions || short_disable)
            && revision.is_some_and(|revision| is_integer(value, "revision", revision))
    }

    /// The failure the service's answer to this write cannot avoid, if it
    /// is a 2xx: [`ReadFailure::UnacceptedBody`] for a create or full
    /// update whose body the service never applies as sent
    /// ([`WorkloadBody::Unaccepted`]); else none.
    const fn refused(&self) -> Option<ReadFailure> {
        match self.target {
            Target::Create {
                read: WorkloadBody::Unaccepted,
                ..
            }
            | Target::Update {
                read: WorkloadBody::Unaccepted,
                ..
            } => Some(ReadFailure::UnacceptedBody),
            Target::Create { .. } | Target::Update { .. } | Target::Disable { .. } => None,
        }
    }

    /// The failure that a response of the status `seen` (whole, or what
    /// was received of it) shows: for a write the service refuses
    /// ([`Self::refused`]), any 2xx (success) status, that refusal's; else
    /// the 202 (pending), which the service never answers to a resource
    /// server write (`create` and `update` in
    /// `service/src/admin_http/resource_servers.rs`: `Written::Created` and
    /// `Written::Updated` only), [`ReadFailure::NeverPending`]; else none.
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

/// Whether the workload object `value` (a resource server, a tenant
/// assignment) holds what the body sent that the service copies
/// (`copied`): each string member, `allowed_profiles` and the list of
/// scopes (the member `scopes`) each the list sent, element for element, in
/// order, and `constraint_versions` an array of as many elements as sent.
pub(super) fn holds(value: &Value, copied: &WorkloadCopied, scopes: &str) -> bool {
    copied
        .strings
        .iter()
        .all(|(name, sent)| text(value, name) == Some(sent.as_str()))
        && holds_list(value, "allowed_profiles", &copied.allowed_profiles)
        && holds_list(value, scopes, &copied.scopes)
        && matches!(
            value.member("constraint_versions"),
            Some(Value::Array(versions)) if versions.len() == copied.versions
        )
}

/// Whether the member `name` of the object `value` is the list of strings
/// `sent`, element for element, in order, with as many elements (so with
/// the same duplicates): how an applied resource server, tenant assignment
/// ([`holds`]) or action (`super::action_write`) is checked against each
/// list its body sent, which the service stores as given.
pub(super) fn holds_list(value: &Value, name: &str, sent: &[String]) -> bool {
    match value.member(name) {
        Some(Value::Array(items)) => {
            items.len() == sent.len()
                && items
                    .iter()
                    .zip(sent)
                    .all(|(item, sent)| matches!(item, Value::String(item) if item == sent))
        }
        _ => false,
    }
}

/// Sends `write` at `remote` over one connection: the instance read, then
/// the write with `Connection: close`. `progress` is told each step as it
/// starts. The checked answer ([`ServerWrite::answer`]).
///
/// # Errors
///
/// [`RemoteError`]: a refusal (exit 1), a write's unknown outcome
/// ([`RemoteError::is_unknown`], exit 5), else exit 6: nothing was changed.
pub fn write_resource_server(
    remote: &Remote<'_>,
    write: &ServerWrite,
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
