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
//! disable (from 1: [`ExpectedRevision::is_stored`]), and its `audience`
//! (a create's), `name` and `status` each the body's, where the body holds
//! that member as a string ([`Sent`]: the service copies them; its lists
//! are not compared). Any other 2xx, or one of another shape, is
//! [`RemoteError::WriteFailed`] with [`ReadFailure::Shape`]: exit 5, the
//! write may have been applied. The 202 (pending) status, whole or failed
//! after it, is exit 5 of [`ReadFailure::NeverPending`]: the service
//! applies each write at once and never queues one. No error holds a byte
//! of the body, of the answer or of the command line.

use std::fmt;

use super::{
    body::{BodyError, Sent, server_create_body, server_update_body},
    client::{Deadline, ReadFailure, RemoteError, Session, Step},
    config::{ExpectedRevision, PathValue},
    decide::Remote,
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
    /// A create, its body and what it sends that the service copies
    /// ([`Sent`]).
    Create { body: Vec<u8>, sent: Sent },
    /// An update of `server`, its body (the revision appended to it),
    /// whether that body is the service's short disable
    /// ([`server_update_body`]) and what it sends that the service copies.
    Update {
        server: PathValue,
        expected_revision: ExpectedRevision,
        body: Vec<u8>,
        short_disable: bool,
        sent: Sent,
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
        let (body, sent) = server_create_body(file)?;
        Ok(Self {
            target: Target::Create { body, sent },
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
        let (body, short_disable, sent) = server_update_body(file, expected_revision)?;
        Ok(Self {
            target: Target::Update {
                server,
                expected_revision,
                body,
                short_disable,
                sent,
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

    /// The write's answer of `status` with `body`, checked (the module
    /// docs): the applied resource server.
    ///
    /// # Errors
    ///
    /// [`RemoteError::WriteFailed`] with [`ReadFailure::Shape`] for any
    /// other status or shape: exit 5; with [`ReadFailure::NeverPending`]
    /// for a 202.
    pub fn answer(&self, status: u16, body: &[u8]) -> Result<Written, RemoteError> {
        if let Some(failure) = contradicted(Seen::of(status)) {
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
    /// stored value the service cannot render. What the body sends of
    /// `audience`, `name` and `status` ([`Sent`]) is the resource server's.
    fn is_applied(&self, value: &Value) -> bool {
        if !Object::is_resource_server(value) {
            return false;
        }
        let (server, revision, short_disable, sent) = match &self.target {
            Target::Create { sent, .. } => (None, Some(1), false, &sent[..]),
            Target::Update {
                server,
                expected_revision,
                short_disable,
                sent,
                ..
            } => (
                Some(server),
                stored_successor(*expected_revision),
                *short_disable,
                &sent[..],
            ),
            Target::Disable {
                server,
                expected_revision,
            } => (
                Some(server),
                stored_successor(*expected_revision),
                true,
                &[][..],
            ),
        };
        let is_disabled = text(value, "status") == Some("disabled");
        let has_versions = matches!(value.member("constraint_versions"), Some(Value::Array(_)));
        sent.iter()
            .all(|(name, sent)| text(value, name) == Some(sent.as_str()))
            && server.is_none_or(|server| text(value, "id") == Some(server.as_str()))
            && (!short_disable || is_disabled)
            && (has_versions || short_disable)
            && revision.is_some_and(|revision| is_integer(value, "revision", revision))
    }
}

/// The failure that a response of the status `seen` (whole, or what was
/// received of it) shows: the 202 (pending), which the service never
/// answers to a resource server write (`create` and `update` in
/// `service/src/admin_http/resource_servers.rs`: `Written::Created` and
/// `Written::Updated` only), [`ReadFailure::NeverPending`]; else none.
fn contradicted(seen: Seen) -> Option<ReadFailure> {
    (seen == Seen::Pending).then_some(ReadFailure::NeverPending)
}

/// The failure `error` of the write once sent, `seen` what its response
/// had shown of its status ([`Session::write_seen`]): a 202 whatever failed
/// after it is [`contradicted`]'s, exit 5 as any; else `error`.
fn failed(error: RemoteError, seen: Seen) -> RemoteError {
    contradicted(seen).map_or(error, RemoteError::WriteFailed)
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
        .map_err(|(error, seen)| failed(error, seen))?;
    write.answer(status, answer.as_bytes())
}

#[cfg(test)]
mod tests;
