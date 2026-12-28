//! The tenant writes (S10b-5; `docs/proposals/workload-admin-routes.md`,
//! "S10b", and `docs/proposals/operator-cli-remote.md`, "Commands" and
//! "HTTP"): `remote tenants create`, `update` and `disable`, each over one
//! connection ([`write_tenant`]): the instance read, then the write, the
//! connection's last ([`Session::write`], with `Connection: close`). A
//! tenant is the instance's, named in its path. Every body is the client's
//! own, built from its flags:
//!
//! - A create: `POST /admin/v1/tenants` with exactly
//!   `{"name":"<N>","status":"enabled"|"disabled"}`. The ID and the
//!   `secret_namespace` are the service's (IR-034): no flag sends them.
//! - An update: `PATCH /admin/v1/tenants/{tenant}` with exactly
//!   `{"name":"<N>","status":...,"expected_revision":N}`, the service's
//!   full replace (both members required).
//! - A disable: the same `PATCH` with exactly
//!   `{"status":"disabled","expected_revision":N}`, the service's short
//!   disable.
//!
//! The name is written as a JSON string with the service's escapes
//! (`push_string`), every other character as is, the body at most
//! [`MAX_BODY_BYTES`] in all ([`TenantBodyTooLarge::Body`], exit 3,
//! nothing sent). A create, and an update that disables, also hold the
//! name to the widest update that could carry it (`disabled`, at the
//! widest revision, 2^63 - 1): the service caps every body at 64 KiB but
//! the column bounds no name, a disabled tenant takes no new name and
//! there is no short enable, so a longer name would leave a tenant no
//! update could enable again ([`TenantBodyTooLarge::Enable`], exit 3,
//! nothing sent). An update that enables is held to its own body only
//! ([`TenantWrite::update`]).
//!
//! None is gated (`service/src/admin_http/tenants.rs`: a tenant create is
//! not in IR-052, an enable is in D3's open group, a disable narrows), so
//! no write takes `--acknowledge-widening` and its answer is
//! `{"result":"applied","object":<tenant>}` only: 201 for a create, 200
//! for an update and a disable. The `object` must be of the tenant read's
//! exact shape ([`Object::is_tenant`]), its `id` the `--tenant` (an update,
//! a disable), its `revision` the one the service writes: 1 for a create,
//! `--expected-revision` plus one for an update and a disable (from 1:
//! [`ExpectedRevision::is_stored`]); a create's and an update's `name` and
//! `status` those sent, a disable's `status` `disabled` (its `name` is the
//! stored one, compared with nothing). Its `secret_namespace` and the
//! policy's two mirrors are compared with nothing. Any other 2xx, or one of
//! another shape, is [`RemoteError::WriteFailed`] with
//! [`ReadFailure::Shape`]: exit 5, the write may have been applied.
//!
//! A name the service never stores (an empty one, which the column's
//! `CHECK (name <> '')` refuses, or one with a NUL, which the service
//! refuses in any string of a body and PostgreSQL's `text` cannot hold) is
//! still sent ([`TenantWrite::sends_unaccepted_body`]), the service's
//! refusal the caller's answer; any 2xx (success) status to it, whole or
//! failed after it, is exit 5 of [`ReadFailure::UnacceptedBody`]. The
//! command line cannot send either (it refuses an empty flag value, and no
//! argument holds a NUL). The name has no other rule: no length bound but
//! the body's, any other character, and no uniqueness (two tenants may
//! share one). The 202 (pending) status to any other write, whole or failed
//! after it, is exit 5 of [`ReadFailure::NeverPending`]: the service
//! applies each write at once and never queues one. No error holds a byte
//! of the body, of the answer or of the command line.

use std::fmt;

use super::{
    body::MAX_BODY_BYTES,
    client::{Deadline, ReadFailure, RemoteError, Session, Step},
    config::{ExpectedRevision, PathValue},
    decide::Remote,
    dry_run::{self, Expected, Preview},
    http::{Request, Seen},
    json::Value,
    reads::Object,
    source_write::{Written, classified, is_integer, stored_successor, text},
};
use crate::recovery::canonical::push_string;

/// Which tenant write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TenantVerb {
    /// `remote tenants create`.
    Create,
    /// `remote tenants update`.
    Update,
    /// `remote tenants disable`.
    Disable,
}

/// A create's or an update's `--name` the client refuses, by the route's
/// bound, [`MAX_BODY_BYTES`]: exit 3, nothing sent. The message names the
/// flag, never its value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TenantBodyTooLarge {
    /// The body built from the flags is larger than the bound.
    Body,
    /// The body fits, but the widest update that carries the name
    /// (`disabled`, at revision 2^63 - 1) would not: a tenant of that name,
    /// once disabled, could never be enabled again, since an enable is an
    /// update that carries the stored name (the service has no short
    /// enable, and a disabled tenant takes no new name).
    Enable,
}

impl fmt::Display for TenantBodyTooLarge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Body => write!(
                f,
                "--name: the body built from the flags is larger than {MAX_BODY_BYTES} bytes"
            ),
            Self::Enable => write!(
                f,
                "--name: an update that carries this name (the one way to enable a disabled \
                 tenant) could be larger than {MAX_BODY_BYTES} bytes, so a tenant of this name \
                 could not be enabled again once disabled"
            ),
        }
    }
}

/// The widest `expected_revision` an update can send: 2^63 - 1, 19 digits.
const WIDEST_REVISION: i64 = i64::MAX;

impl std::error::Error for TenantBodyTooLarge {}

/// One tenant write, its body built. `Debug` prints the type's name only.
pub struct TenantWrite {
    target: Target,
}

impl fmt::Debug for TenantWrite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TenantWrite(..)")
    }
}

/// What the write sends.
enum Target {
    /// A create, its body and the members it sent.
    Create { body: Vec<u8>, sent: Sent },
    /// The full replace of `tenant` at `expected_revision`, its body and
    /// the members it sent.
    Update {
        tenant: PathValue,
        expected_revision: ExpectedRevision,
        body: Vec<u8>,
        sent: Sent,
    },
    /// The short disable of `tenant` at `expected_revision`.
    Disable {
        tenant: PathValue,
        expected_revision: ExpectedRevision,
    },
}

/// The members a create or an update sends.
struct Sent {
    name: String,
    enabled: bool,
}

impl Sent {
    /// The stored name of the status sent.
    const fn status(&self) -> &'static str {
        if self.enabled { "enabled" } else { "disabled" }
    }

    /// Whether the service never stores the name sent: empty (the column's
    /// check) or holding a NUL (refused in any string of a body).
    fn is_refused(&self) -> bool {
        self.name.is_empty() || self.name.contains('\0')
    }

    /// The body of the name with `status`: exactly
    /// `{"name":"<N>","status":"<S>"}`, with `,"expected_revision":N` before
    /// its `}` for an update.
    fn encoded(&self, status: &str, expected_revision: Option<i64>) -> String {
        let mut body = String::from("{\"name\":");
        push_string(&mut body, &self.name);
        body.push_str(&format!(",\"status\":\"{status}\""));
        if let Some(expected_revision) = expected_revision {
            body.push_str(&format!(",\"expected_revision\":{expected_revision}"));
        }
        body.push('}');
        body
    }

    /// The body sent ([`Self::encoded`] of the status sent), at most the
    /// route's bound; and, when `guarded`, the name such that the widest
    /// update carrying it (`disabled`, at [`WIDEST_REVISION`]) fits it too.
    fn body(
        &self,
        expected_revision: Option<ExpectedRevision>,
        guarded: bool,
    ) -> Result<Vec<u8>, TenantBodyTooLarge> {
        let body = self.encoded(self.status(), expected_revision.map(ExpectedRevision::get));
        if body.len() > MAX_BODY_BYTES {
            return Err(TenantBodyTooLarge::Body);
        }
        if guarded && self.encoded("disabled", Some(WIDEST_REVISION)).len() > MAX_BODY_BYTES {
            return Err(TenantBodyTooLarge::Enable);
        }
        Ok(body.into_bytes())
    }
}

impl TenantWrite {
    /// The create of a tenant named `name`, `enabled` or disabled.
    ///
    /// # Errors
    ///
    /// [`TenantBodyTooLarge`]: nothing is sent. A create is always guarded
    /// ([`TenantBodyTooLarge::Enable`]): its name is new.
    pub fn create(name: &str, enabled: bool) -> Result<Self, TenantBodyTooLarge> {
        let sent = Sent {
            name: name.to_owned(),
            enabled,
        };
        let body = sent.body(None, true)?;
        Ok(Self {
            target: Target::Create { body, sent },
        })
    }

    /// The full replace of the tenant `tenant`: its name `name`, `enabled`
    /// or disabled. A stored tenant is at a revision from 1
    /// ([`ExpectedRevision::is_stored`]): the command line refuses an
    /// `expected_revision` of 0 before any connection.
    ///
    /// # Errors
    ///
    /// [`TenantBodyTooLarge`]: nothing is sent. An update that disables
    /// (`enabled` false) is guarded ([`TenantBodyTooLarge::Enable`]): it
    /// may rename the tenant and leave it disabled, and a full replace
    /// that only disables has the short disable instead. An update that
    /// enables is held to its own body only: it is the one way to enable a
    /// disabled tenant, which takes it only with its stored name (409
    /// `tenant_disabled` otherwise), so a stored name its body still fits
    /// is never refused here. It can also rename an enabled tenant to a
    /// name the guard would refuse; that tenant stays enabled and can be
    /// renamed again, and the service's own bound on a name is the fix
    /// (docs/skyoauth-tasks.md).
    pub fn update(
        tenant: PathValue,
        name: &str,
        enabled: bool,
        expected_revision: ExpectedRevision,
    ) -> Result<Self, TenantBodyTooLarge> {
        let sent = Sent {
            name: name.to_owned(),
            enabled,
        };
        let body = sent.body(Some(expected_revision), !enabled)?;
        Ok(Self {
            target: Target::Update {
                tenant,
                expected_revision,
                body,
                sent,
            },
        })
    }

    /// The short disable of the tenant `tenant`. As for [`Self::update`],
    /// the command line refuses an `expected_revision` of 0.
    #[must_use]
    pub const fn disable(tenant: PathValue, expected_revision: ExpectedRevision) -> Self {
        Self {
            target: Target::Disable {
                tenant,
                expected_revision,
            },
        }
    }

    /// Which write.
    #[must_use]
    pub const fn verb(&self) -> TenantVerb {
        match self.target {
            Target::Create { .. } => TenantVerb::Create,
            Target::Update { .. } => TenantVerb::Update,
            Target::Disable { .. } => TenantVerb::Disable,
        }
    }

    /// Whether the write sends a name the service never stores (the module
    /// docs). It is sent all the same; its unknown outcome is reconciled by
    /// checking the name, not by the reads of a write the service may have
    /// applied.
    #[must_use]
    pub fn sends_unaccepted_body(&self) -> bool {
        self.refused().is_some()
    }

    /// The write's request.
    pub(crate) fn request(&self) -> Request {
        match &self.target {
            Target::Create { body, .. } => Request::tenant_create(body.clone()),
            Target::Update { tenant, body, .. } => Request::tenant_update(tenant, body.clone()),
            Target::Disable {
                tenant,
                expected_revision,
            } => Request::tenant_disable(tenant, *expected_revision),
        }
    }

    /// What the write's dry run must answer: the tenant created, or the
    /// `--tenant` updated; never pending.
    fn expected(&self) -> Expected<'_> {
        match &self.target {
            Target::Create { .. } => Expected::create("tenant"),
            Target::Update { tenant, .. } | Target::Disable { tenant, .. } => {
                Expected::update("tenant", tenant)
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
    /// docs): the applied tenant.
    ///
    /// # Errors
    ///
    /// [`RemoteError::WriteFailed`] with [`ReadFailure::Shape`] for any
    /// other status or shape: exit 5; with [`ReadFailure::UnacceptedBody`]
    /// for any 2xx to a name the service refuses (`Self::refused`); with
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

    /// Whether `value` is the tenant the write applied, at the revision the
    /// service writes: 1 for a create (a new row), one more than a stored
    /// `--expected-revision` for an update and a disable; a create's and an
    /// update's `name` and `status` those sent, a disable's `status`
    /// `disabled`.
    fn is_applied(&self, value: &Value) -> bool {
        if !Object::is_tenant(value) {
            return false;
        }
        let (tenant, revision, sent) = match &self.target {
            Target::Create { sent, .. } => (None, Some(1), Some(sent)),
            Target::Update {
                tenant,
                expected_revision,
                sent,
                ..
            } => (
                Some(tenant),
                stored_successor(*expected_revision),
                Some(sent),
            ),
            Target::Disable {
                tenant,
                expected_revision,
            } => (Some(tenant), stored_successor(*expected_revision), None),
        };
        let shown = sent.map_or_else(
            || text(value, "status") == Some("disabled"),
            |sent| {
                text(value, "name") == Some(sent.name.as_str())
                    && text(value, "status") == Some(sent.status())
            },
        );
        shown
            && tenant.is_none_or(|tenant| text(value, "id") == Some(tenant.as_str()))
            && revision.is_some_and(|revision| is_integer(value, "revision", revision))
    }

    /// The failure the service's answer to this write cannot avoid, if it
    /// is a 2xx: [`ReadFailure::UnacceptedBody`] for a create or an update
    /// whose name the service never stores ([`Sent::is_refused`]); else
    /// none.
    fn refused(&self) -> Option<ReadFailure> {
        match &self.target {
            Target::Create { sent, .. } | Target::Update { sent, .. } if sent.is_refused() => {
                Some(ReadFailure::UnacceptedBody)
            }
            Target::Create { .. } | Target::Update { .. } | Target::Disable { .. } => None,
        }
    }

    /// The failure that a response of the status `seen` (whole, or what
    /// was received of it) shows: for a write the service refuses
    /// ([`Self::refused`]), any 2xx (success) status, that refusal's; else
    /// the 202 (pending), which the service never answers to a tenant
    /// write (`create` and `update` in `service/src/admin_http/tenants.rs`:
    /// `Written::Created` and `Written::Updated` only),
    /// [`ReadFailure::NeverPending`]; else none.
    fn contradicted(&self, seen: Seen) -> Option<ReadFailure> {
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

/// Sends `write` at `remote` over one connection: the instance read, then
/// the write with `Connection: close`. `progress` is told each step as it
/// starts. The checked answer ([`TenantWrite::answer`]).
///
/// # Errors
///
/// [`RemoteError`]: a refusal (exit 1), a write's unknown outcome
/// ([`RemoteError::is_unknown`], exit 5), else exit 6: nothing was changed.
pub fn write_tenant(
    remote: &Remote<'_>,
    write: &TenantWrite,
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
