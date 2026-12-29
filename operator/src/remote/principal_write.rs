//! The principal writes (S10b-6; `docs/proposals/workload-admin-routes.md`,
//! "S10b", and `docs/proposals/operator-cli-remote.md`, "Commands" and
//! "HTTP"): `remote principals create`, `update` and `disable`, each over
//! one connection ([`write_principal`]): the instance read, then the write,
//! the connection's last ([`Session::write`], with `Connection: close`). A
//! principal is a tenant's, named in its path with the tenant. Every body
//! is the client's own, built from its flags:
//!
//! - A create: `POST /admin/v1/tenants/{tenant}/principals` with exactly
//!   `{"name":"<N>","status":"enabled"|"disabled"}`: a workload principal
//!   (no route creates a human principal; a service principal is created
//!   with its service identity). The ID is the service's: no flag sends it.
//! - An update: `PATCH /admin/v1/tenants/{tenant}/principals/{principal}`
//!   with exactly `{"name":"<N>","status":...,"expected_revision":N}`, the
//!   service's full replace (both members required), of a workload or a
//!   service principal.
//! - A disable: the same `PATCH` with exactly
//!   `{"status":"disabled","expected_revision":N}`, the service's short
//!   disable.
//!
//! The name is written as a JSON string with the service's escapes
//! (`push_string`), every other character as is, the body at most
//! [`MAX_BODY_BYTES`] in all ([`PrincipalBodyTooLarge`], exit 3, nothing
//! sent). The service has no short enable, so an enable is the full replace
//! and carries the name (in a disabled tenant it takes only a disable): a
//! name the column stores ([`PrincipalName`], at most
//! [`MAX_PRINCIPAL_NAME_BYTES`](super::config::MAX_PRINCIPAL_NAME_BYTES)
//! bytes, none of them a control character, so
//! each escaped to at most two) always leaves the widest full replace
//! (`disabled`, at revision 2^63 - 1) within the bound, and no other name
//! is ever stored. So no name the service can store is refused here.
//!
//! None is gated (`service/src/admin_http/principals.rs`: a principal create
//! is not in IR-052, an enable is in D3's open group, a disable narrows), so
//! no write takes `--acknowledge-widening` and its answer is
//! `{"result":"applied","object":<principal>}` only: 201 for a create, 200
//! for an update and a disable. The `object` must be of the principal read's
//! exact shape ([`Object::is_principal`]), its `tenant_id` the `--tenant`;
//! its `id` the `--principal` (an update, a disable); its `revision` the one
//! the service writes: 1 for a create, `--expected-revision` plus one for an
//! update and a disable (from 1: [`ExpectedRevision::is_stored`]); a
//! create's `kind` `workload`; a create's and an update's `name` and
//! `status` those sent, a disable's `status` `disabled` (its `name` is the
//! stored one, compared with nothing). Its `created_at` is compared with
//! nothing, and so is an update's or a disable's `kind`. Any other 2xx, or
//! one of another shape, is [`RemoteError::WriteFailed`] with
//! [`ReadFailure::Shape`]: exit 5, the write may have been applied.
//!
//! A name the column never stores (not a [`PrincipalName`]: empty, over
//! 2048 bytes, or with a control character, a NUL
//! among them, which the service also refuses in any string of a body) is
//! still sent ([`PrincipalWrite::sends_unaccepted_body`]), the refusal the
//! service or the database gives the caller's answer; any 2xx (success)
//! status to it, whole or failed after it, is exit 5 of
//! [`ReadFailure::UnacceptedBody`]. The command line refuses such a name
//! before any connection (exit 2). A name is unique among a tenant's
//! principals of one kind (`principal_tenant_id_kind_name_key`), but it can
//! be changed by an update, so a create repeated after its principal was
//! given another name makes a second principal. The 202 (pending) status to
//! any other write, whole or failed after it, is exit 5 of
//! [`ReadFailure::NeverPending`]: the service applies each write at once
//! and never queues one. No error holds a byte of the body, of the answer
//! or of the command line.

use std::fmt;

use super::{
    body::MAX_BODY_BYTES,
    client::{Deadline, ReadFailure, RemoteError, Session, Step},
    config::{ExpectedRevision, PathValue, PrincipalName},
    decide::Remote,
    dry_run::{self, Expected, Preview},
    http::{Request, Seen},
    json::Value,
    reads::Object,
    source_write::{Written, classified, is_integer, stored_successor, text},
};
use crate::recovery::canonical::push_string;

/// Which principal write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PrincipalVerb {
    /// `remote principals create`.
    Create,
    /// `remote principals update`.
    Update,
    /// `remote principals disable`.
    Disable,
}

/// A create's or an update's `--name` whose body is larger than the route's
/// bound, [`MAX_BODY_BYTES`]: exit 3, nothing sent. Only a name the column
/// never stores can be refused so (the module docs). The message names the
/// flag, never its value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrincipalBodyTooLarge;

impl fmt::Display for PrincipalBodyTooLarge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "--name: the body built from the flags is larger than {MAX_BODY_BYTES} bytes"
        )
    }
}

impl std::error::Error for PrincipalBodyTooLarge {}

/// One principal write, its body built. `Debug` prints the type's name
/// only.
pub struct PrincipalWrite {
    tenant: PathValue,
    target: Target,
}

impl fmt::Debug for PrincipalWrite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PrincipalWrite(..)")
    }
}

/// What the write sends.
enum Target {
    /// A create, its body and the members it sent.
    Create { body: Vec<u8>, sent: Sent },
    /// The full replace of `principal` at `expected_revision`, its body and
    /// the members it sent.
    Update {
        principal: PathValue,
        expected_revision: ExpectedRevision,
        body: Vec<u8>,
        sent: Sent,
    },
    /// The short disable of `principal` at `expected_revision`.
    Disable {
        principal: PathValue,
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

    /// Whether the column never stores the name sent ([`PrincipalName`]).
    fn is_refused(&self) -> bool {
        PrincipalName::parse(&self.name).is_err()
    }

    /// The body sent: exactly `{"name":"<N>","status":"<S>"}`, with
    /// `,"expected_revision":N` before its `}` for an update; at most the
    /// route's bound.
    fn body(
        &self,
        expected_revision: Option<ExpectedRevision>,
    ) -> Result<Vec<u8>, PrincipalBodyTooLarge> {
        let body = encoded(
            &self.name,
            self.status(),
            expected_revision.map(ExpectedRevision::get),
        );
        if body.len() > MAX_BODY_BYTES {
            return Err(PrincipalBodyTooLarge);
        }
        Ok(body.into_bytes())
    }
}

/// The body of the name `name` with `status`: exactly
/// `{"name":"<N>","status":"<S>"}`, with `,"expected_revision":N` before its
/// `}` when given.
fn encoded(name: &str, status: &str, expected_revision: Option<i64>) -> String {
    let mut body = String::from("{\"name\":");
    push_string(&mut body, name);
    body.push_str(&format!(",\"status\":\"{status}\""));
    if let Some(expected_revision) = expected_revision {
        body.push_str(&format!(",\"expected_revision\":{expected_revision}"));
    }
    body.push('}');
    body
}

impl PrincipalWrite {
    /// The create of a workload principal of `tenant` named `name`,
    /// `enabled` or disabled.
    ///
    /// # Errors
    ///
    /// [`PrincipalBodyTooLarge`]: nothing is sent.
    pub fn create(
        tenant: PathValue,
        name: &str,
        enabled: bool,
    ) -> Result<Self, PrincipalBodyTooLarge> {
        let sent = Sent {
            name: name.to_owned(),
            enabled,
        };
        let body = sent.body(None)?;
        Ok(Self {
            tenant,
            target: Target::Create { body, sent },
        })
    }

    /// The full replace of the principal `principal` of `tenant`: its name
    /// `name`, `enabled` or disabled. A stored principal is at a revision
    /// from 1 ([`ExpectedRevision::is_stored`]): the command line refuses
    /// an `expected_revision` of 0 before any connection.
    ///
    /// # Errors
    ///
    /// [`PrincipalBodyTooLarge`]: nothing is sent.
    pub fn update(
        tenant: PathValue,
        principal: PathValue,
        name: &str,
        enabled: bool,
        expected_revision: ExpectedRevision,
    ) -> Result<Self, PrincipalBodyTooLarge> {
        let sent = Sent {
            name: name.to_owned(),
            enabled,
        };
        let body = sent.body(Some(expected_revision))?;
        Ok(Self {
            tenant,
            target: Target::Update {
                principal,
                expected_revision,
                body,
                sent,
            },
        })
    }

    /// The short disable of the principal `principal` of `tenant`. As for
    /// [`Self::update`], the command line refuses an `expected_revision` of
    /// 0.
    #[must_use]
    pub const fn disable(
        tenant: PathValue,
        principal: PathValue,
        expected_revision: ExpectedRevision,
    ) -> Self {
        Self {
            tenant,
            target: Target::Disable {
                principal,
                expected_revision,
            },
        }
    }

    /// Which write.
    #[must_use]
    pub const fn verb(&self) -> PrincipalVerb {
        match self.target {
            Target::Create { .. } => PrincipalVerb::Create,
            Target::Update { .. } => PrincipalVerb::Update,
            Target::Disable { .. } => PrincipalVerb::Disable,
        }
    }

    /// Whether the write sends a name the column never stores (the module
    /// docs). It is sent all the same; its unknown outcome is reconciled by
    /// checking the name, not by the reads of a write the service may have
    /// applied.
    #[must_use]
    pub fn sends_unaccepted_body(&self) -> bool {
        self.refused().is_some()
    }

    /// The write's request.
    pub(crate) fn request(&self) -> Request {
        let tenant = &self.tenant;
        match &self.target {
            Target::Create { body, .. } => Request::principal_create(tenant, body.clone()),
            Target::Update {
                principal, body, ..
            } => Request::principal_update(tenant, principal, body.clone()),
            Target::Disable {
                principal,
                expected_revision,
            } => Request::principal_disable(tenant, principal, *expected_revision),
        }
    }

    /// What the write's dry run must answer: the principal created, or the
    /// `--principal` updated; never pending.
    fn expected(&self) -> Expected<'_> {
        match &self.target {
            Target::Create { .. } => Expected::create("principal"),
            Target::Update { principal, .. } | Target::Disable { principal, .. } => {
                Expected::update("principal", principal)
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
    /// docs): the applied principal.
    ///
    /// # Errors
    ///
    /// [`RemoteError::WriteFailed`] with [`ReadFailure::Shape`] for any
    /// other status or shape: exit 5; with [`ReadFailure::UnacceptedBody`]
    /// for any 2xx to a name the column never stores (`Self::refused`);
    /// with [`ReadFailure::NeverPending`] for a 202 to any other.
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

    /// Whether `value` is the principal the write applied, of the
    /// `--tenant`, at the revision the service writes: 1 for a create (a
    /// new workload principal), one more than a stored `--expected-revision`
    /// for an update and a disable (of the `--principal`); a create's and
    /// an update's `name` and `status` those sent, a disable's `status`
    /// `disabled`.
    fn is_applied(&self, value: &Value) -> bool {
        if !Object::is_principal(value, &self.tenant) {
            return false;
        }
        let (principal, revision, sent) = match &self.target {
            Target::Create { sent, .. } => (None, Some(1), Some(sent)),
            Target::Update {
                principal,
                expected_revision,
                sent,
                ..
            } => (
                Some(principal),
                stored_successor(*expected_revision),
                Some(sent),
            ),
            Target::Disable {
                principal,
                expected_revision,
            } => (Some(principal), stored_successor(*expected_revision), None),
        };
        let shown = sent.map_or_else(
            || text(value, "status") == Some("disabled"),
            |sent| {
                text(value, "name") == Some(sent.name.as_str())
                    && text(value, "status") == Some(sent.status())
            },
        );
        let identified = principal.map_or_else(
            || text(value, "kind") == Some("workload"),
            |principal| text(value, "id") == Some(principal.as_str()),
        );
        shown
            && identified
            && revision.is_some_and(|revision| is_integer(value, "revision", revision))
    }

    /// The failure the service's answer to this write cannot avoid, if it
    /// is a 2xx: [`ReadFailure::UnacceptedBody`] for a create or an update
    /// whose name the column never stores ([`Sent::is_refused`]); else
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
    /// the 202 (pending), which the service never answers to a principal
    /// write (`create` and `update` in
    /// `service/src/admin_http/principals.rs`: `Written::Created` and
    /// `Written::Updated` only), [`ReadFailure::NeverPending`]; else none.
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
/// starts. The checked answer ([`PrincipalWrite::answer`]).
///
/// # Errors
///
/// [`RemoteError`]: a refusal (exit 1), a write's unknown outcome
/// ([`RemoteError::is_unknown`], exit 5), else exit 6: nothing was changed.
pub fn write_principal(
    remote: &Remote<'_>,
    write: &PrincipalWrite,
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
