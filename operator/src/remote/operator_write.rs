//! The operator and credential narrowings (S9b PR 5c;
//! `docs/proposals/operator-cli-remote.md`, "Commands", "HTTP" and "S9b PR
//! 5c, the operator and credential narrowings, as built"): `remote
//! operators disable` and `remote credentials revoke`, each over one
//! connection ([`write_operator`]) as a role binding write's: the instance
//! read, then the write, the connection's last ([`Session::write`], with
//! `Connection: close`).
//!
//! - An operator disable: `PATCH /admin/v1/operators/{admin}` with exactly
//!   `{"status":"disabled"}` (`service/src/admin_http/operators.rs`,
//!   `DisableBody`: no revision, no acknowledgement; `"enabled"` is 400).
//! - A credential revocation: `PATCH
//!   /admin/v1/operators/{admin}/credentials/{credential}` with the same
//!   body.
//!
//! Both narrow: never gated, so the answer is 200
//! `{"result":"applied","object":<row>}` only. An operator disable's
//! `object` must be of the operator read's exact shape
//! ([`Object::is_operator`]), its `id` the `--operator` and its `status`
//! `disabled` (its `created_at` is compared with nothing: the client read
//! nothing before). A revocation's must be of the credential read's exact
//! shape ([`Object::is_credential`], whole, revoked only if disabled), its
//! `id` the `--credential`, its `admin_id` the `--operator` (the service
//! answers 404 for a credential of another operator), its `status`
//! `disabled` and its `revoked_at` a stored time, not `null` (its
//! `public_identity` and `trust_anchor_ref` are compared with nothing).
//! Any other 2xx, or one of another shape, is [`RemoteError::WriteFailed`]
//! with [`ReadFailure::Shape`]: exit 5. The 202 (pending) status, whole or
//! failed after it, is exit 5 of [`ReadFailure::NeverPending`]:
//! the service applies both at once and never queues either. No error
//! holds a byte of the body, of the answer or of the command line.
//!
//! A 409 `stale_revision` is a refusal (exit 1) here; the command then
//! re-reads the row ([`reread_operator`], lead, 2026-12-11): both writes
//! are state-idempotent, not revision-guarded, so that refusal means the
//! row is in that state already (or changed). The re-read is the family's
//! single-object `GET` on a second connection, as a read command's: never
//! a second `PATCH`.

use std::fmt;

use super::{
    client::{Deadline, ReadFailure, RemoteError, Session, Step, read_route},
    config::PathValue,
    decide::Remote,
    dry_run::{self, Expected, Preview},
    http::{Request, Seen},
    json::{Value, member_in},
    reads::Object,
    source_write::{Written, classified, text},
};

/// What the re-read of a narrowing's row shows after its `stale_revision`
/// ([`reread_operator`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reread {
    /// The operator disabled, or the credential revoked (its `revoked_at` a
    /// time): the state the write asks for, which an earlier write set.
    Narrowed,
    /// The row's `status` `enabled`, which the service's `stale_revision`
    /// excludes: an unexpected state.
    Enabled,
    /// A credential disabled whose `revoked_at` is `null`: the service
    /// refuses a revocation `stale_revision` only once `revoked_at` is set,
    /// so this is an unexpected state too.
    Unrevoked,
}

/// One operator or credential narrowing. `Debug` prints the type's name
/// only.
pub struct OperatorWrite {
    operator: PathValue,
    /// The credential revoked; `None` for the operator's disable.
    credential: Option<PathValue>,
}

impl fmt::Debug for OperatorWrite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OperatorWrite(..)")
    }
}

impl OperatorWrite {
    /// The disable of the operator `operator`.
    #[must_use]
    pub const fn disable(operator: PathValue) -> Self {
        Self {
            operator,
            credential: None,
        }
    }

    /// The revocation of the credential `credential` of the operator
    /// `operator`.
    #[must_use]
    pub const fn revoke(operator: PathValue, credential: PathValue) -> Self {
        Self {
            operator,
            credential: Some(credential),
        }
    }

    /// The write's request.
    pub(crate) fn request(&self) -> Request {
        match &self.credential {
            None => Request::operator_disable(&self.operator),
            Some(credential) => Request::credential_revoke(&self.operator, credential),
        }
    }

    /// What the write's dry run must answer: the `--operator` or the
    /// `--credential` updated; never pending.
    fn expected(&self) -> Expected<'_> {
        match &self.credential {
            None => Expected::update("admin_identity", &self.operator),
            Some(credential) => Expected::update("admin_credential", credential),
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

    /// The re-read's request: the single-object `GET` of the operator or
    /// of the credential.
    fn reread_request(&self) -> Request {
        match &self.credential {
            None => Request::operator(&self.operator),
            Some(credential) => Request::credential(&self.operator, credential),
        }
    }

    /// The re-read's `body`, of the read's exact shape: the operator's
    /// ([`Object::operator`], its `id` the `--operator`) or the
    /// credential's ([`Object::credential`], its `id` the `--credential`,
    /// its `admin_id` the `--operator`), and what it shows.
    ///
    /// # Errors
    ///
    /// [`RemoteError::RequestFailed`] with [`ReadFailure::Shape`]: exit 6.
    pub fn reread(&self, body: &[u8]) -> Result<(Object, Reread), RemoteError> {
        let row = match &self.credential {
            None => Object::operator(body, &self.operator)?,
            Some(credential) => Object::credential(body, &self.operator, credential)?,
        };
        let members = row.members();
        let disabled = member_in(members, "status").and_then(Value::as_str) == Some("disabled");
        let narrowed = match &self.credential {
            None => disabled,
            Some(_) => matches!(member_in(members, "revoked_at"), Some(Value::Number(_))),
        };
        let state = if narrowed {
            Reread::Narrowed
        } else if disabled {
            Reread::Unrevoked
        } else {
            Reread::Enabled
        };
        Ok((row, state))
    }

    /// The write's answer of `status` with `body`, checked (the module
    /// docs): the applied operator or credential.
    ///
    /// # Errors
    ///
    /// [`RemoteError::WriteFailed`] with [`ReadFailure::Shape`] for any
    /// other status or shape: exit 5; with
    /// [`ReadFailure::NeverPending`] for a 202.
    pub fn answer(&self, status: u16, body: &[u8]) -> Result<Written, RemoteError> {
        if let Some(failure) = contradicted(Seen::of(status)) {
            return Err(RemoteError::WriteFailed(failure));
        }
        classified(
            (status, body),
            200,
            |value| self.is_applied(value),
            |_| false,
        )
    }

    /// Whether `value` is the row the write applied: the `--operator`
    /// disabled, or the `--credential` of the `--operator` revoked.
    fn is_applied(&self, value: &Value) -> bool {
        let disabled = text(value, "status") == Some("disabled");
        match &self.credential {
            None => {
                Object::is_operator(value)
                    && text(value, "id") == Some(self.operator.as_str())
                    && disabled
            }
            Some(credential) => {
                Object::is_credential(value)
                    && text(value, "id") == Some(credential.as_str())
                    && text(value, "admin_id") == Some(self.operator.as_str())
                    && disabled
                    && matches!(value.member("revoked_at"), Some(Value::Number(_)))
            }
        }
    }
}

/// The failure that a response of the status `seen` (whole, or what was
/// received of it) shows: the 202 (pending), which the service never
/// answers to a narrowing (`service/src/admin_http/operators.rs`,
/// `disable` and `revoke`: `Written::Updated` only),
/// [`ReadFailure::NeverPending`]; else none.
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
/// starts. The checked answer ([`OperatorWrite::answer`]).
///
/// # Errors
///
/// [`RemoteError`]: a refusal (exit 1), a write's unknown outcome
/// ([`RemoteError::is_unknown`], exit 5), else exit 6: nothing was changed.
pub fn write_operator(
    remote: &Remote<'_>,
    write: &OperatorWrite,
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

/// Re-reads the row `write` names at `remote`, after [`write_operator`]
/// was refused `stale_revision`: a second connection, as a read command's
/// ([`read_route`]: the instance read, then the operator's or the
/// credential's `GET`), never a second `PATCH`. The row, of the read's
/// exact shape, and what it shows ([`OperatorWrite::reread`]).
///
/// # Errors
///
/// [`RemoteError`], as a read's: a refusal or another instance is exit 1,
/// any other failure exit 6.
pub fn reread_operator(
    remote: &Remote<'_>,
    write: &OperatorWrite,
    progress: &mut dyn FnMut(Step),
) -> Result<(Object, Reread), RemoteError> {
    let body = read_route(
        remote.tls,
        remote.endpoint,
        remote.server_name,
        remote.instance_id,
        &write.reread_request(),
        remote.waits,
        progress,
    )?;
    write.reread(body.as_bytes())
}

#[cfg(test)]
mod tests;
