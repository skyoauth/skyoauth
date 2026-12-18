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
//! failed after it, is exit 5 of [`ReadFailure::UnacknowledgedPending`]:
//! the service applies both at once and never queues either. No error
//! holds a byte of the body, of the answer or of the command line.

use std::fmt;

use super::{
    client::{Deadline, ReadFailure, RemoteError, Session, Step},
    config::PathValue,
    decide::Remote,
    http::{Request, Seen},
    json::Value,
    reads::Object,
    source_write::{Written, classified, text},
};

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

    /// The write's answer of `status` with `body`, checked (the module
    /// docs): the applied operator or credential.
    ///
    /// # Errors
    ///
    /// [`RemoteError::WriteFailed`] with [`ReadFailure::Shape`] for any
    /// other status or shape: exit 5; with
    /// [`ReadFailure::UnacknowledgedPending`] for a 202.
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
/// [`ReadFailure::UnacknowledgedPending`]; else none.
fn contradicted(seen: Seen) -> Option<ReadFailure> {
    (seen == Seen::Pending).then_some(ReadFailure::UnacknowledgedPending)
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

#[cfg(test)]
mod tests;
