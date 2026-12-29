//! The instance security policy's toggle (S9b PR 3;
//! `docs/proposals/operator-cli-remote.md`, "Commands", "HTTP" and "D3
//! gated writes"): `remote instance-security-policy update`, over one
//! connection ([`write_policy`]): the instance read, then the write, the
//! connection's last ([`Session::write`], with `Connection: close`).
//!
//! The write is `PATCH /admin/v1/instance-security-policy` with exactly
//! `{"widening_second_approver":true|false,"expected_revision":N}`, and
//! `"acknowledge_widening":true` for `--acknowledge-widening`. Its answer
//! (`service/src/operation/toggle.rs`): 200
//! `{"result":"applied","object":<policy>}` under single actor mode, else
//! 202 `{"result":"pending","operation":<operation>}` of kind
//! [`POLICY_UPDATE_KIND`]. Turning the second approver off always widens:
//! without `acknowledge_widening` the service refuses it (422
//! `widening_not_acknowledged`) before it writes anything. Turning it on
//! needs no acknowledgement.
//!
//! An applied `object` must be of the policy read's exact shape, its
//! `instance_id` the `--instance-id` (which the same connection's instance
//! read compared with the service's), its `widening_second_approver` the
//! value written and its `revision` the successor of `--expected-revision`
//! ([`ExpectedRevision::successor`], from 1:
//! [`ExpectedRevision::is_stored`]); its `single_actor_mode` is checked for
//! its type only. A pending `operation` must be of the operation read's
//! exact shape, the instance's (`tenant_id` `null`), of the toggle's kind,
//! its `outcome` `pending`, its own `revision` 1, its `expected_revision`
//! the `--expected-revision`, its `plan` (a JSON object's text) exactly the
//! service's two members ([`toggle_plan`]) of the value written. Any other
//! 2xx, or one of another shape, is [`RemoteError::WriteFailed`] with
//! [`ReadFailure::Shape`]: exit 5, the write may have been applied. A
//! response with a 2xx (success) status to the toggle off sent without
//! `--acknowledge-widening`, whole or failed after its status line, is
//! exit 5 of [`ReadFailure::Unacknowledged`]. No error holds a byte of the
//! answer.

use std::fmt;

use super::{
    client::{Deadline, ReadFailure, RemoteError, Session, Step},
    config::{ExpectedRevision, InstanceId},
    decide::Remote,
    dry_run::{self, Change, Expected, Id, Preview},
    http::{Request, Seen},
    json::{self, Value},
    reads::Object,
    source_write::{Written, classified, is_integer, text},
};

/// The kind of the pending operation of the instance security policy's
/// toggle.
pub const POLICY_UPDATE_KIND: &str = "instance_security_policy_update";

/// The toggle of the instance security policy's second approver. `Debug`
/// prints the type's name only.
pub struct PolicyWrite {
    widening_second_approver: bool,
    expected_revision: ExpectedRevision,
    acknowledge_widening: bool,
}

impl fmt::Debug for PolicyWrite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PolicyWrite(..)")
    }
}

impl PolicyWrite {
    /// The toggle of the second approver to `widening_second_approver`
    /// from the policy at `expected_revision`, acknowledged for
    /// `acknowledge_widening`. The policy row is at a revision from 1
    /// ([`ExpectedRevision::is_stored`]): the command line refuses an
    /// `expected_revision` of 0 before any connection.
    #[must_use]
    pub const fn update(
        widening_second_approver: bool,
        expected_revision: ExpectedRevision,
        acknowledge_widening: bool,
    ) -> Self {
        Self {
            widening_second_approver,
            expected_revision,
            acknowledge_widening,
        }
    }

    /// The value written.
    #[must_use]
    pub const fn widening_second_approver(&self) -> bool {
        self.widening_second_approver
    }

    /// Whether the write is the toggle off sent without
    /// `--acknowledge-widening`, which the service refuses before it
    /// writes anything.
    #[must_use]
    pub const fn is_unacknowledged(&self) -> bool {
        !self.widening_second_approver && !self.acknowledge_widening
    }

    /// The write's request.
    pub(crate) fn request(&self) -> Request {
        Request::instance_security_policy_update(
            self.widening_second_approver,
            self.expected_revision,
            self.acknowledge_widening,
        )
    }

    /// What the write's dry run must answer: the policy updated (named by
    /// its `instance_id`, the `--instance-id`), or the operation the toggle
    /// would leave pending, its plan the toggle's of the value written
    /// ([`toggle_plan`]); whatever the mode, the acknowledgement required
    /// exactly when the toggle turns `widening_second_approver` off.
    fn expected(&self) -> Expected<'_> {
        let widening = self.widening_second_approver;
        Expected::applied(vec![Change::Update(
            "instance_security_policy",
            Id::Instance,
        )])
        .or_pending(POLICY_UPDATE_KIND, None, self.expected_revision.get())
        .pending_plan(move |plan| toggle_plan(plan) == Some(widening))
        .acknowledgement(!widening)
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

    /// The write's answer of `status` with `body`, checked against the
    /// instance `instance` (the module docs): applied (the policy) or
    /// pending (the operation).
    ///
    /// # Errors
    ///
    /// [`RemoteError::WriteFailed`] with [`ReadFailure::Shape`] for any
    /// other status or shape: exit 5. Any 2xx to the toggle off sent
    /// without `--acknowledge-widening` is exit 5 of
    /// [`ReadFailure::Unacknowledged`].
    pub fn answer(
        &self,
        status: u16,
        body: &[u8],
        instance: &InstanceId,
    ) -> Result<Written, RemoteError> {
        if let Some(failure) = self.contradicted(Seen::of(status)) {
            return Err(RemoteError::WriteFailed(failure));
        }
        classified(
            (status, body),
            200,
            |value| self.is_applied(value, instance),
            |value| self.is_pending(value),
        )
    }

    /// The failure that a response of the status `seen` (whole, or what
    /// was received of it) shows: any 2xx (success) status to the toggle
    /// off sent without `--acknowledge-widening`, which the service
    /// refuses before it writes anything (422 `widening_not_acknowledged`,
    /// `service/src/operation/toggle.rs`), is
    /// [`ReadFailure::Unacknowledged`], a 202 included (the service refuses
    /// it before it queues anything); else none. A 202 to the toggle on, or
    /// to an acknowledged toggle off, is not one: the service queues either
    /// whenever the instance is not in single actor mode.
    const fn contradicted(&self, seen: Seen) -> Option<ReadFailure> {
        match seen {
            Seen::Success | Seen::Pending if self.is_unacknowledged() => {
                Some(ReadFailure::Unacknowledged)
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

    /// Whether `value` is the policy the write applied: of the instance
    /// `instance`, its `widening_second_approver` the value written, at the
    /// successor of `--expected-revision` (which, below the row's 1
    /// ([`ExpectedRevision::is_stored`]) or without a successor, cannot
    /// have been applied).
    fn is_applied(&self, value: &Value, instance: &InstanceId) -> bool {
        Object::is_policy(value, Some(instance))
            && value.member("widening_second_approver")
                == Some(&Value::Bool(self.widening_second_approver))
            && self.expected_revision.is_stored()
            && self
                .expected_revision
                .successor()
                .is_some_and(|revision| is_integer(value, "revision", revision))
    }

    /// Whether `value` is the pending operation of the write, as the
    /// service inserts it: the instance's, of [`POLICY_UPDATE_KIND`],
    /// `outcome` `pending`, its own `revision` 1, its `expected_revision`
    /// the `--expected-revision` (from 1), its `plan` the toggle's of the
    /// value written ([`toggle_plan`]).
    fn is_pending(&self, value: &Value) -> bool {
        Object::is_operation(value, None)
            && text(value, "kind") == Some(POLICY_UPDATE_KIND)
            && text(value, "outcome") == Some("pending")
            && is_integer(value, "revision", 1)
            && self.expected_revision.is_stored()
            && is_integer(value, "expected_revision", self.expected_revision.get())
            && text(value, "plan").and_then(toggle_plan) == Some(self.widening_second_approver)
    }
}

/// The value of `widening_second_approver` of a toggle's plan, the text
/// `plan`, when it is exactly the service's two members
/// (`service/src/operation/toggle.rs`, `TogglePlan`): a non-empty
/// `requester_credential_id` (the requester's, compared with nothing) and
/// `widening_second_approver`, `true` or `false`; else `None`.
pub(super) fn toggle_plan(plan: &str) -> Option<bool> {
    let Some(Value::Object(members)) = json::parse(plan.as_bytes()) else {
        return None;
    };
    match <[_; 2]>::try_from(members).ok()? {
        [
            (requester, Value::String(credential)),
            (widening, Value::Bool(value)),
        ] if requester == "requester_credential_id"
            && !credential.is_empty()
            && widening == "widening_second_approver" =>
        {
            Some(value)
        }
        _ => None,
    }
}

/// Sends `write` at `remote` over one connection: the instance read, then
/// the write with `Connection: close`. `progress` is told each step as it
/// starts. The checked answer ([`PolicyWrite::answer`]).
///
/// # Errors
///
/// [`RemoteError`]: a refusal (exit 1), a write's unknown outcome
/// ([`RemoteError::is_unknown`], exit 5), else exit 6: nothing was changed.
pub fn write_policy(
    remote: &Remote<'_>,
    write: &PolicyWrite,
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
    write.answer(status, answer.as_bytes(), remote.instance_id)
}

#[cfg(test)]
mod tests;
