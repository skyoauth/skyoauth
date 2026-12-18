//! The keyset version writes (S9b PR 2b;
//! `docs/proposals/operator-cli-remote.md`, "Commands", "HTTP" and "D3
//! gated writes"): `remote keyset-versions create`, `enable` and
//! `disable`, each over one connection ([`write_keyset`]): the instance
//! read, then the write, the connection's last ([`Session::write`], with
//! `Connection: close`).
//!
//! - A create: `POST /admin/v1/tenants/{tenant}/keysets/{keyset}/versions`,
//!   its body the `--body` file as [`super::body`] checks it, at most
//!   [`MAX_KEYSET_BODY_BYTES`](super::body::MAX_KEYSET_BODY_BYTES) with
//!   `"acknowledge_widening":true` appended for `--acknowledge-widening`.
//!   Its answer: 201 `{"result":"applied","object":<version>}` or 202
//!   `{"result":"pending","operation":<operation>}` of kind
//!   [`KEYSET_CREATE_KIND`].
//! - An enable: `PATCH .../versions/{version}` with exactly
//!   `{"status":"enabled","expected_revision":N}`, and
//!   `"acknowledge_widening":true` for the flag. Its answer: 200 applied or
//!   202 pending of kind [`KEYSET_ENABLE_KIND`].
//! - A disable: the same `PATCH` with exactly
//!   `{"status":"disabled","expected_revision":N}`, never gated and never
//!   acknowledged: its answer is 200 applied only.
//!
//! An applied `object` must be of the keyset version read's exact shape
//! and window, its `tenant_id` the `--tenant`, its `keyset_id` the
//! `--keyset`, its `id` the `--version` (an enable, a disable), its
//! `status` the one written (an enable, a disable), its `revision` the one
//! the service writes: 1 for a create, the successor of
//! `--expected-revision` ([`ExpectedRevision::successor`]) for an enable
//! and a disable. A pending `operation` must be of the operation read's
//! exact shape, its `tenant_id` the `--tenant`, of the write's kind, its
//! `outcome` `pending`, its own `revision` 1, its `expected_revision` 0
//! for a create and `--expected-revision` for an enable, its `plan` (a
//! JSON object's text) of `keyset_id` `--keyset` and, for an enable,
//! `version_id` `--version`. Any other 2xx, or one of another shape, is
//! [`RemoteError::WriteFailed`] with
//! [`ReadFailure::Shape`](super::client::ReadFailure::Shape): exit 5, the
//! write may have been applied. No error holds a byte of the body, of the
//! answer or of the command line.

use std::fmt;

use super::{
    body::{BodyError, keyset_body},
    client::{Deadline, RemoteError, Session, Step},
    config::{ExpectedRevision, PathValue},
    decide::Remote,
    http::Request,
    json::{self, Value},
    reads::Object,
    source_write::{Written, classified, is_integer, text},
};

/// The kind of the pending operation of a keyset version create.
pub const KEYSET_CREATE_KIND: &str = "trust_keyset_version_create";
/// The kind of the pending operation of a keyset version enable.
pub const KEYSET_ENABLE_KIND: &str = "trust_keyset_version_enable";

/// Which keyset version write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeysetVerb {
    /// `remote keyset-versions create`.
    Create,
    /// `remote keyset-versions enable`.
    Enable,
    /// `remote keyset-versions disable`.
    Disable,
}

/// One keyset version write of the keyset `keyset` of `tenant`, its body
/// built and checked. `Debug` prints the type's name only.
pub struct KeysetWrite {
    tenant: PathValue,
    keyset: PathValue,
    target: Target,
}

impl fmt::Debug for KeysetWrite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeysetWrite(..)")
    }
}

/// What the write sends.
enum Target {
    /// A create, its body.
    Create { body: Vec<u8> },
    /// The enable (`enabled`) or the disable of `version`.
    Status {
        version: PathValue,
        enabled: bool,
        expected_revision: ExpectedRevision,
        acknowledge_widening: bool,
    },
}

impl KeysetWrite {
    /// The create of a version of the keyset `keyset` of `tenant` from the
    /// `--body` file `file`, `"acknowledge_widening":true` appended for
    /// `acknowledge_widening`.
    ///
    /// # Errors
    ///
    /// [`BodyError`]: nothing is sent.
    pub fn create(
        tenant: PathValue,
        keyset: PathValue,
        file: &[u8],
        acknowledge_widening: bool,
    ) -> Result<Self, BodyError> {
        let body = keyset_body(file, acknowledge_widening)?;
        Ok(Self {
            tenant,
            keyset,
            target: Target::Create { body },
        })
    }

    /// The enable of the version `version` of the keyset `keyset` of
    /// `tenant`, acknowledged for `acknowledge_widening`. A stored version
    /// is at a revision from 1 ([`ExpectedRevision::is_stored`]): the
    /// command line refuses an `expected_revision` of 0 before any
    /// connection.
    #[must_use]
    pub const fn enable(
        tenant: PathValue,
        keyset: PathValue,
        version: PathValue,
        expected_revision: ExpectedRevision,
        acknowledge_widening: bool,
    ) -> Self {
        Self {
            tenant,
            keyset,
            target: Target::Status {
                version,
                enabled: true,
                expected_revision,
                acknowledge_widening,
            },
        }
    }

    /// The disable of the version `version` of the keyset `keyset` of
    /// `tenant`: never acknowledged. As for [`Self::enable`], the command
    /// line refuses an `expected_revision` of 0.
    #[must_use]
    pub const fn disable(
        tenant: PathValue,
        keyset: PathValue,
        version: PathValue,
        expected_revision: ExpectedRevision,
    ) -> Self {
        Self {
            tenant,
            keyset,
            target: Target::Status {
                version,
                enabled: false,
                expected_revision,
                acknowledge_widening: false,
            },
        }
    }

    /// Which write.
    #[must_use]
    pub const fn verb(&self) -> KeysetVerb {
        match self.target {
            Target::Create { .. } => KeysetVerb::Create,
            Target::Status { enabled: true, .. } => KeysetVerb::Enable,
            Target::Status { enabled: false, .. } => KeysetVerb::Disable,
        }
    }

    /// The write's request.
    pub(crate) fn request(&self) -> Request {
        let (tenant, keyset) = (&self.tenant, &self.keyset);
        match &self.target {
            Target::Create { body } => Request::keyset_version_create(tenant, keyset, body.clone()),
            Target::Status {
                version,
                enabled,
                expected_revision,
                acknowledge_widening,
            } => Request::keyset_version_patch(
                tenant,
                keyset,
                version,
                *enabled,
                *expected_revision,
                *acknowledge_widening,
            ),
        }
    }

    /// The write's answer of `status` with `body`, checked (the module
    /// docs): applied (the version) or pending (the operation).
    ///
    /// # Errors
    ///
    /// [`RemoteError::WriteFailed`] with
    /// [`ReadFailure::Shape`](super::client::ReadFailure::Shape) for any
    /// other status or shape: exit 5.
    pub fn answer(&self, status: u16, body: &[u8]) -> Result<Written, RemoteError> {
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

    /// Whether `value` is the version the write applied, at the revision
    /// the service writes: 1 for a create (a new row; its `id` is the
    /// server's), one more than `--expected-revision` for an enable and a
    /// disable, of the status written. An expected revision with no
    /// successor cannot have been applied.
    fn is_applied(&self, value: &Value) -> bool {
        if !Object::is_keyset_version_in(value, &self.tenant, &self.keyset) {
            return false;
        }
        match &self.target {
            Target::Create { .. } => is_integer(value, "revision", 1),
            Target::Status {
                version,
                enabled,
                expected_revision,
                ..
            } => {
                let status = if *enabled { "enabled" } else { "disabled" };
                text(value, "id") == Some(version.as_str())
                    && text(value, "status") == Some(status)
                    && expected_revision
                        .successor()
                        .is_some_and(|revision| is_integer(value, "revision", revision))
            }
        }
    }

    /// Whether `value` is the pending operation of the write, as the
    /// service inserts it: of the write's kind, `outcome` `pending`, its
    /// own `revision` 1, its `expected_revision` 0 for a create (no target
    /// revision) and `--expected-revision` for an enable, whose `plan` (a
    /// JSON object's text) has the `keyset_id` `--keyset` and, for an
    /// enable, the `version_id` `--version`. A disable is never gated.
    fn is_pending(&self, value: &Value) -> bool {
        if !Object::is_operation(value, Some(&self.tenant))
            || text(value, "outcome") != Some("pending")
            || !is_integer(value, "revision", 1)
        {
            return false;
        }
        let (kind, expected_revision, version) = match &self.target {
            Target::Create { .. } => (KEYSET_CREATE_KIND, 0, None),
            Target::Status {
                version,
                enabled: true,
                expected_revision,
                ..
            } => (KEYSET_ENABLE_KIND, expected_revision.get(), Some(version)),
            Target::Status { enabled: false, .. } => return false,
        };
        let plan = text(value, "plan").and_then(|plan| json::parse(plan.as_bytes()));
        text(value, "kind") == Some(kind)
            && is_integer(value, "expected_revision", expected_revision)
            && plan.is_some_and(|plan| {
                text(&plan, "keyset_id") == Some(self.keyset.as_str())
                    && version
                        .is_none_or(|version| text(&plan, "version_id") == Some(version.as_str()))
            })
    }
}

/// Sends `write` at `remote` over one connection: the instance read, then
/// the write with `Connection: close`. `progress` is told each step as it
/// starts. The checked answer ([`KeysetWrite::answer`]).
///
/// # Errors
///
/// [`RemoteError`]: a refusal (exit 1), a write's unknown outcome
/// ([`RemoteError::is_unknown`], exit 5), else exit 6: nothing was changed.
pub fn write_keyset(
    remote: &Remote<'_>,
    write: &KeysetWrite,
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
    let (status, answer) = session.write(&write.request(), progress)?;
    write.answer(status, answer.as_bytes())
}

#[cfg(test)]
mod tests;
