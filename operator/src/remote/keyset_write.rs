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
//! `status` the one written (an enable, a disable) or the body's (a
//! create, with its `effective_at` and `expires_at`: the service copies
//! them), its `revision` the one the service writes: 1 for a create, the
//! successor of `--expected-revision` ([`ExpectedRevision::successor`],
//! from 1: [`ExpectedRevision::is_stored`]) for an enable and a disable. A
//! pending `operation` must be of the operation read's exact shape, its
//! `tenant_id` the `--tenant`, of the write's kind, its `outcome`
//! `pending`, its own `revision` 1, its `expected_revision` 0 for a create
//! and `--expected-revision` for an enable, its `plan` (a JSON object's
//! text) of `keyset_id` `--keyset` and, for an enable, `version_id`
//! `--version`, for a create the body's status and window. Any other 2xx,
//! or one of another shape, is [`RemoteError::WriteFailed`] with
//! [`ReadFailure::Shape`]: exit 5, the write may have been applied. A
//! response with a 2xx (success) status to a write the service refuses
//! before it writes anything, whole or failed after its status line, is
//! exit 5 of that refusal: [`ReadFailure::Unacknowledged`] for a create or
//! an enable sent without `--acknowledge-widening`,
//! [`ReadFailure::Unaccepted`] for a create whose body lacks its
//! `status`, `effective_at` or `expires_at`, or holds one in a form the
//! service refuses (the body is sent all the same: the service's 400 is
//! the answer). The 202 (pending) status to a disable, which the service
//! applies at once and never queues, whole or failed after its status, is
//! exit 5 of [`ReadFailure::NeverPending`]; a status cut off
//! before its digits tell it is 202 (`HTTP/1.1 20`) is not one.
//! No error holds a byte of the body, of the answer or of the command
//! line.
//!
//! An approve of either gated kind reads the operation's plan exactly
//! ([`KeysetPlan`], [`super::decide`]): its answer's version must be the
//! plan's `version_id` of the plan's `keyset_id`. A pending write's
//! answer reads its plan's members by name only, as above.

use std::fmt;

use super::{
    body::{BodyError, Copied, keyset_body},
    client::{Deadline, ReadFailure, RemoteError, Session, Step},
    config::{ExpectedRevision, PathValue},
    decide::Remote,
    dry_run::{self, Expected, Preview},
    http::{Request, Seen},
    json::{self, Value},
    reads::{self, MAX_ID_BYTES, Object, is_stored_id},
    source_write::{Written, classified, is_integer, text},
};

/// The kind of the pending operation of a keyset version create.
pub const KEYSET_CREATE_KIND: &str = "trust_keyset_version_create";
/// The kind of the pending operation of a keyset version enable.
pub const KEYSET_ENABLE_KIND: &str = "trust_keyset_version_enable";

/// The members of a create's plan in their canonical order
/// (`service/src/operation/keyset_plan.rs`, `CreatePlan`).
const CREATE_PLAN: [&str; 10] = [
    "allowed_algorithms",
    "effective_at_us",
    "expires_at_us",
    "fingerprint",
    "keyset_id",
    "provenance",
    "public_jwks",
    "requester_credential_id",
    "status",
    "version_id",
];

/// The members of an enable's plan in their canonical order (the same
/// file, `EnablePlan`).
const ENABLE_PLAN: [&str; 4] = [
    "fingerprint",
    "keyset_id",
    "requester_credential_id",
    "version_id",
];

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
    /// A create, its body, whether it is acknowledged, and the members of
    /// the file the service copies into the version, which its answer
    /// must hold ([`keyset_body`]; `None` for a body the service refuses).
    Create {
        body: Vec<u8>,
        acknowledge_widening: bool,
        copied: Option<Copied>,
    },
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
        let (body, copied) = keyset_body(file, acknowledge_widening)?;
        Ok(Self {
            tenant,
            keyset,
            target: Target::Create {
                body,
                acknowledge_widening,
                copied,
            },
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
            Target::Create { body, .. } => {
                Request::keyset_version_create(tenant, keyset, body.clone())
            }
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

    /// What the write's dry run must answer: the version created (its
    /// `public_jwks` in no object) or the `--version` updated, or the
    /// operation a create or an enable (a disable is never gated) would
    /// leave pending.
    fn expected(&self) -> Expected<'_> {
        let tenant = Some(&self.tenant);
        match &self.target {
            Target::Create { .. } => Expected::create("trust_keyset_version")
                .not_shown(&["public_jwks"])
                .or_pending(KEYSET_CREATE_KIND, tenant, 0),
            Target::Status {
                version,
                enabled: true,
                expected_revision,
                ..
            } => Expected::update("trust_keyset_version", version).or_pending(
                KEYSET_ENABLE_KIND,
                tenant,
                expected_revision.get(),
            ),
            Target::Status { version, .. } => Expected::update("trust_keyset_version", version),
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
    /// docs): applied (the version) or pending (the operation).
    ///
    /// # Errors
    ///
    /// [`RemoteError::WriteFailed`] with [`ReadFailure::Shape`] for any
    /// other status or shape: exit 5. Any 2xx to a write the service
    /// refuses before it writes anything is exit 5 too, of that refusal's
    /// failure: [`ReadFailure::Unacknowledged`] for a create or an enable
    /// sent without `--acknowledge-widening`, else
    /// [`ReadFailure::Unaccepted`] for a create whose body lacks its
    /// `status`, `effective_at` or `expires_at` in the form the service
    /// takes; and a 202 to a disable (never gated) is exit 5 of
    /// [`ReadFailure::NeverPending`].
    pub fn answer(&self, status: u16, body: &[u8]) -> Result<Written, RemoteError> {
        if let Some(failure) = self.contradicted(Seen::of(status)) {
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

    /// Why the service refuses this write before it writes anything, if
    /// it does, so that a 2xx (success) status to it contradicts the
    /// service: [`ReadFailure::Unacknowledged`] for a create or an enable
    /// sent without `--acknowledge-widening` (422
    /// `widening_not_acknowledged`, `service/src/trust/keyset.rs`, the
    /// gate), else [`ReadFailure::Unaccepted`] for a create whose body
    /// lacks a member the service copies, or holds one in a form it
    /// refuses (400 `invalid_request`, [`keyset_body`]).
    const fn refused(&self) -> Option<ReadFailure> {
        match self.target {
            Target::Create {
                acknowledge_widening: false,
                ..
            }
            | Target::Status {
                enabled: true,
                acknowledge_widening: false,
                ..
            } => Some(ReadFailure::Unacknowledged),
            Target::Create { copied: None, .. } => Some(ReadFailure::Unaccepted),
            Target::Create { .. } | Target::Status { .. } => None,
        }
    }

    /// The failure that a response of the status `seen` (whole, or what
    /// was received of it) shows: for a write the service refuses
    /// ([`Self::refused`]), any 2xx (success) status, that refusal's; for
    /// a disable, which the service applies at once and never queues
    /// (`service/src/admin_http/keysets.rs`, `update`) and which takes no
    /// flag, the 202 (pending), [`ReadFailure::NeverPending`]; else none.
    const fn contradicted(&self, seen: Seen) -> Option<ReadFailure> {
        match (self.refused(), seen) {
            (Some(failure), Seen::Success | Seen::Pending) => Some(failure),
            (None, Seen::Pending)
                if matches!(self.target, Target::Status { enabled: false, .. }) =>
            {
                Some(ReadFailure::NeverPending)
            }
            _ => None,
        }
    }

    /// The failure `error` of the write once sent, `seen` what its
    /// response had shown of its status ([`Session::write_seen`]): a status
    /// that contradicts the service ([`Self::contradicted`]) whatever failed
    /// after it (a 204, a cut-off, a body over the cap) is that failure,
    /// exit 5 as any; else `error`.
    fn failed(&self, error: RemoteError, seen: Seen) -> RemoteError {
        self.contradicted(seen)
            .map_or(error, RemoteError::WriteFailed)
    }

    /// Whether `value` is the version the write applied, at the revision
    /// the service writes: 1 for a create (a new row; its `id` is the
    /// server's), its `status`, `effective_at` and `expires_at` the body's
    /// (the service copies them; all three are required, [`keyset_body`]);
    /// one more than `--expected-revision` for an enable and a disable, of
    /// the status written. An expected revision with no successor, or
    /// below a stored version's 1 ([`ExpectedRevision::is_stored`]), cannot
    /// have been applied.
    fn is_applied(&self, value: &Value) -> bool {
        if !Object::is_keyset_version_in(value, &self.tenant, &self.keyset) {
            return false;
        }
        match &self.target {
            Target::Create { copied, .. } => {
                is_integer(value, "revision", 1)
                    && copied.as_ref().is_some_and(|copied| {
                        copied
                            .iter()
                            .all(|(name, copied)| value.member(name) == Some(copied))
                    })
            }
            Target::Status {
                version,
                enabled,
                expected_revision,
                ..
            } => {
                let status = if *enabled { "enabled" } else { "disabled" };
                expected_revision.is_stored()
                    && text(value, "id") == Some(version.as_str())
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
    /// enable, the `version_id` `--version`; for a create, the body's
    /// `status`, `effective_at` and `expires_at` (all three, [`keyset_body`])
    /// as the plan's `status`, `effective_at_us` and `expires_at_us`
    /// (`service/src/operation/keyset_plan.rs`). An enable's
    /// `--expected-revision` is a stored version's, from 1
    /// ([`ExpectedRevision::is_stored`]). A disable is never gated.
    fn is_pending(&self, value: &Value) -> bool {
        if !Object::is_operation(value, Some(&self.tenant))
            || text(value, "outcome") != Some("pending")
            || !is_integer(value, "revision", 1)
        {
            return false;
        }
        let (kind, expected_revision, version, copied) = match &self.target {
            Target::Create {
                copied: Some(copied),
                ..
            } => (KEYSET_CREATE_KIND, 0, None, &copied[..]),
            Target::Create { copied: None, .. } => return false,
            Target::Status {
                version,
                enabled: true,
                expected_revision,
                ..
            } if expected_revision.is_stored() => (
                KEYSET_ENABLE_KIND,
                expected_revision.get(),
                Some(version),
                &[][..],
            ),
            Target::Status { .. } => return false,
        };
        let plan = text(value, "plan").and_then(|plan| json::parse(plan.as_bytes()));
        text(value, "kind") == Some(kind)
            && is_integer(value, "expected_revision", expected_revision)
            && plan.is_some_and(|plan| {
                text(&plan, "keyset_id") == Some(self.keyset.as_str())
                    && version
                        .is_none_or(|version| text(&plan, "version_id") == Some(version.as_str()))
                    && copied.iter().all(|(name, copied)| {
                        let planned = match *name {
                            "effective_at" => "effective_at_us",
                            "expires_at" => "expires_at_us",
                            other => other,
                        };
                        plan.member(planned) == Some(copied)
                    })
            })
    }
}

/// The plan of a keyset version operation, either kind
/// (`service/src/operation/keyset_plan.rs`, `CreatePlan` and
/// `EnablePlan`).
pub(super) struct KeysetPlan {
    version_id: String,
    keyset_id: String,
}

impl KeysetPlan {
    /// The plan of the text `plan` of an operation of `kind` when it is
    /// exactly the service's members of that kind in their canonical
    /// order, each of its JSON type ([`is_plan_member`]); else `None`, as
    /// for any other kind.
    pub(super) fn parse(plan: &str, kind: &str) -> Option<Self> {
        let names: &[&str] = match kind {
            KEYSET_CREATE_KIND => &CREATE_PLAN,
            KEYSET_ENABLE_KIND => &ENABLE_PLAN,
            _ => return None,
        };
        let Some(Value::Object(members)) = json::parse(plan.as_bytes()) else {
            return None;
        };
        let typed = members.len() == names.len()
            && members
                .iter()
                .zip(names)
                .all(|((name, value), expected)| name == expected && is_plan_member(name, value));
        if !typed {
            return None;
        }
        let id = |name| json::member_in(&members, name).and_then(Value::as_str);
        Some(Self {
            version_id: id("version_id")?.to_owned(),
            keyset_id: id("keyset_id")?.to_owned(),
        })
    }

    /// Whether the keyset version `object` (of the version's shape) is the
    /// plan's: its `id` the plan's `version_id`, its `keyset_id` the
    /// plan's. Nothing else of the plan is compared. An approve's object
    /// ([`super::decide`]).
    pub(super) fn is_version(&self, object: &Value) -> bool {
        text(object, "id") == Some(self.version_id.as_str())
            && text(object, "keyset_id") == Some(self.keyset_id.as_str())
    }
}

/// Whether `value` is of the type of a keyset plan's member `name`, with
/// the column's bounds where the client has them: `version_id`,
/// `keyset_id` and `requester_credential_id` (the requester's admin
/// credential ID, compared with nothing) each a stored ID
/// ([`is_stored_id`], at most [`MAX_ID_BYTES`]); `status` `enabled` or
/// `disabled`; `effective_at_us` an integer and `expires_at_us` an integer
/// or `null` ([`reads::is_integer`]); `allowed_algorithms` a non-empty
/// array of strings; `fingerprint`, `public_jwks` and `provenance` strings
/// (the service's text, not decoded).
fn is_plan_member(name: &str, value: &Value) -> bool {
    match (name, value) {
        ("version_id" | "keyset_id" | "requester_credential_id", Value::String(id)) => {
            is_stored_id(id, MAX_ID_BYTES)
        }
        ("status", Value::String(status)) => matches!(status.as_str(), "enabled" | "disabled"),
        ("effective_at_us" | "expires_at_us", Value::Number(number)) => reads::is_integer(number),
        ("expires_at_us", Value::Null)
        | ("fingerprint" | "public_jwks" | "provenance", Value::String(_)) => true,
        ("allowed_algorithms", Value::Array(names)) => {
            !names.is_empty() && names.iter().all(|name| matches!(name, Value::String(_)))
        }
        _ => false,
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
    let (status, answer) = session
        .write_seen(&write.request(), progress)
        .map_err(|(error, seen)| write.failed(error, seen))?;
    write.answer(status, answer.as_bytes())
}

#[cfg(test)]
mod tests;
