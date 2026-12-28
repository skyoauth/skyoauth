//! The trust source writes (S9b PR 1b-b;
//! `docs/proposals/operator-cli-remote.md`, "Commands", "HTTP" and "D3
//! gated writes"): `remote trust-sources create`, `update` and `disable`,
//! each over one connection ([`write_source`]): the instance read, then
//! the write, the connection's last ([`Session::write`], with
//! `Connection: close`).
//!
//! - A create: `POST /admin/v1/tenants/{tenant}/trust-sources`, its body
//!   the `--body` file as [`super::body`] checks it, with
//!   `"acknowledge_widening":true` appended for `--acknowledge-widening`.
//!   Its answer: 201 `{"result":"applied","object":<source>}` or 202
//!   `{"result":"pending","operation":<operation>}` of kind
//!   `trust_source_create`, only with the flag.
//! - An update: `PATCH .../trust-sources/{source}`, its body the file with
//!   `"expected_revision":N` and, for the flag, `"acknowledge_widening":true`
//!   appended. Its answer: 200 applied or (only with the flag) 202 pending
//!   of kind `trust_source_update`, the operation's `expected_revision`
//!   the `--expected-revision`.
//! - A disable: the same `PATCH` with exactly
//!   `{"status":"disabled","expected_revision":N}`, never gated: its answer
//!   is 200 applied only.
//!
//! An applied `object` must be of the trust source read's exact shape, its
//! `tenant_id` the `--tenant`, its `id` the `--source` (an update, a
//! disable), its `status` `disabled` (a disable), its `proof_bounds` an
//! object (a create and an update's full replacement: the service answers
//! the bounds it stored), or `null` only in the answer of the short
//! disable (`disable`, or an update whose body file is exactly
//! `{"status":"disabled"}`, without `--acknowledge-widening`), a disabled
//! source whose stored bounds the service cannot render, its `revision`
//! the one the service writes: 1 for a
//! create, `--expected-revision` plus one for an update and a disable
//! (from 1: [`ExpectedRevision::is_stored`]), and its `name`, `kind` (a
//! create's), `exact_issuer` and `status` each the body's, where the body
//! holds that member as a string ([`Sent`]: the service copies them; no
//! other member is compared). A pending `operation` must be
//! of the operation read's exact shape, its `tenant_id` the `--tenant`, of
//! the write's kind, its `outcome` `pending`, its own `revision` 1 (a new
//! operation), its `expected_revision` 0 for a create and
//! `--expected-revision` (from 1) for an update, its `plan` a JSON
//! object's text: an
//! update's of `source_id` `--source`, a create's of the `name`, `kind`,
//! `exact_issuer` and `status` the body holds as strings ([`Sent`], as the
//! service copies them into the plan; an update's plan is not compared
//! with the body). Each revision is
//! compared as the exact integer, so a negative one never fits. Applied
//! versus pending is decided by the answer's shape and status alone (D3), never
//! by the write. Any other 2xx, or one of another shape, is
//! [`RemoteError::WriteFailed`] with [`ReadFailure::Shape`]: exit 5, the
//! write may have been applied. A status the service never answers to a
//! write sent without `--acknowledge-widening`, whole or failed after it,
//! contradicts it: exit 5 of [`ReadFailure::Unacknowledged`] for any 2xx
//! to a create (the service refuses every unacknowledged create, 422
//! `widening_not_acknowledged`) or to an update whose body sends the
//! status `enabled` (every such update widens), of
//! [`ReadFailure::UnacknowledgedPending`] for the 202 to any other update
//! (it applies a disable-only update at once and refuses any other
//! unacknowledged update). The 202 to a disable, which takes no flag and
//! which the service applies at once, whole or failed after it, is exit 5
//! of [`ReadFailure::NeverPending`]. A 200 to such an
//! update is the service's, and a status cut off before its digits tell it
//! is 202 (`HTTP/1.1 20`) may be a 200: neither contradicts it. No error
//! holds a byte of the body, of the answer or of the command line.

use std::fmt;

use super::{
    body::{BodyError, Sent, create_body, update_body},
    client::{Deadline, ReadFailure, RemoteError, Session, Step},
    config::{ExpectedRevision, PathValue},
    decide::{Remote, has_bounds},
    dry_run::{self, Expected, Preview},
    http::{Request, Seen},
    json::{self, Value},
    reads::Object,
};

/// The kind of the pending operation of a trust source create.
pub const CREATE_KIND: &str = "trust_source_create";
/// The kind of the pending operation of a trust source update.
pub const UPDATE_KIND: &str = "trust_source_update";

/// Which trust source write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SourceVerb {
    /// `remote trust-sources create`.
    Create,
    /// `remote trust-sources update`.
    Update,
    /// `remote trust-sources disable`.
    Disable,
}

/// One trust source write of `tenant`, its body built and checked.
/// `Debug` prints the type's name only.
pub struct SourceWrite {
    tenant: PathValue,
    target: Target,
}

impl fmt::Debug for SourceWrite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SourceWrite(..)")
    }
}

/// What the write sends.
enum Target {
    /// A create, its body, what it sends that the service copies
    /// ([`Sent`]), and whether it carries the acknowledgement.
    Create {
        body: Vec<u8>,
        sent: Sent,
        acknowledge_widening: bool,
    },
    /// An update of `source`, its body (the revision appended to it),
    /// whether that body is the service's short disable ([`update_body`]),
    /// what it sends that the service copies ([`Sent`]), and whether it
    /// carries the acknowledgement.
    Update {
        source: PathValue,
        expected_revision: ExpectedRevision,
        body: Vec<u8>,
        short_disable: bool,
        sent: Sent,
        acknowledge_widening: bool,
    },
    /// The short disable of `source`.
    Disable {
        source: PathValue,
        expected_revision: ExpectedRevision,
    },
}

/// The answer of a trust source write, or of a keyset version write
/// ([`KeysetWrite`](super::KeysetWrite)): one of these two (public-api
/// API-158 and API-159), a closed set.
#[derive(Debug)]
pub enum Written {
    /// The write applied: the trust source (or the keyset version) as the
    /// answer's `object` holds it (201 for a create, 200 for an update, an
    /// enable or a disable).
    Applied(Object),
    /// The write waits for a second approver, nothing applied (202): the
    /// pending operation.
    Pending(Object),
}

impl SourceWrite {
    /// The create of a trust source of `tenant` from the `--body` file
    /// `file`, `"acknowledge_widening":true` appended for
    /// `acknowledge_widening`.
    ///
    /// # Errors
    ///
    /// [`BodyError`]: nothing is sent.
    pub fn create(
        tenant: PathValue,
        file: &[u8],
        acknowledge_widening: bool,
    ) -> Result<Self, BodyError> {
        let (body, sent) = create_body(file, acknowledge_widening)?;
        Ok(Self {
            tenant,
            target: Target::Create {
                body,
                sent,
                acknowledge_widening,
            },
        })
    }

    /// The update of the trust source `source` of `tenant` from the
    /// `--body` file `file`, `"expected_revision":N` appended, then
    /// `"acknowledge_widening":true` for `acknowledge_widening`. A stored
    /// source is at a revision from 1 ([`ExpectedRevision::is_stored`]): the
    /// command line refuses an `expected_revision` of 0 before any
    /// connection.
    ///
    /// # Errors
    ///
    /// [`BodyError`]: nothing is sent.
    pub fn update(
        tenant: PathValue,
        source: PathValue,
        file: &[u8],
        expected_revision: ExpectedRevision,
        acknowledge_widening: bool,
    ) -> Result<Self, BodyError> {
        let (body, short_disable, sent) =
            update_body(file, expected_revision, acknowledge_widening)?;
        Ok(Self {
            tenant,
            target: Target::Update {
                source,
                expected_revision,
                body,
                short_disable,
                sent,
                acknowledge_widening,
            },
        })
    }

    /// The short disable of the trust source `source` of `tenant`. As for
    /// [`Self::update`], the command line refuses an `expected_revision` of
    /// 0.
    #[must_use]
    pub const fn disable(
        tenant: PathValue,
        source: PathValue,
        expected_revision: ExpectedRevision,
    ) -> Self {
        Self {
            tenant,
            target: Target::Disable {
                source,
                expected_revision,
            },
        }
    }

    /// Which write.
    #[must_use]
    pub const fn verb(&self) -> SourceVerb {
        match self.target {
            Target::Create { .. } => SourceVerb::Create,
            Target::Update { .. } => SourceVerb::Update,
            Target::Disable { .. } => SourceVerb::Disable,
        }
    }

    /// The write's request.
    pub(crate) fn request(&self) -> Request {
        let tenant = &self.tenant;
        match &self.target {
            Target::Create { body, .. } => Request::trust_source_create(tenant, body.clone()),
            Target::Update { source, body, .. } => {
                Request::trust_source_update(tenant, source, body.clone())
            }
            Target::Disable {
                source,
                expected_revision,
            } => Request::trust_source_disable(tenant, source, *expected_revision),
        }
    }

    /// What the write's dry run must answer: the source created or the
    /// `--source` updated, or the operation a create or an update (but the
    /// short disable, never gated) would leave pending.
    fn expected(&self) -> Expected<'_> {
        let tenant = Some(&self.tenant);
        match &self.target {
            Target::Create { .. } => {
                Expected::create("trust_source").or_pending(CREATE_KIND, tenant, 0)
            }
            Target::Update {
                source,
                expected_revision,
                short_disable,
                ..
            } => {
                let update = Expected::update("trust_source", source);
                if *short_disable {
                    update
                } else {
                    update.or_pending(UPDATE_KIND, tenant, expected_revision.get())
                }
            }
            Target::Disable { source, .. } => Expected::update("trust_source", source),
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
    /// docs): applied (the source) or pending (the operation).
    ///
    /// # Errors
    ///
    /// [`RemoteError::WriteFailed`] with [`ReadFailure::Shape`] for any
    /// other status or shape: exit 5. Exit 5 too, without
    /// `--acknowledge-widening`: any 2xx to a create, or to an update to
    /// the status `enabled`, is [`ReadFailure::Unacknowledged`], a 202 to
    /// another update [`ReadFailure::UnacknowledgedPending`]; a 202 to a
    /// disable is exit 5 of [`ReadFailure::NeverPending`].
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
            |value| self.is_pending(value),
        )
    }

    /// The failure that a response of the status `seen` (whole, or what
    /// was received of it) shows for a write sent without
    /// `--acknowledge-widening`, which the service answers with no 2xx
    /// at all (a create: `authorize_widening_write`,
    /// `service/src/trust/write.rs`, refuses it) or with no 202 (an update:
    /// `submit_update_steps`, `service/src/trust/source.rs`, applies a
    /// disable-only one at once and refuses any other; a disable:
    /// `submit_disable_source`, applied at once):
    /// [`ReadFailure::Unacknowledged`] for any 2xx to a create, or to an
    /// update that sends the status `enabled` (the service classifies
    /// every update to `enabled` as widening, `update_class`,
    /// `service/src/trust/source.rs`, and refuses it unacknowledged),
    /// [`ReadFailure::UnacknowledgedPending`] for the 202 to any other
    /// update, [`ReadFailure::NeverPending`] for the 202 to a disable
    /// (never gated, it takes no flag). A 200, or a status cut off before
    /// its digits tell it is 202, may be the service's to such an update,
    /// and is none.
    fn contradicted(&self, seen: Seen) -> Option<ReadFailure> {
        match (&self.target, seen) {
            (
                Target::Create {
                    acknowledge_widening: false,
                    ..
                },
                Seen::Success | Seen::Pending,
            ) => Some(ReadFailure::Unacknowledged),
            (
                Target::Update {
                    acknowledge_widening: false,
                    sent,
                    ..
                },
                Seen::Success | Seen::Pending,
            ) if sent.contains(&("status", "enabled".to_owned())) => {
                Some(ReadFailure::Unacknowledged)
            }
            (
                Target::Update {
                    acknowledge_widening: false,
                    ..
                },
                Seen::Pending,
            ) => Some(ReadFailure::UnacknowledgedPending),
            (Target::Disable { .. }, Seen::Pending) => Some(ReadFailure::NeverPending),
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

    /// Whether `value` is the trust source the write applied, at the
    /// revision the service writes: 1 for a create (a new row), one more
    /// than `--expected-revision` for an update and a disable (each writes
    /// the row at that revision and advances it by one). An expected
    /// revision with no successor, or below a stored source's 1
    /// ([`ExpectedRevision::is_stored`]), cannot have been applied. The
    /// source's `proof_bounds` is an object ([`has_bounds`]: a create and
    /// an update's full replacement answer the bounds they stored), except
    /// for the short disable (`disable`, or an update whose body is exactly
    /// that form, [`update_body`]): its answer, always a disabled source,
    /// holds `null` for stored bounds the service cannot render. What the
    /// body sends of `name`, `kind`, `exact_issuer` and `status` ([`Sent`])
    /// is the source's, as the service copies it.
    fn is_applied(&self, value: &Value) -> bool {
        if !Object::is_trust_source(value, Some(&self.tenant)) {
            return false;
        }
        let (source, revision, short_disable, sent) = match &self.target {
            Target::Create { sent, .. } => (None, Some(1), false, &sent[..]),
            Target::Update {
                source,
                expected_revision,
                short_disable,
                sent,
                ..
            } => (
                Some(source),
                stored_successor(*expected_revision),
                *short_disable,
                &sent[..],
            ),
            Target::Disable {
                source,
                expected_revision,
            } => (
                Some(source),
                stored_successor(*expected_revision),
                true,
                &[][..],
            ),
        };
        // The short disable always writes a disabled source.
        let is_disabled = text(value, "status") == Some("disabled");
        sent.iter()
            .all(|(name, sent)| text(value, name) == Some(sent.as_str()))
            && source.is_none_or(|source| text(value, "id") == Some(source.as_str()))
            && (!short_disable || is_disabled)
            && (has_bounds(value) || short_disable)
            && revision.is_some_and(|revision| is_integer(value, "revision", revision))
    }

    /// Whether `value` is the pending operation of the write, as the
    /// service inserts it: of the write's kind, `outcome` `pending`, its
    /// own `revision` 1, its `expected_revision` 0 for a create (no target
    /// revision) and `--expected-revision` for an update (a stored
    /// source's, from 1: [`ExpectedRevision::is_stored`]), whose `plan` is
    /// a JSON object's text (no other JSON value: the service renders an
    /// object, `canonical_plan`) and has, for a create, the `name`, `kind`,
    /// `exact_issuer` and `status` the body sends as strings ([`Sent`]:
    /// `CreateSourcePlan::new`, `service/src/operation/source_plan.rs`,
    /// copies each as the body holds it, escapes decoded) and, for an
    /// update, the `source_id` `--source`, sent with
    /// `--acknowledge-widening` (without it, the service queues no update:
    /// [`Self::contradicted`]). A disable is never gated (the service
    /// applies it at once, `submit_disable_source`), nor is an update of
    /// the short disable's form, which is never acknowledged.
    fn is_pending(&self, value: &Value) -> bool {
        if !Object::is_operation(value, Some(&self.tenant))
            || text(value, "outcome") != Some("pending")
            || !is_integer(value, "revision", 1)
        {
            return false;
        }
        let (kind, expected_revision, source, sent) = match &self.target {
            Target::Create { sent, .. } => (CREATE_KIND, 0, None, &sent[..]),
            Target::Update {
                source,
                expected_revision,
                acknowledge_widening: true,
                ..
            } if expected_revision.is_stored() => {
                (UPDATE_KIND, expected_revision.get(), Some(source), &[][..])
            }
            Target::Update { .. } | Target::Disable { .. } => return false,
        };
        text(value, "kind") == Some(kind)
            && is_integer(value, "expected_revision", expected_revision)
            && text(value, "plan")
                .and_then(|plan| json::parse(plan.as_bytes()))
                .filter(|plan| matches!(plan, Value::Object(_)))
                .is_some_and(|plan| {
                    source.is_none_or(|source| text(&plan, "source_id") == Some(source.as_str()))
                        && sent
                            .iter()
                            .all(|(name, sent)| text(&plan, name) == Some(sent.as_str()))
                })
    }
}

/// The revision an update or a disable at `expected_revision` writes: its
/// successor, for a stored source's revision only
/// ([`ExpectedRevision::is_stored`]).
pub(super) fn stored_successor(expected_revision: ExpectedRevision) -> Option<i64> {
    expected_revision
        .successor()
        .filter(|_| expected_revision.is_stored())
}

/// Sends `write` at `remote` over one connection: the instance read, then
/// the write with `Connection: close`. `progress` is told each step as it
/// starts. The checked answer ([`SourceWrite::answer`]).
///
/// # Errors
///
/// [`RemoteError`]: a refusal (exit 1), a write's unknown outcome
/// ([`RemoteError::is_unknown`], exit 5), else exit 6: nothing was changed.
pub fn write_source(
    remote: &Remote<'_>,
    write: &SourceWrite,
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

/// A write's `answer` of its status and body: `{"result":"applied",
/// "object":...}` of `applied_status` whose object `is_applied` accepts,
/// or `{"result":"pending","operation":...}` of 202 whose operation
/// `is_pending` accepts (a keyset version write's too,
/// [`super::keyset_write`]).
///
/// # Errors
///
/// [`RemoteError::WriteFailed`] with [`ReadFailure::Shape`] for any
/// other status or shape: exit 5.
pub(super) fn classified(
    (status, body): (u16, &[u8]),
    applied_status: u16,
    is_applied: impl Fn(&Value) -> bool,
    is_pending: impl Fn(&Value) -> bool,
) -> Result<Written, RemoteError> {
    let shape = RemoteError::WriteFailed(ReadFailure::Shape);
    let Some(Value::Object(members)) = json::parse(body) else {
        return Err(shape);
    };
    let Ok([(result, Value::String(outcome)), (name, value)]) = <[_; 2]>::try_from(members) else {
        return Err(shape);
    };
    if result != "result" {
        return Err(shape);
    }
    let (written, fits): (fn(Object) -> Written, bool) =
        match (outcome.as_str(), name.as_str(), status) {
            ("applied", "object", status) if status == applied_status => {
                (Written::Applied, is_applied(&value))
            }
            ("pending", "operation", 202) => (Written::Pending, is_pending(&value)),
            _ => return Err(shape),
        };
    match value {
        Value::Object(members) if fits => Ok(written(Object::of_members(members))),
        _ => Err(shape),
    }
}

/// Whether the member `name` of the object `value` is the integer
/// `expected`, in its shortest form (the shape checks hold it to that
/// form).
pub(super) fn is_integer(value: &Value, name: &str, expected: i64) -> bool {
    value.member(name) == Some(&Value::Number(expected.to_string()))
}

/// The string member `name` of the object `value`.
pub(super) fn text<'a>(value: &'a Value, name: &str) -> Option<&'a str> {
    value.member(name).and_then(Value::as_str)
}

#[cfg(test)]
mod tests;
