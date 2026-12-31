//! The dry runs of the remote writes (public-api API-164,
//! `docs/proposals/dry-run-and-diff.md`, section 6): `--dry-run` on every
//! remote write but an operation's approve, cancel and reject, which have
//! no dry run. Each is one connection ([`run`]): the instance read, then
//! the write's own request ([`Request::dry_run`]: the same method and body,
//! its path under `/admin/v1/dry-run` in place of `/admin/v1`), the
//! connection's last, sent as a read is sent ([`Session::dry_run`]). The
//! service runs the write in a transaction it rolls back, so nothing is
//! changed, and answers 200 with one of two bodies, each checked here
//! against what the write would do ([`Expected`]) before anything of it is
//! shown:
//!
//! - Applied: exactly `dry_run` (`true`), `mode` (`success`,
//!   `success_widening` or `success_single_actor`),
//!   `acknowledgement_required` (a boolean), `events` (the audit actions,
//!   at least one, each `name.verb`), `changes` (each `{kind, id, before,
//!   after}`), `not_shown` (the request members no object renders) and
//!   `generated` (the dotted paths of `changes` whose ID the run generated,
//!   each `null`), in that order. The changes are the write's, in its
//!   order, each of its kind: a create's `before` `null` and its `after` an
//!   object whose `id` is the change's; an update's `before` and `after`
//!   objects of the same members, at least one, its `id` the object of the
//!   write's path (the policy's: `--instance-id`); a delete's `after`
//!   `null` and its `before` the object of the write's path. An issuer
//!   key's promotion shows first, when a key is active, the update of that
//!   key, which it retires: another ID than its path's. An `id` is
//!   `null` exactly when `generated` names it, a create's then named
//!   twice, as `changes.I.id` and `changes.I.after.id` (the service nulls
//!   every string of an ID the run generated); no path in a `before`,
//!   read before the write, is. The objects themselves are shown as the
//!   service renders them, checked as JSON objects only.
//! - Pending: exactly `dry_run` (`true`), `mode` (`pending`),
//!   `acknowledgement_required` (`true` but for the policy toggle),
//!   `operation` (exactly `tenant_id`, `kind`, `expected_revision`,
//!   `expires_at` and `plan`: the tenant of the write's path or `null` for
//!   an instance kind, the write's operation kind, the revision it would
//!   expect, 0 for a create, a positive time, and the plan's canonical JSON
//!   text, an object, the policy toggle's exactly its two members of the
//!   value written) and `generated` (the plan's dotted paths whose ID the
//!   run generated, each `null`). Only a write that can go pending may be
//!   answered so.
//!
//! `acknowledgement_required` is the service's: the policy toggle's is
//! whether it turns `widening_second_approver` off, every other write's
//! whether `mode` is not `success`. `not_shown` must be the write's list
//! exactly, and every string list sorted and without a repeat where the
//! service sorts it (`generated`). The four members of a change are a
//! closed set in any order (the service writes them as its JSON map
//! orders them).
//!
//! A 2xx other than 200 and 204 (a write's 201 or 202), whole or cut off
//! once its three digits came ([`Session::dry_run`]), or a 200 whose body
//! is not an object of the service's compact JSON beginning with
//! `"dry_run":true`, is not a dry run's answer: it may be a write's, so it
//! is exit 5 ([`ReadFailure::NotDryRun`]) and never shown as a preview. A
//! 200 that begins so but fails any other check is exit 6
//! ([`RemoteError::RequestFailed`] with [`ReadFailure::Shape`]): the
//! service answered a dry run. A 204 is refused as malformed, as every
//! admin response is (no admin route answers 204): exit 6. Every other
//! failure is a read's: a refusal exit 1, anything else exit 6, a lost
//! answer included (a 200 cut off), since nothing was changed. No error
//! holds a byte of the answer or of the command line.

use std::fmt;

use super::{
    client::{Deadline, ReadFailure, RemoteError, Session, Step},
    config::{InstanceId, PathValue},
    decide::Remote,
    http::Request,
    json::{self, Value},
    reads::is_integer,
};

/// The members of an applied write's preview, in order.
const APPLIED: [&str; 7] = [
    "dry_run",
    "mode",
    "acknowledgement_required",
    "events",
    "changes",
    "not_shown",
    "generated",
];

/// The members of a pending write's preview, in order.
const PENDING: [&str; 5] = [
    "dry_run",
    "mode",
    "acknowledgement_required",
    "operation",
    "generated",
];

/// The members of a pending preview's `operation`, in order.
const OPERATION: [&str; 5] = [
    "tenant_id",
    "kind",
    "expected_revision",
    "expires_at",
    "plan",
];

/// The members of a change, in any order.
const CHANGE: [&str; 4] = ["kind", "id", "before", "after"];

/// The modes of an applied write: its audit events' outcome.
const APPLIED_MODES: [&str; 3] = ["success", "success_widening", "success_single_actor"];

/// The longest audit action an event may name.
const MAX_EVENT_BYTES: usize = 128;

/// A dry run's checked answer: its members, in the answer's order, and
/// whether it is the pending preview. `Debug` prints the kind alone.
pub struct Preview {
    members: Vec<(String, Value)>,
    pending: bool,
}

impl fmt::Debug for Preview {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if self.pending {
            "Preview(pending ..)"
        } else {
            "Preview(applied ..)"
        })
    }
}

impl Preview {
    /// The answer's members, in its order (the module docs).
    #[must_use]
    pub fn members(&self) -> &[(String, Value)] {
        &self.members
    }

    /// Whether the write would be left pending for a second approver, not
    /// applied.
    #[must_use]
    pub const fn is_pending(&self) -> bool {
        self.pending
    }
}

/// One object a write changes, by its kind (its table's name, as the
/// service names a change).
pub(crate) enum Change<'a> {
    /// A create of an object of the kind, its ID the service's.
    Create(&'static str),
    /// An update of the object.
    Update(&'static str, Id<'a>),
    /// A delete of the object.
    Delete(&'static str, &'a PathValue),
}

/// The object a change names.
pub(crate) enum Id<'a> {
    /// The object of the write's path.
    Path(&'a PathValue),
    /// The instance security policy, named by its `instance_id`, the
    /// `--instance-id`.
    Instance,
    /// Another object of the change's kind than the one of the write's
    /// path: any ID, not empty, but that one.
    Other(&'a PathValue),
}

/// The operation a write would leave pending.
pub(crate) struct Pending<'a> {
    kind: &'static str,
    tenant: Option<&'a PathValue>,
    expected_revision: i64,
    /// What the plan's text must also be, if the write knows more of it
    /// than that it is an object (the policy toggle's value).
    plan: Option<PlanCheck<'a>>,
}

/// A check of a pending operation's plan, its canonical JSON text.
type PlanCheck<'a> = Box<dyn Fn(&str) -> bool + 'a>;

/// What a write's dry run must answer (the module docs).
pub(crate) struct Expected<'a> {
    changes: Vec<Change<'a>>,
    /// A change the write may make before its own, shown first when it
    /// does (a promotion's retirement of the active issuer key).
    leading: Option<Change<'a>>,
    pending: Option<Pending<'a>>,
    not_shown: &'static [&'static str],
    acknowledgement: Option<bool>,
}

impl<'a> Expected<'a> {
    /// A write that applies `changes`, never pending, that renders every
    /// member it takes, whose acknowledgement follows its mode.
    pub(crate) const fn applied(changes: Vec<Change<'a>>) -> Self {
        Self {
            changes,
            leading: None,
            pending: None,
            not_shown: &[],
            acknowledgement: None,
        }
    }

    /// The same write, which may also make `change` first, shown before
    /// its own changes when it does, and not at all when it does not.
    pub(crate) fn maybe_first(mut self, change: Change<'a>) -> Self {
        self.leading = Some(change);
        self
    }

    /// The create of one object of `kind`.
    pub(crate) fn create(kind: &'static str) -> Self {
        Self::applied(vec![Change::Create(kind)])
    }

    /// The update of the object `id` of `kind`.
    pub(crate) fn update(kind: &'static str, id: &'a PathValue) -> Self {
        Self::applied(vec![Change::Update(kind, Id::Path(id))])
    }

    /// The same write, which may instead be left pending as an operation
    /// of `kind` of `tenant` (`None`: an instance kind) expecting
    /// `expected_revision` (0 for a create).
    pub(crate) fn or_pending(
        mut self,
        kind: &'static str,
        tenant: Option<&'a PathValue>,
        expected_revision: i64,
    ) -> Self {
        self.pending = Some(Pending {
            kind,
            tenant,
            expected_revision,
            plan: None,
        });
        self
    }

    /// The same write, whose pending operation's plan (its text) must also
    /// pass `plan` (after [`Self::or_pending`]).
    pub(crate) fn pending_plan(mut self, plan: impl Fn(&str) -> bool + 'a) -> Self {
        if let Some(pending) = &mut self.pending {
            pending.plan = Some(Box::new(plan));
        }
        self
    }

    /// The same write, which takes the request members `names` that no
    /// object renders.
    pub(crate) fn not_shown(mut self, names: &'static [&'static str]) -> Self {
        self.not_shown = names;
        self
    }

    /// The same write, which needs `acknowledge_widening` exactly when
    /// `required`, whatever its mode (the policy toggle).
    pub(crate) fn acknowledgement(mut self, required: bool) -> Self {
        self.acknowledgement = Some(required);
        self
    }

    /// The dry run's answer of `status` with `body`, checked (the module
    /// docs), the policy's ID `instance_id`.
    ///
    /// # Errors
    ///
    /// [`RemoteError::WriteFailed`] with [`ReadFailure::NotDryRun`] for an
    /// answer that is not a dry run's (exit 5); else
    /// [`RemoteError::RequestFailed`] with [`ReadFailure::Shape`] (exit 6).
    pub(crate) fn answer(
        &self,
        status: u16,
        body: &[u8],
        instance_id: &InstanceId,
    ) -> Result<Preview, RemoteError> {
        let not_dry_run = RemoteError::WriteFailed(ReadFailure::NotDryRun);
        if status != 200 {
            return Err(not_dry_run);
        }
        let Some(Value::Object(members)) = json::parse(body) else {
            return Err(not_dry_run);
        };
        if !matches!(members.first(), Some((name, Value::Bool(true))) if name == "dry_run") {
            return Err(not_dry_run);
        }
        self.preview(members, instance_id)
            .ok_or(RemoteError::RequestFailed(ReadFailure::Shape))
    }

    /// `members`, an answer that begins with `"dry_run":true`, as the
    /// preview of this write, if it is one.
    fn preview(&self, members: Vec<(String, Value)>, instance_id: &InstanceId) -> Option<Preview> {
        let names: Vec<&str> = members.iter().map(|(name, _)| name.as_str()).collect();
        let pending = if names == APPLIED {
            false
        } else if names == PENDING {
            true
        } else {
            return None;
        };
        let get = |name: &str| json::member_in(&members, name);
        let mode = get("mode")?.as_str()?;
        let Value::Bool(acknowledgement) = get("acknowledgement_required")? else {
            return None;
        };
        let generated = strings(get("generated")?)?;
        if !generated.windows(2).all(|pair| pair[0] < pair[1]) {
            return None;
        }
        let shaped = if pending {
            let operation = get("operation")?;
            mode == "pending"
                && self
                    .pending
                    .as_ref()
                    .is_some_and(|expected| expected.is(operation, &generated))
        } else {
            APPLIED_MODES.contains(&mode)
                && strings(get("events")?).is_some_and(|events| {
                    !events.is_empty() && events.iter().all(|event| is_event(event))
                })
                && strings(get("not_shown")?).is_some_and(|names| names == self.not_shown)
                && self.has_changes(get("changes")?, &generated, instance_id)
        };
        let required = self.acknowledgement.unwrap_or(mode != "success");
        (shaped && *acknowledgement == required).then_some(Preview { members, pending })
    }

    /// Whether `changes` are the write's, `generated` naming exactly the
    /// `null` IDs among them and nothing that is not `null`: a created
    /// object's generated ID both as the change's `id` and as its `after`'s
    /// (the service nulls every string of a generated ID it finds, in order),
    /// and nothing in a `before`, which was read before the write
    /// generated anything.
    fn has_changes(&self, value: &Value, generated: &[&str], instance_id: &InstanceId) -> bool {
        let Value::Array(changes) = value else {
            return false;
        };
        let expected: Vec<&Change<'_>> =
            match (&self.leading, changes.len().checked_sub(self.changes.len())) {
                (_, Some(0)) => self.changes.iter().collect(),
                (Some(leading), Some(1)) => std::iter::once(leading).chain(&self.changes).collect(),
                _ => return false,
            };
        let in_changes = |path: &str| {
            path.strip_prefix("changes.")
                .is_some_and(|rest| null_at(value, Some(rest)) && !in_before(rest))
        };
        if !generated.iter().all(|path| in_changes(path)) {
            return false;
        }
        changes
            .iter()
            .zip(expected)
            .enumerate()
            .all(|(index, (change, expected))| {
                let named =
                    |path: &str| generated.contains(&format!("changes.{index}.{path}").as_str());
                let id = named("id");
                let both = match expected {
                    Change::Create(_) => named("after.id") == id,
                    Change::Update(..) | Change::Delete(..) => true,
                };
                both && is_change(change, expected, id, instance_id)
            })
    }
}

impl Pending<'_> {
    /// Whether `operation` is this one, `generated` naming only `null`s of
    /// its plan.
    fn is(&self, operation: &Value, generated: &[&str]) -> bool {
        let Value::Object(members) = operation else {
            return false;
        };
        if !members.iter().map(|(name, _)| name.as_str()).eq(OPERATION) {
            return false;
        }
        let get = |name: &str| json::member_in(members, name);
        let tenant = match (get("tenant_id"), self.tenant) {
            (Some(Value::Null), None) => true,
            (Some(Value::String(tenant)), Some(expected)) => tenant == expected.as_str(),
            _ => false,
        };
        let expires_at = matches!(get("expires_at"), Some(Value::Number(time))
            if is_integer(time) && !time.starts_with('-') && time != "0");
        let Some(Value::String(text)) = get("plan") else {
            return false;
        };
        tenant
            && get("kind").and_then(Value::as_str) == Some(self.kind)
            && get("expected_revision") == Some(&Value::Number(self.expected_revision.to_string()))
            && expires_at
            && json::parse(text.as_bytes()).is_some_and(|plan| {
                matches!(plan, Value::Object(_))
                    && generated.iter().all(|path| null_at(&plan, Some(path)))
            })
            && self.plan.as_ref().is_none_or(|check| check(text))
    }
}

/// Whether `change` is `expected`, its `id` `null` exactly when `named`
/// (`generated` names it).
fn is_change(change: &Value, expected: &Change<'_>, named: bool, instance_id: &InstanceId) -> bool {
    let Value::Object(members) = change else {
        return false;
    };
    if members.len() != CHANGE.len()
        || !CHANGE
            .iter()
            .all(|name| json::member_in(members, name).is_some())
    {
        return false;
    }
    let get = |name: &str| json::member_in(members, name).unwrap_or(&Value::Null);
    let (kind, id, before, after) = (get("kind"), get("id"), get("before"), get("after"));
    let id_is = |expected: &str| id.as_str() == Some(expected);
    let shaped = match expected {
        Change::Create(created) => {
            kind.as_str() == Some(*created)
                && *before == Value::Null
                && matches!(id, Value::Null | Value::String(_))
                && matches!(after, Value::Object(_))
                && after.member("id") == Some(id)
        }
        Change::Update(updated, target) => {
            let named = match target {
                Id::Path(path) => id_is(path.as_str()),
                Id::Instance => id_is(instance_id.as_str()),
                Id::Other(path) => id
                    .as_str()
                    .is_some_and(|other| !other.is_empty() && other != path.as_str()),
            };
            kind.as_str() == Some(*updated) && named && is_difference(before, after)
        }
        Change::Delete(deleted, target) => {
            kind.as_str() == Some(*deleted)
                && id_is(target.as_str())
                && matches!(before, Value::Object(_))
                && before.member("id") == Some(id)
                && *after == Value::Null
        }
    };
    shaped && (*id == Value::Null) == named
}

/// Whether `before` and `after` are an update's: objects of the same
/// members, in the same order, at least one.
fn is_difference(before: &Value, after: &Value) -> bool {
    match (before, after) {
        (Value::Object(before), Value::Object(after)) => {
            !before.is_empty()
                && before.len() == after.len()
                && before
                    .iter()
                    .zip(after)
                    .all(|((was, _), (is, _))| was == is)
        }
        _ => false,
    }
}

/// Whether `rest`, a dotted path within `changes` (after `changes.`), is in
/// a change's `before`: `I.before`, or below it.
fn in_before(rest: &str) -> bool {
    rest.split_once('.').is_some_and(|(_, path)| {
        path.strip_prefix("before")
            .is_some_and(|tail| tail.is_empty() || tail.starts_with('.'))
    })
}

/// `value`'s strings, if it is an array of strings only.
fn strings(value: &Value) -> Option<Vec<&str>> {
    match value {
        Value::Array(items) => items.iter().map(Value::as_str).collect(),
        _ => None,
    }
}

/// Whether `text` is an audit action: words of lowercase ASCII letters,
/// digits and `_`, at least two, joined by `.`, at most
/// [`MAX_EVENT_BYTES`].
fn is_event(text: &str) -> bool {
    text.len() <= MAX_EVENT_BYTES
        && text.split('.').count() >= 2
        && text.split('.').all(|word| {
            !word.is_empty()
                && word
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
        })
}

/// Whether the dotted path `rest` within `value` (`None`: `value` itself)
/// names a `null`, as the service writes a path: an array's element by its
/// index, an object's member by its name (which may hold a `.`, so each
/// member whose name begins the path is tried).
fn null_at(value: &Value, rest: Option<&str>) -> bool {
    let Some(rest) = rest else {
        return *value == Value::Null;
    };
    let after = |name: &str| -> Option<Option<&str>> {
        let tail = rest.strip_prefix(name)?;
        if tail.is_empty() {
            Some(None)
        } else {
            tail.strip_prefix('.').map(Some)
        }
    };
    match value {
        Value::Array(items) => {
            let index = rest.split('.').next().unwrap_or(rest);
            is_integer(index)
                && !index.starts_with('-')
                && index
                    .parse::<usize>()
                    .ok()
                    .and_then(|at| items.get(at))
                    .is_some_and(|item| after(index).is_some_and(|next| null_at(item, next)))
        }
        Value::Object(members) => members
            .iter()
            .any(|(name, member)| after(name).is_some_and(|next| null_at(member, next))),
        _ => false,
    }
}

/// Sends the dry run of the write whose request is `request` at `remote`
/// over one connection: the instance read, then the dry run
/// ([`Request::dry_run`]) as the connection's last. `progress` is told
/// each step as it starts. The checked answer ([`Expected::answer`]).
///
/// # Errors
///
/// [`RemoteError`]: a refusal (exit 1), an answer that is not a dry run's
/// ([`ReadFailure::NotDryRun`], exit 5), else exit 6: nothing was changed.
pub(crate) fn run(
    remote: &Remote<'_>,
    request: Request,
    expected: &Expected<'_>,
    progress: &mut dyn FnMut(Step),
) -> Result<Preview, RemoteError> {
    let deadline = Deadline::new(remote.waits);
    let mut session = Session::connect_within(
        remote.tls,
        remote.endpoint,
        remote.server_name,
        deadline,
        progress,
    )?;
    // A refusal or another instance is exit 1; every other failure of this
    // read is exit 6: the dry run is not sent.
    session.read_instance(remote.instance_id, false, progress)?;
    let (status, answer) = session.dry_run(&request.dry_run(), progress)?;
    expected.answer(status, answer.as_bytes(), remote.instance_id)
}

#[cfg(test)]
mod tests;
