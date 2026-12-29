//! The role binding writes (S9b PR 5b;
//! `docs/proposals/operator-cli-remote.md`, "Commands", "HTTP" and "D3
//! gated writes"): `remote operator-roles create`, `enable` and `disable`,
//! each over one connection ([`write_role`]) as an egress allowlist
//! write's: the instance read, then the write, the connection's last
//! ([`Session::write`], with `Connection: close`). A binding is the
//! instance's row, whatever its scope.
//!
//! - A create: `POST /admin/v1/operator-roles`, its body the client's own,
//!   exactly `{"admin_id":"<O>","role":"<R>","tenant_id":"<T>"|null}`
//!   (`null` without `--tenant`: the instance scope),
//!   `,"acknowledge_widening":true` before its `}` for
//!   `--acknowledge-widening`. Each ID is a [`PathValue`], written as is (it
//!   holds no character a JSON string escapes). Whether the role takes that
//!   scope is the service's to check (its 400 is the answer). Its answer:
//!   201 `{"result":"applied","object":<binding>}` or 202
//!   `{"result":"pending","operation":<operation>}` of kind
//!   [`ROLE_CREATE_KIND`].
//! - An enable: `PATCH /admin/v1/operator-roles/{binding}` with exactly
//!   `{"status":"enabled","expected_revision":N}`, and
//!   `"acknowledge_widening":true` for the flag. Its answer: 200 applied or
//!   202 pending of kind [`ROLE_ENABLE_KIND`].
//! - A disable: the same `PATCH` with exactly
//!   `{"status":"disabled","expected_revision":N}`, never gated and never
//!   acknowledged: its answer is 200 applied only.
//!
//! An applied `object` must be of the binding read's exact shape
//! ([`Object::is_role_binding`]): a create's `admin_id`, `role` and
//! `tenant_id` those sent, its `status` `enabled` and its `revision` 1 (its
//! `id` the server's); an enable's or a disable's `id` the `--binding`, its
//! `status` the one written, its `revision` the successor of
//! `--expected-revision` (from 1); an enable's `admin_id`, `role` and
//! `tenant_id` are compared with nothing (the client read nothing before).
//! A pending `operation` must be of the operation read's exact shape, the
//! instance's (`tenant_id` `null`, a tenant binding's too), of the write's
//! kind, its `outcome` `pending`, its own `revision` 1, its
//! `expected_revision` 0 for a create and `--expected-revision` for an
//! enable, its `plan` exactly the service's five members ([`BindingPlan`]):
//! a create's `admin_id`, `role` and `tenant_id` those sent, an enable's
//! `binding_id` the `--binding` (its other members are the stored
//! binding's, compared with nothing). Any other 2xx, or one of another
//! shape, is [`RemoteError::WriteFailed`] with [`ReadFailure::Shape`]: exit
//! 5. A 2xx (success) status to a create or an enable sent without
//! `--acknowledge-widening`, whole or failed after its status line, is exit
//! 5 of [`ReadFailure::Unacknowledged`]: the service refuses every such
//! write before it reads or writes a row. The 202 (pending) status to a
//! disable, whole or failed after it, is exit 5 of
//! [`ReadFailure::NeverPending`]. No error holds a byte of the
//! body, of the answer or of the command line.

use std::fmt;

use super::{
    client::{Deadline, ReadFailure, RemoteError, Session, Step},
    config::{ExpectedRevision, OperatorRole, PathValue},
    decide::Remote,
    dry_run::{self, Expected, Preview},
    http::{Request, Seen},
    json::{self, Value},
    reads::{MAX_ID_BYTES, Object, is_operator_id, is_scope, is_stored_id},
    source_write::{Written, classified, is_integer, stored_successor, text},
};

/// The kind of the pending operation of a role binding create.
pub const ROLE_CREATE_KIND: &str = "operator_role_binding_create";
/// The kind of the pending operation of a role binding enable.
pub const ROLE_ENABLE_KIND: &str = "operator_role_binding_enable";

/// One role binding write, its body built. `Debug` prints the type's name
/// only.
pub struct RoleWrite {
    target: Target,
}

impl fmt::Debug for RoleWrite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RoleWrite(..)")
    }
}

/// What the write sends.
enum Target {
    /// A create, its body and the members it sent (`tenant` `None` for the
    /// instance scope).
    Create {
        body: Vec<u8>,
        operator: PathValue,
        role: OperatorRole,
        tenant: Option<PathValue>,
        acknowledge_widening: bool,
    },
    /// The enable (`enabled`) or the disable of `binding`.
    Status {
        binding: PathValue,
        enabled: bool,
        expected_revision: ExpectedRevision,
        acknowledge_widening: bool,
    },
}

impl RoleWrite {
    /// The create of a binding of `operator` to `role` in the scope of
    /// `tenant` (the instance's for `None`), `"acknowledge_widening":true`
    /// appended for `acknowledge_widening` (the module docs).
    #[must_use]
    pub fn create(
        operator: PathValue,
        role: OperatorRole,
        tenant: Option<PathValue>,
        acknowledge_widening: bool,
    ) -> Self {
        let scope = tenant.as_ref().map_or_else(
            || "null".to_owned(),
            |tenant| format!("\"{}\"", tenant.as_str()),
        );
        let acknowledgement = if acknowledge_widening {
            ",\"acknowledge_widening\":true"
        } else {
            ""
        };
        let body = format!(
            "{{\"admin_id\":\"{}\",\"role\":\"{}\",\"tenant_id\":{scope}{acknowledgement}}}",
            operator.as_str(),
            role.as_str()
        );
        Self {
            target: Target::Create {
                body: body.into_bytes(),
                operator,
                role,
                tenant,
                acknowledge_widening,
            },
        }
    }

    /// The enable of the binding `binding`, acknowledged for
    /// `acknowledge_widening`. A stored binding is at a revision from 1
    /// ([`ExpectedRevision::is_stored`]): the command line refuses an
    /// `expected_revision` of 0 before any connection.
    #[must_use]
    pub const fn enable(
        binding: PathValue,
        expected_revision: ExpectedRevision,
        acknowledge_widening: bool,
    ) -> Self {
        Self {
            target: Target::Status {
                binding,
                enabled: true,
                expected_revision,
                acknowledge_widening,
            },
        }
    }

    /// The disable of the binding `binding`: never acknowledged. As for
    /// [`Self::enable`], the command line refuses an `expected_revision` of
    /// 0.
    #[must_use]
    pub const fn disable(binding: PathValue, expected_revision: ExpectedRevision) -> Self {
        Self {
            target: Target::Status {
                binding,
                enabled: false,
                expected_revision,
                acknowledge_widening: false,
            },
        }
    }

    /// Whether the write is a create or an enable sent without
    /// `--acknowledge-widening`, which the service refuses before it reads
    /// or writes a row (422 `widening_not_acknowledged`).
    #[must_use]
    pub const fn is_unacknowledged(&self) -> bool {
        matches!(
            self.target,
            Target::Create {
                acknowledge_widening: false,
                ..
            } | Target::Status {
                enabled: true,
                acknowledge_widening: false,
                ..
            }
        )
    }

    /// The write's request.
    pub(crate) fn request(&self) -> Request {
        match &self.target {
            Target::Create { body, .. } => Request::operator_role_create(body.clone()),
            Target::Status {
                binding,
                enabled,
                expected_revision,
                acknowledge_widening,
            } => Request::operator_role_patch(
                binding,
                *enabled,
                *expected_revision,
                *acknowledge_widening,
            ),
        }
    }

    /// What the write's dry run must answer: the role binding created or
    /// the `--binding` updated, or the operation a create or an enable (a
    /// disable is never gated) would leave pending.
    fn expected(&self) -> Expected<'_> {
        const KIND: &str = "admin_role_binding";
        match &self.target {
            Target::Create { .. } => Expected::create(KIND).or_pending(ROLE_CREATE_KIND, None, 0),
            Target::Status {
                binding,
                enabled: true,
                expected_revision,
                ..
            } => Expected::update(KIND, binding).or_pending(
                ROLE_ENABLE_KIND,
                None,
                expected_revision.get(),
            ),
            Target::Status { binding, .. } => Expected::update(KIND, binding),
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
    /// docs): applied (the binding) or pending (the operation).
    ///
    /// # Errors
    ///
    /// [`RemoteError::WriteFailed`] with [`ReadFailure::Shape`] for any
    /// other status or shape: exit 5. Any 2xx to a create or an enable sent
    /// without `--acknowledge-widening` is exit 5 of
    /// [`ReadFailure::Unacknowledged`], a 202 to a disable of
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

    /// The failure that a response of the status `seen` (whole, or what
    /// was received of it) shows: any 2xx (success) status to a create or
    /// an enable sent without `--acknowledge-widening`
    /// ([`Self::is_unacknowledged`]: `service/src/admin/operator.rs`, the
    /// gate's `widening_mode` before any row is read),
    /// [`ReadFailure::Unacknowledged`]; the 202 (pending) to a disable,
    /// which the service applies at once and never queues (it takes no
    /// flag), [`ReadFailure::NeverPending`]; else none. A 201, 200 or 202
    /// to a write sent with the flag is the service's.
    const fn contradicted(&self, seen: Seen) -> Option<ReadFailure> {
        match (&self.target, seen) {
            (_, Seen::Success | Seen::Pending) if self.is_unacknowledged() => {
                Some(ReadFailure::Unacknowledged)
            }
            (Target::Status { enabled: false, .. }, Seen::Pending) => {
                Some(ReadFailure::NeverPending)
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

    /// Whether `value` is the binding the write applied: a create's new row,
    /// enabled at revision 1, of the members sent; an enable's or a
    /// disable's `--binding` of the status written at the successor of a
    /// stored `--expected-revision`.
    fn is_applied(&self, value: &Value) -> bool {
        if !Object::is_role_binding(value) {
            return false;
        }
        match &self.target {
            Target::Create {
                operator,
                role,
                tenant,
                ..
            } => {
                is_scope_of(value, operator, *role, tenant.as_ref())
                    && text(value, "status") == Some("enabled")
                    && is_integer(value, "revision", 1)
            }
            Target::Status {
                binding,
                enabled,
                expected_revision,
                ..
            } => {
                let status = if *enabled { "enabled" } else { "disabled" };
                text(value, "id") == Some(binding.as_str())
                    && text(value, "status") == Some(status)
                    && stored_successor(*expected_revision)
                        .is_some_and(|revision| is_integer(value, "revision", revision))
            }
        }
    }

    /// Whether `value` is the pending operation of the write, as the
    /// service inserts it: the instance's, of the write's kind, `outcome`
    /// `pending`, its own `revision` 1, its `expected_revision` 0 for a
    /// create and the stored `--expected-revision` for an enable, its
    /// `plan` the service's five members ([`BindingPlan::parse`]) of the
    /// members sent (a create) or of `binding_id` `--binding` (an enable).
    /// A disable is never gated.
    fn is_pending(&self, value: &Value) -> bool {
        let expected = match &self.target {
            Target::Create { .. } => (ROLE_CREATE_KIND, 0),
            Target::Status {
                enabled: true,
                expected_revision,
                ..
            } if expected_revision.is_stored() => (ROLE_ENABLE_KIND, expected_revision.get()),
            Target::Status { .. } => return false,
        };
        Object::is_operation(value, None)
            && text(value, "kind") == Some(expected.0)
            && text(value, "outcome") == Some("pending")
            && is_integer(value, "revision", 1)
            && is_integer(value, "expected_revision", expected.1)
            && text(value, "plan")
                .and_then(BindingPlan::parse)
                .is_some_and(|plan| self.is_planned(&plan))
    }

    /// Whether `plan` is the write's: a create's `admin_id`, `role` and
    /// `tenant_id` those sent; an enable's `binding_id` the `--binding`.
    fn is_planned(&self, plan: &BindingPlan) -> bool {
        match &self.target {
            Target::Create {
                operator,
                role,
                tenant,
                ..
            } => is_scope_of(&plan.members, operator, *role, tenant.as_ref()),
            Target::Status { binding, .. } => plan.binding_id() == Some(binding.as_str()),
        }
    }
}

/// Whether `value` (a binding or a plan) holds `admin_id` `operator`,
/// `role` `role` and `tenant_id` `tenant`, `null` for `None`.
fn is_scope_of(
    value: &Value,
    operator: &PathValue,
    role: OperatorRole,
    tenant: Option<&PathValue>,
) -> bool {
    let scope = tenant.map_or(Value::Null, |tenant| {
        Value::String(tenant.as_str().to_owned())
    });
    text(value, "admin_id") == Some(operator.as_str())
        && text(value, "role") == Some(role.as_str())
        && value.member("tenant_id") == Some(&scope)
}

/// The plan of a role binding operation, either kind
/// (`service/src/operation/operator_plan.rs`, `BindingPlan`).
pub(super) struct BindingPlan {
    /// The plan as parsed, its `binding_id`, `admin_id`, `role` and
    /// `tenant_id` compared by member.
    members: Value,
}

impl BindingPlan {
    /// The plan of the text `plan` when it is exactly the service's five
    /// members in their canonical order, with the bounds of the service's
    /// `BindingPlan::from_plan` (each ID 1 to [`MAX_ID_BYTES`] bytes) and
    /// the columns' (no NUL, [`is_stored_id`]): `admin_id` (an operator's
    /// ID, [`is_operator_id`], so no reserved actor ID), `binding_id` (a
    /// stored ID), `requester_credential_id` (a stored ID, the requester's,
    /// compared with nothing), `role` (a stored name) and `tenant_id`
    /// (`null` or a stored ID), the role taking that scope ([`is_scope`]:
    /// the service checks it before it queues a create, and an enable's
    /// plan is a stored row's); else `None`.
    pub(super) fn parse(plan: &str) -> Option<Self> {
        let members = json::parse(plan.as_bytes())?;
        let Value::Object(fields) = &members else {
            return None;
        };
        let [
            (admin, Value::String(admin_id)),
            (binding, Value::String(binding_id)),
            (requester, Value::String(credential)),
            (named, Value::String(role)),
            (scope, tenant_id),
        ] = fields.as_slice()
        else {
            return None;
        };
        let tenant = match tenant_id {
            Value::Null => true,
            Value::String(tenant_id) => is_stored_id(tenant_id, MAX_ID_BYTES),
            _ => false,
        };
        (admin == "admin_id"
            && is_operator_id(admin_id)
            && binding == "binding_id"
            && is_stored_id(binding_id, MAX_ID_BYTES)
            && requester == "requester_credential_id"
            && is_stored_id(credential, MAX_ID_BYTES)
            && named == "role"
            && OperatorRole::parse(role).is_some()
            && scope == "tenant_id"
            && tenant
            && is_scope(fields))
        .then_some(Self { members })
    }

    /// The plan's `binding_id`.
    fn binding_id(&self) -> Option<&str> {
        text(&self.members, "binding_id")
    }

    /// Whether the binding `object` (of the binding's shape) is the plan's:
    /// its `id` the plan's `binding_id`, its `admin_id`, `role` and
    /// `tenant_id` the plan's (immutable, and an enable's plan holds the
    /// stored ones). An approve's object ([`super::decide`]).
    pub(super) fn is_binding(&self, object: &Value) -> bool {
        text(object, "id") == self.binding_id()
            && ["admin_id", "role", "tenant_id"]
                .into_iter()
                .all(|name| object.member(name) == self.members.member(name))
    }
}

/// Sends `write` at `remote` over one connection: the instance read, then
/// the write with `Connection: close`. `progress` is told each step as it
/// starts. The checked answer ([`RoleWrite::answer`]).
///
/// # Errors
///
/// [`RemoteError`]: a refusal (exit 1), a write's unknown outcome
/// ([`RemoteError::is_unknown`], exit 5), else exit 6: nothing was changed.
pub fn write_role(
    remote: &Remote<'_>,
    write: &RoleWrite,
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
