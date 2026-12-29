//! The principal binding writes (S10b-8;
//! `docs/proposals/workload-admin-routes.md`, "S10b", and
//! `docs/proposals/operator-cli-remote.md`, "Commands", "HTTP" and "D3
//! gated writes"): `remote bindings create`, `update`, `disable` and
//! `delete`, each over one connection ([`write_binding`]): the instance
//! read, then the write, the connection's last ([`Session::write`], with
//! `Connection: close`). A binding is a tenant's, named in its path with
//! the tenant.
//!
//! - A create: `POST /admin/v1/tenants/{tenant}/bindings`, its body the
//!   `--body` file as [`super::body`] checks it, with
//!   `"acknowledge_widening":true` appended for `--acknowledge-widening`.
//!   Its answer: 201 `{"result":"applied","object":<binding>}` or (only
//!   with the flag) 202 `{"result":"pending","operation":<operation>}` of
//!   kind [`BINDING_CREATE_KIND`].
//! - An update: `PATCH .../bindings/{binding}`, its body the file with
//!   `"expected_revision":N` and, for the flag,
//!   `"acknowledge_widening":true` appended: the full replace of `name`,
//!   `profile`, `claim_match_policy` and `status` (the two references never
//!   change), or the short disable. Its answer: 200 applied, or (only with
//!   the flag) 202 pending of kind [`BINDING_UPDATE_KIND`], the operation's
//!   `expected_revision` the `--expected-revision`.
//! - A disable: the same `PATCH` with exactly
//!   `{"status":"disabled","expected_revision":N}`, never gated: its answer
//!   is 200 applied only.
//! - A delete: `DELETE .../bindings/{binding}` with exactly
//!   `{"expected_revision":N}`, `,"acknowledge_widening":true` before its
//!   `}` for the flag. Its answer: 200 applied, the binding as it was at
//!   `--expected-revision`, or (only with the flag) 202 pending of kind
//!   [`BINDING_DELETE_KIND`].
//!
//! The service gates every create, every update but a disable-only one
//! (the short disable, or a full replace to `disabled` whose other members
//! are the stored ones) and every delete
//! (`service/src/admin/workload.rs`, `create_principal_binding`,
//! `update_principal_binding` and `delete_principal_binding`): without
//! `--acknowledge-widening` it refuses each of them, 422
//! `widening_not_acknowledged` (a delete of an enabled binding is 409
//! `conflict` first), and it applies a disable at once, flag or not.
//!
//! An applied `object` must be of the binding read's exact shape, its
//! `tenant_id` the `--tenant`, holding every predicate its profile
//! requires ([`Object::is_binding`]), its `id` the `--binding` (all but a
//! create), its `revision` the one the service writes: 1 for a create,
//! `--expected-revision` plus one for an update and a disable, and
//! `--expected-revision` itself for a delete (each from 1:
//! [`ExpectedRevision::is_stored`]); for a create and a full replace, its
//! `name`, `profile`, `status` and `claim_match_policy` (the same claims
//! and values, the service's map in any order) those sent, and a create's
//! `trust_source_id` and `workload_principal_id` those sent; for a
//! disable (the short form) and a delete, its `status` `disabled` (the
//! service deletes only a disabled binding). A pending `operation` must be
//! of the operation read's exact shape, its `tenant_id` the `--tenant`, of
//! the write's kind, its `outcome` `pending`, its own `revision` 1, its
//! `expected_revision` 0 for a create and `--expected-revision` for an
//! update and a delete, its `plan` exactly the service's members of its
//! kind ([`PrincipalBindingPlan::parse`]): a create's of the members sent,
//! with complete snapshots of a trust source and a workload principal of
//! the `--tenant`; an update's of `binding_id` `--binding` and the members
//! sent, never a disable-only one; a delete's of `binding_id` `--binding`
//! and its binding of the `--tenant` at `--expected-revision`. Any other
//! 2xx, or one of another shape, is [`RemoteError::WriteFailed`] with
//! [`ReadFailure::Shape`]: exit 5, the write may have been applied.
//!
//! A create or full replace whose body the service never applies as sent
//! ([`BindingBody::Unaccepted`]) is still sent
//! ([`BindingWrite::sends_unaccepted_body`]), the refusal the service or
//! the database gives the caller's answer; any 2xx (success) status to it,
//! whole or failed after it, is exit 5 of [`ReadFailure::UnacceptedBody`].
//! A status the service never answers to a write sent without
//! `--acknowledge-widening`, whole or failed after it, contradicts it:
//! exit 5 of [`ReadFailure::Unacknowledged`] for any 2xx to a create, a
//! delete, or an update that sends the status `enabled` (every such update
//! widens), of [`ReadFailure::UnacknowledgedPending`] for the 202 to any
//! other full replace (the service applies a disable-only one at once and
//! refuses any other). The 202 to a disable or to an update of the short
//! disable's form, which the service applies at once, whole or failed
//! after it, is exit 5 of [`ReadFailure::NeverPending`]. No error holds a
//! byte of the body, of the answer or of the command line.

use std::fmt;

use super::{
    body::{BindingBody, BindingCopied, BodyError, binding_create_body, binding_update_body},
    client::{Deadline, ReadFailure, RemoteError, Session, Step},
    config::{ExpectedRevision, PathValue},
    decide::Remote,
    dry_run::{self, Change, Expected, Preview},
    http::{Request, Seen},
    json::{self, Value},
    reads::{
        BINDING_PROFILES, MAX_ID_BYTES, Object, has_required_claims, is_claim_policy,
        is_destination, is_planned_binding, is_planned_trust_source, is_planned_workload_principal,
        is_stored_id,
    },
    source_write::{Written, classified, is_integer, stored_successor, text},
};

/// The kind of the pending operation of a principal binding create.
pub const BINDING_CREATE_KIND: &str = "principal_binding_create";
/// The kind of the pending operation of a principal binding update.
pub const BINDING_UPDATE_KIND: &str = "principal_binding_update";
/// The kind of the pending operation of a principal binding delete.
pub const BINDING_DELETE_KIND: &str = "principal_binding_delete";

/// Which principal binding write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum BindingVerb {
    /// `remote bindings create`.
    Create,
    /// `remote bindings update`.
    Update,
    /// `remote bindings disable`.
    Disable,
    /// `remote bindings delete`.
    Delete,
}

/// One principal binding write, its body built and checked. `Debug`
/// prints the type's name only.
pub struct BindingWrite {
    /// The tenant the binding is of (`--tenant`).
    tenant: PathValue,
    /// What the write sends.
    target: Target,
}

impl fmt::Debug for BindingWrite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BindingWrite(..)")
    }
}

/// What the write sends.
enum Target {
    /// A create, its body, what the service reads of it
    /// ([`binding_create_body`]), and whether it carries the
    /// acknowledgement.
    Create {
        body: Vec<u8>,
        read: BindingBody,
        acknowledge_widening: bool,
    },
    /// An update of `binding`, its body (the revision and the
    /// acknowledgement appended to it), what the service reads of it
    /// ([`binding_update_body`]: the short disable or a full replace), and
    /// whether it carries the acknowledgement.
    Update {
        binding: PathValue,
        expected_revision: ExpectedRevision,
        body: Vec<u8>,
        read: BindingBody,
        acknowledge_widening: bool,
    },
    /// The short disable of `binding`.
    Disable {
        binding: PathValue,
        expected_revision: ExpectedRevision,
    },
    /// The delete of `binding`, and whether it carries the
    /// acknowledgement.
    Delete {
        binding: PathValue,
        expected_revision: ExpectedRevision,
        acknowledge_widening: bool,
    },
}

impl BindingWrite {
    /// The create of a principal binding of `tenant` from the `--body` file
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
        let (body, read) = binding_create_body(file, acknowledge_widening)?;
        Ok(Self {
            tenant,
            target: Target::Create {
                body,
                read,
                acknowledge_widening,
            },
        })
    }

    /// The update of the principal binding `binding` of `tenant` from the
    /// `--body` file `file`, `"expected_revision":N` appended, then
    /// `"acknowledge_widening":true` for `acknowledge_widening`. A stored
    /// binding is at a revision from 1 ([`ExpectedRevision::is_stored`]):
    /// the command line refuses an `expected_revision` of 0 before any
    /// connection.
    ///
    /// # Errors
    ///
    /// [`BodyError`]: nothing is sent.
    pub fn update(
        tenant: PathValue,
        binding: PathValue,
        file: &[u8],
        expected_revision: ExpectedRevision,
        acknowledge_widening: bool,
    ) -> Result<Self, BodyError> {
        let (body, read) = binding_update_body(file, expected_revision, acknowledge_widening)?;
        Ok(Self {
            tenant,
            target: Target::Update {
                binding,
                expected_revision,
                body,
                read,
                acknowledge_widening,
            },
        })
    }

    /// The short disable of the principal binding `binding` of `tenant`. As
    /// for [`Self::update`], the command line refuses an
    /// `expected_revision` of 0.
    #[must_use]
    pub const fn disable(
        tenant: PathValue,
        binding: PathValue,
        expected_revision: ExpectedRevision,
    ) -> Self {
        Self {
            tenant,
            target: Target::Disable {
                binding,
                expected_revision,
            },
        }
    }

    /// The delete of the principal binding `binding` of `tenant`,
    /// `"acknowledge_widening":true` in its body for `acknowledge_widening`.
    /// As for [`Self::update`], the command line refuses an
    /// `expected_revision` of 0.
    #[must_use]
    pub const fn delete(
        tenant: PathValue,
        binding: PathValue,
        expected_revision: ExpectedRevision,
        acknowledge_widening: bool,
    ) -> Self {
        Self {
            tenant,
            target: Target::Delete {
                binding,
                expected_revision,
                acknowledge_widening,
            },
        }
    }

    /// Which write.
    #[must_use]
    pub const fn verb(&self) -> BindingVerb {
        match self.target {
            Target::Create { .. } => BindingVerb::Create,
            Target::Update { .. } => BindingVerb::Update,
            Target::Disable { .. } => BindingVerb::Disable,
            Target::Delete { .. } => BindingVerb::Delete,
        }
    }

    /// Whether the write sends the binding's short disable: a disable, or
    /// an update whose body file holds `{"status":"disabled"}` alone
    /// without `--acknowledge-widening` (a short disable's body). The
    /// service applies it at once and never queues it.
    #[must_use]
    pub const fn is_short_disable(&self) -> bool {
        matches!(
            self.target,
            Target::Disable { .. }
                | Target::Update {
                    read: BindingBody::ShortDisable,
                    ..
                }
        )
    }

    /// Whether the write is a create or full replace whose body the service
    /// never applies as sent (a member missing, one more, or a value the
    /// service or its database refuses). It is sent all the same; its
    /// unknown outcome is reconciled by checking the body, not by the reads
    /// of a write the service may have applied or queued.
    #[must_use]
    pub const fn sends_unaccepted_body(&self) -> bool {
        self.refused().is_some()
    }

    /// The binding written (`--binding`), none for a create.
    const fn binding(&self) -> Option<&PathValue> {
        match &self.target {
            Target::Create { .. } => None,
            Target::Update { binding, .. }
            | Target::Disable { binding, .. }
            | Target::Delete { binding, .. } => Some(binding),
        }
    }

    /// The write's request.
    pub(crate) fn request(&self) -> Request {
        let tenant = &self.tenant;
        match &self.target {
            Target::Create { body, .. } => Request::binding_create(tenant, body.clone()),
            Target::Update { binding, body, .. } => {
                Request::binding_update(tenant, binding, body.clone())
            }
            Target::Disable {
                binding,
                expected_revision,
            } => Request::binding_disable(tenant, binding, *expected_revision),
            Target::Delete {
                binding,
                expected_revision,
                acknowledge_widening,
            } => {
                Request::binding_delete(tenant, binding, *expected_revision, *acknowledge_widening)
            }
        }
    }

    /// What the write's dry run must answer: the binding created, the
    /// `--binding` updated or deleted, or the operation a create, a delete
    /// or an update (but the short disable, never gated) would leave
    /// pending.
    fn expected(&self) -> Expected<'_> {
        const KIND: &str = "principal_binding";
        let tenant = Some(&self.tenant);
        match &self.target {
            Target::Create { .. } => {
                Expected::create(KIND).or_pending(BINDING_CREATE_KIND, tenant, 0)
            }
            Target::Update {
                binding,
                expected_revision,
                ..
            } if !self.is_short_disable() => Expected::update(KIND, binding).or_pending(
                BINDING_UPDATE_KIND,
                tenant,
                expected_revision.get(),
            ),
            Target::Update { binding, .. } | Target::Disable { binding, .. } => {
                Expected::update(KIND, binding)
            }
            Target::Delete {
                binding,
                expected_revision,
                ..
            } => Expected::applied(vec![Change::Delete(KIND, binding)]).or_pending(
                BINDING_DELETE_KIND,
                tenant,
                expected_revision.get(),
            ),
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
    /// other status or shape: exit 5; with [`ReadFailure::UnacceptedBody`]
    /// for any 2xx to a body the service refuses (`Self::refused`); with
    /// [`ReadFailure::Unacknowledged`], [`ReadFailure::UnacknowledgedPending`]
    /// or [`ReadFailure::NeverPending`] for a status the service never
    /// answers to the write as sent (`Self::contradicted`).
    pub fn answer(&self, status: u16, body: &[u8]) -> Result<Written, RemoteError> {
        if let Some(failure) = self.contradicted(Seen::of(status)) {
            return Err(RemoteError::WriteFailed(failure));
        }
        let applied_status = if self.binding().is_some() { 200 } else { 201 };
        classified(
            (status, body),
            applied_status,
            |value| self.is_applied(value),
            |value| self.is_pending(value),
        )
    }

    /// Whether `value` is the binding the write applied (the module docs).
    fn is_applied(&self, value: &Value) -> bool {
        let revision = match &self.target {
            Target::Create { .. } => Some(1),
            Target::Update {
                expected_revision, ..
            }
            | Target::Disable {
                expected_revision, ..
            } => stored_successor(*expected_revision),
            // A delete answers the binding as it was, at the revision it
            // removed.
            Target::Delete {
                expected_revision, ..
            } => expected_revision
                .is_stored()
                .then(|| expected_revision.get()),
        };
        let base = Object::is_binding(value, Some(&self.tenant))
            && self
                .binding()
                .is_none_or(|binding| text(value, "id") == Some(binding.as_str()))
            && revision.is_some_and(|revision| is_integer(value, "revision", revision));
        let disabled = text(value, "status") == Some("disabled");
        base && match &self.target {
            Target::Create { read, .. } | Target::Update { read, .. } => match read {
                BindingBody::Copied(copied) => holds(value, copied),
                BindingBody::ShortDisable => disabled,
                BindingBody::Unaccepted => false,
            },
            Target::Disable { .. } | Target::Delete { .. } => disabled,
        }
    }

    /// Whether `value` is the pending operation of the write, as the
    /// service inserts it: of the tenant, of the write's kind, `outcome`
    /// `pending`, its own `revision` 1, its `expected_revision` 0 for a
    /// create and the stored `--expected-revision` for an update and a
    /// delete, its `plan` exactly the service's members of its kind
    /// ([`PrincipalBindingPlan::parse`]) and the write's
    /// ([`Self::is_planned`]); sent with `--acknowledge-widening` (without
    /// it, the service queues nothing: [`Self::contradicted`]). A disable
    /// is never gated.
    fn is_pending(&self, value: &Value) -> bool {
        let (kind, expected) = match &self.target {
            Target::Create {
                acknowledge_widening: true,
                ..
            } => (BINDING_CREATE_KIND, 0),
            Target::Update {
                acknowledge_widening: true,
                expected_revision,
                ..
            } if expected_revision.is_stored() => (BINDING_UPDATE_KIND, expected_revision.get()),
            Target::Delete {
                acknowledge_widening: true,
                expected_revision,
                ..
            } if expected_revision.is_stored() => (BINDING_DELETE_KIND, expected_revision.get()),
            _ => return false,
        };
        Object::is_operation(value, Some(&self.tenant))
            && text(value, "kind") == Some(kind)
            && text(value, "outcome") == Some("pending")
            && is_integer(value, "revision", 1)
            && is_integer(value, "expected_revision", expected)
            && text(value, "plan")
                .and_then(|plan| PrincipalBindingPlan::parse(kind, plan, self.tenant.as_str()))
                .is_some_and(|plan| self.is_planned(&plan))
    }

    /// Whether `plan` is the write's: a create's of the members sent, an
    /// update's of `binding_id` `--binding` and the members sent, a delete's
    /// of `binding_id` `--binding` and its binding, of the `--tenant`, at
    /// `--expected-revision`.
    fn is_planned(&self, plan: &PrincipalBindingPlan) -> bool {
        match &self.target {
            Target::Create {
                read: BindingBody::Copied(copied),
                ..
            } => holds(&plan.members, copied),
            Target::Update {
                binding,
                read: BindingBody::Copied(copied),
                ..
            } => plan.binding_id() == Some(binding.as_str()) && holds(&plan.members, copied),
            Target::Delete {
                binding,
                expected_revision,
                ..
            } => {
                plan.binding_id() == Some(binding.as_str())
                    && plan.members.member("binding").is_some_and(|planned| {
                        is_integer(planned, "revision", expected_revision.get())
                            && text(planned, "tenant_id") == Some(self.tenant.as_str())
                    })
            }
            Target::Create { .. } | Target::Update { .. } | Target::Disable { .. } => false,
        }
    }

    /// The failure the service's answer to this write cannot avoid, if it
    /// is a 2xx: [`ReadFailure::UnacceptedBody`] for a create or full
    /// replace whose body the service never applies as sent
    /// ([`BindingBody::Unaccepted`]); else none.
    const fn refused(&self) -> Option<ReadFailure> {
        match self.target {
            Target::Create {
                read: BindingBody::Unaccepted,
                ..
            }
            | Target::Update {
                read: BindingBody::Unaccepted,
                ..
            } => Some(ReadFailure::UnacceptedBody),
            _ => None,
        }
    }

    /// The failure that a response of the status `seen` (whole, or what
    /// was received of it) shows: for a write the service refuses
    /// ([`Self::refused`]), any 2xx (success) status, that refusal's; for a
    /// write sent without `--acknowledge-widening`, which the service
    /// answers with no 2xx at all (a create, a delete, an update that sends
    /// the status `enabled`: each widens, and the service refuses it
    /// unacknowledged), [`ReadFailure::Unacknowledged`] for any 2xx, or
    /// with no 202 (any other full replace: the service applies a
    /// disable-only one at once and refuses any other),
    /// [`ReadFailure::UnacknowledgedPending`] for the 202; for the short
    /// disable, as a disable or as an update (applied at once, never
    /// queued), [`ReadFailure::NeverPending`] for the 202; else none. A 200,
    /// or a status cut off before its digits tell it is 202, may be the
    /// service's to a full replace to `disabled`, and is none.
    fn contradicted(&self, seen: Seen) -> Option<ReadFailure> {
        if let (Some(failure), Seen::Success | Seen::Pending) = (self.refused(), seen) {
            return Some(failure);
        }
        match (&self.target, seen) {
            (
                Target::Create {
                    acknowledge_widening: false,
                    ..
                }
                | Target::Delete {
                    acknowledge_widening: false,
                    ..
                },
                Seen::Success | Seen::Pending,
            ) => Some(ReadFailure::Unacknowledged),
            (
                Target::Update {
                    acknowledge_widening: false,
                    read: BindingBody::Copied(copied),
                    ..
                },
                Seen::Success | Seen::Pending,
            ) if copied.status == "enabled" => Some(ReadFailure::Unacknowledged),
            (
                Target::Disable { .. }
                | Target::Update {
                    read: BindingBody::ShortDisable,
                    ..
                },
                Seen::Pending,
            ) => Some(ReadFailure::NeverPending),
            (
                Target::Update {
                    acknowledge_widening: false,
                    ..
                },
                Seen::Pending,
            ) => Some(ReadFailure::UnacknowledgedPending),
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

/// Whether `value` (an applied binding, or a create's or an update's plan)
/// holds what a create or a full replace sent that the service copies
/// (`copied`): `name`, `profile` and `status`, `claim_match_policy` the
/// same claims with the same values ([`holds_policy`]), and a create's
/// `trust_source_id` and `workload_principal_id`.
fn holds(value: &Value, copied: &BindingCopied) -> bool {
    text(value, "name") == Some(copied.name.as_str())
        && text(value, "profile") == Some(copied.profile.as_str())
        && text(value, "status") == Some(copied.status.as_str())
        && holds_policy(value, &copied.claim_match_policy)
        && copied
            .references
            .as_ref()
            .is_none_or(|(source, principal)| {
                text(value, "trust_source_id") == Some(source.as_str())
                    && text(value, "workload_principal_id") == Some(principal.as_str())
            })
}

/// Whether `value`'s `claim_match_policy` is an object of exactly the
/// claims of `sent`, each with its value: the service stores a map, so
/// the claims may be sent in any order. Both sides are sorted byte-wise
/// (`sent` once read, [`BindingCopied`]; the stored policy by the shape
/// every caller checked first, [`is_claim_policy`]), so they are compared
/// pairwise.
fn holds_policy(value: &Value, sent: &[(String, String)]) -> bool {
    matches!(value.member("claim_match_policy"), Some(Value::Object(stored))
    if stored.len() == sent.len()
        && stored.iter().zip(sent).all(|((claim, stored), (sent_claim, sent))| {
            claim == sent_claim && stored.as_str() == Some(sent.as_str())
        }))
}

/// The names of a create's plan's members, sorted byte-wise as its
/// canonical text writes them (`CreateBindingPlan::to_plan`,
/// `service/src/operation/binding_plan.rs`).
const CREATE_PLAN: [&str; 10] = [
    "binding_id",
    "claim_match_policy",
    "name",
    "profile",
    "requester_credential_id",
    "status",
    "trust_source",
    "trust_source_id",
    "workload_principal",
    "workload_principal_id",
];

/// The names of an update's plan's members, sorted
/// (`UpdateBindingPlan::to_plan`).
const UPDATE_PLAN: [&str; 8] = [
    "binding_id",
    "changed",
    "claim_match_policy",
    "name",
    "prior",
    "profile",
    "requester_credential_id",
    "status",
];

/// The names of a delete's plan's members, sorted
/// (`DeleteBindingPlan::to_plan`).
const DELETE_PLAN: [&str; 3] = ["binding", "binding_id", "requester_credential_id"];

/// The four mutable members of a binding, sorted byte-wise: the names an
/// update plan's `changed` may hold (the service's `CHANGE_MEMBERS`).
const CHANGE_MEMBERS: [&str; 4] = ["claim_match_policy", "name", "profile", "status"];

/// Which kind of binding plan.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PlanKind {
    Create,
    Update,
    Delete,
}

/// The plan of a principal binding operation, any of the three kinds
/// (`service/src/operation/binding_plan.rs`).
pub(super) struct PrincipalBindingPlan {
    /// Which kind.
    kind: PlanKind,
    /// The plan as parsed, compared by member.
    members: Value,
}

impl PrincipalBindingPlan {
    /// The plan of the text `plan` of an operation of `kind` when it is
    /// exactly the service's members of that kind, in their canonical
    /// order, each of its type and within the bounds the service and the
    /// store keep: each ID a stored one ([`is_stored_id`], at most
    /// [`MAX_ID_BYTES`]; the `requester_credential_id` compared with
    /// nothing); the binding's mutable members as the service checks them
    /// before it queues ([`is_mutable`]): a `name` the column takes
    /// ([`is_destination`]), a `profile` of [`BINDING_PROFILES`], a
    /// `status` `enabled` or `disabled`, a `claim_match_policy` as the store
    /// keeps one ([`is_claim_policy`]) holding each claim its profile
    /// requires ([`has_required_claims`]). A create's `trust_source` is a
    /// complete trust source snapshot as the plan renders it
    /// ([`is_planned_trust_source`]: every member, of its type, its
    /// `proof_bounds` the stored text), its `id` the `trust_source_id`, of
    /// `tenant` (the operation's); its `workload_principal` a complete
    /// principal snapshot ([`is_planned_workload_principal`]), its `id` the
    /// `workload_principal_id`, of `tenant`, of kind `workload` (the
    /// service selects no other: the approve compares both snapshots with
    /// the stored rows, values unknown here); an update's `changed` names
    /// some of [`CHANGE_MEMBERS`], strictly increasing byte-wise, and its
    /// `prior` exactly those members, each of its type and unlike its new
    /// value (the service lists only the members that differ), and is not
    /// a disable-only update, which the service applies at once
    /// ([`is_change`]); a delete's `binding` is a stored binding as the
    /// plan renders it ([`is_planned_binding`]), its `id` the
    /// `binding_id`, of `tenant`, `disabled` (the service queues the delete
    /// of a disabled binding only). Else `None`, and for any other `kind`.
    pub(super) fn parse(kind: &str, plan: &str, tenant: &str) -> Option<Self> {
        let members = json::parse(plan.as_bytes())?;
        let Value::Object(fields) = &members else {
            return None;
        };
        let get = |name: &str| json::member_in(fields, name);
        let id = |name: &str| {
            get(name)
                .and_then(Value::as_str)
                .is_some_and(|id| is_stored_id(id, MAX_ID_BYTES))
        };
        let ids = id("binding_id") && id("requester_credential_id");
        let (kind, fits) = match kind {
            BINDING_CREATE_KIND => (
                PlanKind::Create,
                is_named(fields, &CREATE_PLAN)
                    && id("trust_source_id")
                    && id("workload_principal_id")
                    && is_mutable(fields)
                    && matches!(
                        (get("trust_source"), get("trust_source_id")),
                        (Some(source), Some(id)) if is_planned_trust_source(source, tenant, id)
                    )
                    && matches!(
                        (get("workload_principal"), get("workload_principal_id")),
                        (Some(principal), Some(id))
                            if is_planned_workload_principal(principal, tenant, id)
                    ),
            ),
            BINDING_UPDATE_KIND => (
                PlanKind::Update,
                is_named(fields, &UPDATE_PLAN)
                    && is_mutable(fields)
                    && is_change(fields, get("changed"), get("prior")),
            ),
            BINDING_DELETE_KIND => (
                PlanKind::Delete,
                is_named(fields, &DELETE_PLAN)
                    && get("binding").is_some_and(|binding| {
                        is_planned_binding(binding)
                            && binding.member("id") == get("binding_id")
                            && text(binding, "tenant_id") == Some(tenant)
                            && text(binding, "status") == Some("disabled")
                    }),
            ),
            _ => return None,
        };
        (ids && fits).then_some(Self { kind, members })
    }

    /// The plan's `binding_id`.
    fn binding_id(&self) -> Option<&str> {
        text(&self.members, "binding_id")
    }

    /// Whether the binding `object` (of the binding read's shape, checked
    /// by the caller) is what the approve of this plan writes at
    /// `expected_revision` (the approve's `--expected-revision`, already
    /// checked equal to the operation's): a create's new row, at revision
    /// 1 from `expected_revision` 0, its `id` the plan's `binding_id`, its
    /// `name`, `trust_source_id`, `profile`, `claim_match_policy`,
    /// `workload_principal_id` and `status` the plan's; an update's row at
    /// one past a stored `expected_revision`, its `id` the plan's
    /// `binding_id`, its `name`, `profile`, `claim_match_policy` and
    /// `status` the plan's new ones; a delete's binding as it was, at a
    /// stored `expected_revision`, every member the plan's `binding`'s
    /// (`disabled`, as the plan's). Any other `expected_revision` is not
    /// one of such an operation: no answer matches.
    pub(super) fn is_applied(&self, object: &Value, expected_revision: ExpectedRevision) -> bool {
        let same = |name: &str| {
            object
                .member(name)
                .is_some_and(|value| self.members.member(name) == Some(value))
        };
        let is_named_binding =
            text(object, "id").is_some() && text(object, "id") == self.binding_id();
        match self.kind {
            PlanKind::Create => {
                expected_revision.get() == 0
                    && is_integer(object, "revision", 1)
                    && is_named_binding
                    && [
                        "name",
                        "trust_source_id",
                        "profile",
                        "claim_match_policy",
                        "workload_principal_id",
                        "status",
                    ]
                    .into_iter()
                    .all(same)
            }
            PlanKind::Update => {
                stored_successor(expected_revision)
                    .is_some_and(|revision| is_integer(object, "revision", revision))
                    && is_named_binding
                    && CHANGE_MEMBERS.into_iter().all(same)
            }
            PlanKind::Delete => {
                expected_revision.is_stored()
                    && is_integer(object, "revision", expected_revision.get())
                    && matches!(
                        (self.members.member("binding"), object),
                        (Some(Value::Object(planned)), Value::Object(members))
                            if planned.len() == members.len()
                                && members.iter().all(|(name, value)| {
                                    json::member_in(planned, name) == Some(value)
                                })
                    )
            }
        }
    }
}

/// Whether `fields` are exactly the members `names`, in that order.
fn is_named(fields: &[(String, Value)], names: &[&str]) -> bool {
    fields.len() == names.len()
        && fields
            .iter()
            .zip(names)
            .all(|((name, _), expected)| name == expected)
}

/// Whether the binding's mutable member `name` holds `value` of its type
/// and bounds ([`PrincipalBindingPlan::parse`]); a policy's required
/// claims are checked with its profile ([`is_mutable`]).
fn is_member(name: &str, value: &Value) -> bool {
    match (name, value) {
        ("claim_match_policy", policy) => is_claim_policy(policy),
        ("name", Value::String(name)) => is_destination(name),
        ("profile", Value::String(profile)) => BINDING_PROFILES.contains(&profile.as_str()),
        ("status", Value::String(status)) => matches!(status.as_str(), "enabled" | "disabled"),
        _ => false,
    }
}

/// Whether `fields` (a create's or an update's plan) hold the binding's
/// four mutable members, each of its type ([`is_member`]), the policy
/// holding every claim the profile requires ([`has_required_claims`]).
fn is_mutable(fields: &[(String, Value)]) -> bool {
    let get = |name: &str| json::member_in(fields, name);
    CHANGE_MEMBERS
        .into_iter()
        .all(|name| get(name).is_some_and(|value| is_member(name, value)))
        && matches!(
            (get("profile"), get("claim_match_policy")),
            (Some(Value::String(profile)), Some(Value::Object(policy)))
                if has_required_claims(profile, policy)
        )
}

/// Whether an update plan's `changed` and `prior`, of the plan `fields`,
/// are the service's: `changed` some of [`CHANGE_MEMBERS`], strictly
/// increasing byte-wise; `prior` exactly those members in that order (its
/// canonical order too), each of its type ([`is_member`]) and unlike the
/// plan's new value; the stored row the plan was read from (its `prior`
/// value of a member it changes, else its new one) a row the table holds,
/// its policy holding every claim its profile requires
/// ([`has_required_claims`], the `0008` checks the locked row satisfies:
/// `service/migrations/0008_binding_required_predicates.sql`); and not a
/// disable-only update (`changed` empty or `status` alone, to
/// `disabled`), which the service applies at once and never queues.
fn is_change(fields: &[(String, Value)], changed: Option<&Value>, prior: Option<&Value>) -> bool {
    let (Some(Value::Array(changed)), Some(Value::Object(prior))) = (changed, prior) else {
        return false;
    };
    let names: Option<Vec<&str>> = changed.iter().map(Value::as_str).collect();
    let Some(names) = names else {
        return false;
    };
    // The service applies a disable-only update at once and never queues
    // it: its `changed` empty or `status` alone, its new `status`
    // `disabled` (`update_principal_binding`, `disable_only`).
    let disable_only = names.iter().all(|name| *name == "status")
        && matches!(json::member_in(fields, "status"),
            Some(Value::String(status)) if status == "disabled");
    // The stored row's profile and policy: the prior value of a changed
    // member, else the plan's (an unchanged member's new value is the
    // stored one).
    let stored =
        |name: &str| json::member_in(prior, name).or_else(|| json::member_in(fields, name));
    let stored_bound = matches!(
        (stored("profile"), stored("claim_match_policy")),
        (Some(Value::String(profile)), Some(Value::Object(policy)))
            if has_required_claims(profile, policy)
    );
    !disable_only
        && stored_bound
        && names.iter().all(|name| CHANGE_MEMBERS.contains(name))
        && names.windows(2).all(|pair| pair[0] < pair[1])
        && is_named(prior, &names)
        && prior.iter().all(|(name, value)| {
            is_member(name, value) && json::member_in(fields, name) != Some(value)
        })
}

/// Sends `write` at `remote` over one connection: the instance read, then
/// the write with `Connection: close`. `progress` is told each step as it
/// starts. The checked answer ([`BindingWrite::answer`]).
///
/// # Errors
///
/// [`RemoteError`]: a refusal (exit 1), a write's unknown outcome
/// ([`RemoteError::is_unknown`], exit 5), else exit 6: nothing was changed.
pub fn write_binding(
    remote: &Remote<'_>,
    write: &BindingWrite,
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
