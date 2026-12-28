//! The service grant writes (S10b-10;
//! `docs/proposals/workload-admin-routes.md`, "S10b", and
//! `docs/proposals/operator-cli-remote.md`, "Commands", "HTTP" and "D3
//! gated writes"): `remote grants create`, `update`, `disable` and
//! `delete`, and the list-set writes `remote grants bindings add` and
//! `remove` and `remote grants audiences add` and `remove`, each over one
//! connection ([`write_grant`]): the instance read, then the write, the
//! connection's last ([`Session::write`], with `Connection: close`). A
//! grant is a tenant's, named in its path with the tenant.
//!
//! - A create: `POST /admin/v1/tenants/{tenant}/grants`, its body the
//!   `--body` file as [`super::body`] checks it, with
//!   `"acknowledge_widening":true` appended for `--acknowledge-widening`.
//!   Its answer: 201 `{"result":"applied","object":<grant>}` or (only with
//!   the flag, and never for a dormant impersonation grant) 202
//!   `{"result":"pending","operation":<operation>}` of kind
//!   [`GRANT_CREATE_KIND`].
//! - An update: `PATCH .../grants/{grant}` with the file and
//!   `"expected_revision":N` and, for the flag,
//!   `"acknowledge_widening":true` appended: the full replace of the eight
//!   mutable members, or the short disable. Its answer: 200 applied, or
//!   (only with the flag) 202 pending of kind [`GRANT_UPDATE_KIND`].
//! - A disable: the same `PATCH` with exactly
//!   `{"status":"disabled","expected_revision":N}`, never gated: its answer
//!   is 200 applied only.
//! - A delete: `DELETE .../grants/{grant}` with exactly
//!   `{"expected_revision":N}`, `,"acknowledge_widening":true` before its
//!   `}` for the flag. Its answer: 200 applied, the grant as it was at
//!   `--expected-revision`, or (only with the flag) 202 pending of kind
//!   [`GRANT_DELETE_KIND`].
//! - A binding or an audience addition: `POST .../grants/{grant}/bindings`
//!   with exactly `{"binding_id":"<binding>","expected_revision":N}`, or
//!   `POST .../grants/{grant}/audiences` with exactly
//!   `{"resource_server_id":"<rs>","expected_revision":N}`, each with
//!   `,"acknowledge_widening":true` before its `}` for the flag. Its
//!   answer: 200 applied, the grant one revision on, or (only with the
//!   flag) 202 pending of kind [`GRANT_BINDING_ADD_KIND`] or
//!   [`GRANT_AUDIENCE_ADD_KIND`].
//! - A binding or an audience removal: `DELETE .../bindings/{binding}` or
//!   `.../audiences/{rs}` with exactly `{"expected_revision":N}`, never
//!   gated: its answer is 200 applied only.
//!
//! The service gates every create but that of a dormant impersonation
//! grant (`impersonation`, `disabled`, `requires_reapproval`, applied at
//! once, flag or not), every update but a disable-only one (the short
//! disable, or a full replace to `disabled` whose other members are the
//! stored ones), every delete and every addition
//! (`service/src/admin/workload.rs`, `create_service_grant`,
//! `update_service_grant`, `delete_service_grant`,
//! `add_service_grant_binding` and `add_service_grant_resource_server`):
//! without `--acknowledge-widening` it refuses each of them, 422
//! `widening_not_acknowledged` (some refusals come first: a delete of an
//! enabled grant, any write but a create of an impersonation grant, 409
//! `conflict`), and it applies a disable and a removal at once, flag or
//! not (the removals and the disable take no flag here).
//!
//! An applied `object` must be of the grant read's exact shape, its
//! `tenant_id` the `--tenant`, a row the table stores
//! ([`Object::is_grant`]), its `id` the `--grant` (all but a create), its
//! `revision` the one the service writes: 1 for a create,
//! `--expected-revision` plus one for an update, a disable, an addition
//! and a removal, and `--expected-revision` itself for a delete (each from
//! 1: [`ExpectedRevision::is_stored`]); not an impersonation grant (the
//! service writes none but its create); for a create and a full replace,
//! each member sent: `name`, `scopes`, `default_scopes`, `max_ttl`,
//! `valid_until`, `status` and `activation_state` as sent,
//! `resource_constraints` an object of the same members and values as
//! `jsonb` keeps them ([`same_json`]), and a create's
//! `actor_principal_id`, `target_service_id`, `mode` and two lists (each
//! the IDs sent, sorted, as the service answers them); for a disable (the
//! short form) and a delete, its `status` `disabled` (the service deletes
//! only a disabled grant); for an addition, its list holding the ID added,
//! at most [`MAX_GRANT_LIST`] of them, and its `resource_constraints` an
//! object; for a removal, its list without the ID removed (a removal and
//! the short disable answer a `resource_constraints` the service cannot
//! render as `null`). A pending `operation` must be of the operation
//! read's exact shape, its `tenant_id` the `--tenant`, of the write's
//! kind, its `outcome` `pending`, its own `revision` 1, its
//! `expected_revision` 0 for a create and `--expected-revision` for every
//! other, its `plan` exactly the service's members of its kind, every
//! stored row it carries whole ([`GrantPlan::parse`]), and the write's:
//! a create's of the members sent; an update's of `grant_id` `--grant`
//! and the members sent; a delete's of `grant_id` `--grant` and its grant
//! at `--expected-revision`; an addition's of `grant_id` `--grant`, the
//! ID added and its grant at `--expected-revision`. Any other 2xx, or one
//! of another shape, is [`RemoteError::WriteFailed`] with
//! [`ReadFailure::Shape`]: exit 5, the write may have been applied.
//!
//! A create or full replace whose body the service never applies as sent
//! ([`GrantBody::Unaccepted`]) is still sent
//! ([`GrantWrite::sends_unaccepted_body`]), the refusal the service or
//! the database gives the caller's answer; any 2xx (success) status to it,
//! whole or failed after it, is exit 5 of [`ReadFailure::UnacceptedBody`].
//! A status the service never answers to a write as sent, whole or failed
//! after it, contradicts it: exit 5 of [`ReadFailure::Unacknowledged`] for
//! any 2xx to a create (but a dormant impersonation grant's), a delete,
//! an addition, or an update that sends the status `enabled` (every such
//! update widens), each sent without `--acknowledge-widening`; of
//! [`ReadFailure::UnacknowledgedPending`] for the 202 to any other full
//! replace sent without it (the service applies a disable-only one at
//! once and refuses any other); of [`ReadFailure::NeverPending`] for the
//! 202 to a disable, an update of the short disable's form, a removal or
//! the create of a dormant impersonation grant, which the service applies
//! at once. No error holds a byte of the body, of the answer or of the
//! command line.

use std::fmt;

use super::{
    body::{
        BodyError, GrantBody, GrantCopied, MAX_GRANT_LIST, grant_create_body, grant_update_body,
    },
    client::{Deadline, ReadFailure, RemoteError, Session, Step},
    config::{ExpectedRevision, PathValue},
    decide::Remote,
    dry_run::{self, Change, Expected, Preview},
    http::{Request, Seen},
    json::{self, Value},
    reads::{
        MAX_ID_BYTES, Object, is_planned_assignment, is_planned_binding, is_planned_grant,
        is_planned_grant_member, is_planned_resource_server, is_planned_service_principal,
        is_stored_grant, is_stored_id, json_text,
    },
    resource_server_write::holds_list,
    service_write::same_json,
    source_write::{Written, classified, is_integer, stored_successor, text},
};

/// The kind of the pending operation of a service grant create.
pub const GRANT_CREATE_KIND: &str = "service_grant_create";
/// The kind of the pending operation of a service grant update.
pub const GRANT_UPDATE_KIND: &str = "service_grant_update";
/// The kind of the pending operation of a service grant delete.
pub const GRANT_DELETE_KIND: &str = "service_grant_delete";
/// The kind of the pending operation of a binding's addition to a grant.
pub const GRANT_BINDING_ADD_KIND: &str = "service_grant_binding_add";
/// The kind of the pending operation of an audience's addition to a grant.
pub const GRANT_AUDIENCE_ADD_KIND: &str = "service_grant_audience_add";

/// Which service grant write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum GrantVerb {
    /// `remote grants create`.
    Create,
    /// `remote grants update`.
    Update,
    /// `remote grants disable`.
    Disable,
    /// `remote grants delete`.
    Delete,
    /// `remote grants bindings add`.
    BindingAdd,
    /// `remote grants bindings remove`.
    BindingRemove,
    /// `remote grants audiences add`.
    AudienceAdd,
    /// `remote grants audiences remove`.
    AudienceRemove,
}

/// One service grant write, its body built and checked. `Debug` prints
/// the type's name only.
pub struct GrantWrite {
    /// The tenant the grant is of (`--tenant`).
    tenant: PathValue,
    /// What the write sends.
    target: Target,
}

impl fmt::Debug for GrantWrite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GrantWrite(..)")
    }
}

/// Which list of a grant a list-set write changes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum List {
    /// `allowed_binding_ids`, by `--binding`.
    Bindings,
    /// `resource_server_ids`, by `--resource-server`.
    Audiences,
}

impl List {
    /// The grant's member that holds the list.
    const fn member(self) -> &'static str {
        match self {
            Self::Bindings => "allowed_binding_ids",
            Self::Audiences => "resource_server_ids",
        }
    }

    /// The kind of the pending operation of an addition to the list.
    const fn add_kind(self) -> &'static str {
        match self {
            Self::Bindings => GRANT_BINDING_ADD_KIND,
            Self::Audiences => GRANT_AUDIENCE_ADD_KIND,
        }
    }
}

/// What the write sends.
enum Target {
    /// A create, its body, what the service reads of it
    /// ([`grant_create_body`]), and whether it carries the acknowledgement.
    Create {
        body: Vec<u8>,
        read: GrantBody,
        acknowledge_widening: bool,
    },
    /// An update of `grant`, its body (the revision and the acknowledgement
    /// appended to it), what the service reads of it
    /// ([`grant_update_body`]: the short disable or a full replace), and
    /// whether it carries the acknowledgement.
    Update {
        grant: PathValue,
        expected_revision: ExpectedRevision,
        body: Vec<u8>,
        read: GrantBody,
        acknowledge_widening: bool,
    },
    /// The short disable of `grant`.
    Disable {
        grant: PathValue,
        expected_revision: ExpectedRevision,
    },
    /// The delete of `grant`, and whether it carries the acknowledgement.
    Delete {
        grant: PathValue,
        expected_revision: ExpectedRevision,
        acknowledge_widening: bool,
    },
    /// The addition of `id` to the list `list` of `grant`, and whether it
    /// carries the acknowledgement.
    Add {
        grant: PathValue,
        list: List,
        id: PathValue,
        expected_revision: ExpectedRevision,
        acknowledge_widening: bool,
    },
    /// The removal of `id` from the list `list` of `grant`.
    Remove {
        grant: PathValue,
        list: List,
        id: PathValue,
        expected_revision: ExpectedRevision,
    },
}

impl GrantWrite {
    /// The create of a service grant of `tenant` from the `--body` file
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
        let (body, read) = grant_create_body(file, acknowledge_widening)?;
        Ok(Self {
            tenant,
            target: Target::Create {
                body,
                read,
                acknowledge_widening,
            },
        })
    }

    /// The update of the service grant `grant` of `tenant` from the
    /// `--body` file `file`, `"expected_revision":N` appended, then
    /// `"acknowledge_widening":true` for `acknowledge_widening`. A stored
    /// grant is at a revision from 1 ([`ExpectedRevision::is_stored`]): the
    /// command line refuses an `expected_revision` of 0 before any
    /// connection, here and for every write but a create.
    ///
    /// # Errors
    ///
    /// [`BodyError`]: nothing is sent.
    pub fn update(
        tenant: PathValue,
        grant: PathValue,
        file: &[u8],
        expected_revision: ExpectedRevision,
        acknowledge_widening: bool,
    ) -> Result<Self, BodyError> {
        let (body, read) = grant_update_body(file, expected_revision, acknowledge_widening)?;
        Ok(Self {
            tenant,
            target: Target::Update {
                grant,
                expected_revision,
                body,
                read,
                acknowledge_widening,
            },
        })
    }

    /// The short disable of the service grant `grant` of `tenant`.
    #[must_use]
    pub const fn disable(
        tenant: PathValue,
        grant: PathValue,
        expected_revision: ExpectedRevision,
    ) -> Self {
        Self {
            tenant,
            target: Target::Disable {
                grant,
                expected_revision,
            },
        }
    }

    /// The delete of the service grant `grant` of `tenant`,
    /// `"acknowledge_widening":true` in its body for `acknowledge_widening`.
    #[must_use]
    pub const fn delete(
        tenant: PathValue,
        grant: PathValue,
        expected_revision: ExpectedRevision,
        acknowledge_widening: bool,
    ) -> Self {
        Self {
            tenant,
            target: Target::Delete {
                grant,
                expected_revision,
                acknowledge_widening,
            },
        }
    }

    /// The addition of the principal binding `binding` to the service
    /// grant `grant` of `tenant`, `"acknowledge_widening":true` in its body
    /// for `acknowledge_widening`.
    #[must_use]
    pub const fn binding_add(
        tenant: PathValue,
        grant: PathValue,
        binding: PathValue,
        expected_revision: ExpectedRevision,
        acknowledge_widening: bool,
    ) -> Self {
        Self {
            tenant,
            target: Target::Add {
                grant,
                list: List::Bindings,
                id: binding,
                expected_revision,
                acknowledge_widening,
            },
        }
    }

    /// The removal of the principal binding `binding` from the service
    /// grant `grant` of `tenant`.
    #[must_use]
    pub const fn binding_remove(
        tenant: PathValue,
        grant: PathValue,
        binding: PathValue,
        expected_revision: ExpectedRevision,
    ) -> Self {
        Self {
            tenant,
            target: Target::Remove {
                grant,
                list: List::Bindings,
                id: binding,
                expected_revision,
            },
        }
    }

    /// The addition of the resource server `server` to the audiences of
    /// the service grant `grant` of `tenant`,
    /// `"acknowledge_widening":true` in its body for `acknowledge_widening`.
    #[must_use]
    pub const fn audience_add(
        tenant: PathValue,
        grant: PathValue,
        server: PathValue,
        expected_revision: ExpectedRevision,
        acknowledge_widening: bool,
    ) -> Self {
        Self {
            tenant,
            target: Target::Add {
                grant,
                list: List::Audiences,
                id: server,
                expected_revision,
                acknowledge_widening,
            },
        }
    }

    /// The removal of the resource server `server` from the audiences of
    /// the service grant `grant` of `tenant`.
    #[must_use]
    pub const fn audience_remove(
        tenant: PathValue,
        grant: PathValue,
        server: PathValue,
        expected_revision: ExpectedRevision,
    ) -> Self {
        Self {
            tenant,
            target: Target::Remove {
                grant,
                list: List::Audiences,
                id: server,
                expected_revision,
            },
        }
    }

    /// Which write.
    #[must_use]
    pub const fn verb(&self) -> GrantVerb {
        match self.target {
            Target::Create { .. } => GrantVerb::Create,
            Target::Update { .. } => GrantVerb::Update,
            Target::Disable { .. } => GrantVerb::Disable,
            Target::Delete { .. } => GrantVerb::Delete,
            Target::Add {
                list: List::Bindings,
                ..
            } => GrantVerb::BindingAdd,
            Target::Add {
                list: List::Audiences,
                ..
            } => GrantVerb::AudienceAdd,
            Target::Remove {
                list: List::Bindings,
                ..
            } => GrantVerb::BindingRemove,
            Target::Remove {
                list: List::Audiences,
                ..
            } => GrantVerb::AudienceRemove,
        }
    }

    /// Whether the write sends the grant's short disable: a disable, or an
    /// update whose body file holds `{"status":"disabled"}` alone without
    /// `--acknowledge-widening` (a short disable's body). The service
    /// applies it at once and never queues it.
    #[must_use]
    pub const fn is_short_disable(&self) -> bool {
        matches!(
            self.target,
            Target::Disable { .. }
                | Target::Update {
                    read: GrantBody::ShortDisable,
                    ..
                }
        )
    }

    /// Whether the write is the create of a dormant impersonation grant
    /// (its body's `mode` `impersonation`, `status` `disabled` and
    /// `activation_state` `requires_reapproval`, a body the service takes):
    /// the service applies it at once, acknowledged or not, never gated.
    #[must_use]
    pub fn is_dormant_create(&self) -> bool {
        matches!(&self.target, Target::Create { read: GrantBody::Copied(copied), .. }
            if copied.is_dormant())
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

    /// The grant written (`--grant`), none for a create.
    const fn grant(&self) -> Option<&PathValue> {
        match &self.target {
            Target::Create { .. } => None,
            Target::Update { grant, .. }
            | Target::Disable { grant, .. }
            | Target::Delete { grant, .. }
            | Target::Add { grant, .. }
            | Target::Remove { grant, .. } => Some(grant),
        }
    }

    /// The write's request.
    pub(crate) fn request(&self) -> Request {
        let tenant = &self.tenant;
        match &self.target {
            Target::Create { body, .. } => Request::grant_create(tenant, body.clone()),
            Target::Update { grant, body, .. } => {
                Request::grant_update(tenant, grant, body.clone())
            }
            Target::Disable {
                grant,
                expected_revision,
            } => Request::grant_disable(tenant, grant, *expected_revision),
            Target::Delete {
                grant,
                expected_revision,
                acknowledge_widening,
            } => Request::grant_delete(tenant, grant, *expected_revision, *acknowledge_widening),
            Target::Add {
                grant,
                list,
                id,
                expected_revision,
                acknowledge_widening,
            } => match list {
                List::Bindings => Request::grant_binding_add(
                    tenant,
                    grant,
                    id,
                    *expected_revision,
                    *acknowledge_widening,
                ),
                List::Audiences => Request::grant_audience_add(
                    tenant,
                    grant,
                    id,
                    *expected_revision,
                    *acknowledge_widening,
                ),
            },
            Target::Remove {
                grant,
                list,
                id,
                expected_revision,
            } => match list {
                List::Bindings => {
                    Request::grant_binding_remove(tenant, grant, id, *expected_revision)
                }
                List::Audiences => {
                    Request::grant_audience_remove(tenant, grant, id, *expected_revision)
                }
            },
        }
    }

    /// What the write's dry run must answer: the grant created, the
    /// `--grant` updated (a list write updates its list) or deleted, or the
    /// operation a gated write would leave pending: a create (but a dormant
    /// impersonation grant's), an update (but the short disable), a delete
    /// or an addition. A disable and a removal are never gated.
    fn expected(&self) -> Expected<'_> {
        const KIND: &str = "service_grant";
        let tenant = Some(&self.tenant);
        match &self.target {
            Target::Create { .. } if self.is_dormant_create() => Expected::create(KIND),
            Target::Create { .. } => {
                Expected::create(KIND).or_pending(GRANT_CREATE_KIND, tenant, 0)
            }
            Target::Update {
                grant,
                expected_revision,
                ..
            } if !self.is_short_disable() => Expected::update(KIND, grant).or_pending(
                GRANT_UPDATE_KIND,
                tenant,
                expected_revision.get(),
            ),
            Target::Update { grant, .. }
            | Target::Disable { grant, .. }
            | Target::Remove { grant, .. } => Expected::update(KIND, grant),
            Target::Delete {
                grant,
                expected_revision,
                ..
            } => Expected::applied(vec![Change::Delete(KIND, grant)]).or_pending(
                GRANT_DELETE_KIND,
                tenant,
                expected_revision.get(),
            ),
            Target::Add {
                grant,
                list,
                expected_revision,
                ..
            } => Expected::update(KIND, grant).or_pending(
                list.add_kind(),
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
    /// docs): applied (the grant) or pending (the operation).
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
        let applied_status = if self.grant().is_some() { 200 } else { 201 };
        classified(
            (status, body),
            applied_status,
            |value| self.is_applied(value),
            |value| self.is_pending(value),
        )
    }

    /// Whether `value` is the grant the write applied (the module docs).
    fn is_applied(&self, value: &Value) -> bool {
        let revision = match &self.target {
            Target::Create { .. } => Some(1),
            Target::Update {
                expected_revision, ..
            }
            | Target::Disable {
                expected_revision, ..
            }
            | Target::Add {
                expected_revision, ..
            }
            | Target::Remove {
                expected_revision, ..
            } => stored_successor(*expected_revision),
            // A delete answers the grant as it was, at the revision it
            // removed.
            Target::Delete {
                expected_revision, ..
            } => expected_revision
                .is_stored()
                .then(|| expected_revision.get()),
        };
        let base = Object::is_grant(value, &self.tenant)
            && self
                .grant()
                .is_none_or(|grant| text(value, "id") == Some(grant.as_str()))
            && revision.is_some_and(|revision| is_integer(value, "revision", revision));
        let disabled = text(value, "status") == Some("disabled");
        // The service writes no impersonation grant but its create (the
        // `0009` guard and `update_service_grant`'s check).
        let impersonation = text(value, "mode") == Some("impersonation");
        let has_constraints =
            matches!(value.member("resource_constraints"), Some(Value::Object(_)));
        base && match &self.target {
            Target::Create { read, .. } => match read {
                GrantBody::Copied(copied) => holds(value, copied, Held::Answer),
                GrantBody::ShortDisable | GrantBody::Unaccepted => false,
            },
            Target::Update { read, .. } => {
                !impersonation
                    && match read {
                        GrantBody::Copied(copied) => holds(value, copied, Held::Answer),
                        GrantBody::ShortDisable => disabled,
                        GrantBody::Unaccepted => false,
                    }
            }
            Target::Disable { .. } => !impersonation && disabled,
            Target::Delete { .. } => !impersonation && disabled && has_constraints,
            Target::Add { list, id, .. } => {
                !impersonation
                    && has_constraints
                    && list_of(value, *list)
                        .is_some_and(|ids| ids.len() <= MAX_GRANT_LIST && lists(&ids, id))
            }
            Target::Remove { list, id, .. } => {
                !impersonation && list_of(value, *list).is_some_and(|ids| !lists(&ids, id))
            }
        }
    }

    /// Whether `value` is the pending operation of the write, as the
    /// service inserts it: of the tenant, of the write's kind, `outcome`
    /// `pending`, its own `revision` 1, its `expected_revision` 0 for a
    /// create and the stored `--expected-revision` for every other gated
    /// write, its `plan` exactly the service's members of its kind
    /// ([`GrantPlan::parse`]) and the write's ([`Self::is_planned`]); sent
    /// with `--acknowledge-widening` (without it, the service queues
    /// nothing: [`Self::contradicted`]). A disable and a removal are never
    /// gated.
    fn is_pending(&self, value: &Value) -> bool {
        let (kind, expected) = match &self.target {
            Target::Create {
                acknowledge_widening: true,
                ..
            } => (GRANT_CREATE_KIND, 0),
            Target::Update {
                acknowledge_widening: true,
                expected_revision,
                ..
            } if expected_revision.is_stored() => (GRANT_UPDATE_KIND, expected_revision.get()),
            Target::Delete {
                acknowledge_widening: true,
                expected_revision,
                ..
            } if expected_revision.is_stored() => (GRANT_DELETE_KIND, expected_revision.get()),
            Target::Add {
                acknowledge_widening: true,
                list,
                expected_revision,
                ..
            } if expected_revision.is_stored() => (list.add_kind(), expected_revision.get()),
            _ => return false,
        };
        Object::is_operation(value, Some(&self.tenant))
            && text(value, "kind") == Some(kind)
            && text(value, "outcome") == Some("pending")
            && is_integer(value, "revision", 1)
            && is_integer(value, "expected_revision", expected)
            && text(value, "plan")
                .and_then(|plan| GrantPlan::parse(kind, plan, self.tenant.as_str()))
                .is_some_and(|plan| self.is_planned(&plan))
    }

    /// Whether `plan` is the write's: a create's of the members sent, an
    /// update's of `grant_id` `--grant` and the members sent, a delete's
    /// of `grant_id` `--grant` and its grant at `--expected-revision`, an
    /// addition's of `grant_id` `--grant`, the ID added and its grant at
    /// `--expected-revision`.
    fn is_planned(&self, plan: &GrantPlan) -> bool {
        let at = |expected_revision: &ExpectedRevision| {
            plan.members
                .member("grant")
                .is_some_and(|grant| is_integer(grant, "revision", expected_revision.get()))
        };
        let named = |grant: &PathValue| plan.grant_id() == Some(grant.as_str());
        match &self.target {
            Target::Create {
                read: GrantBody::Copied(copied),
                ..
            } => holds(&plan.members, copied, Held::Plan),
            Target::Update {
                grant,
                read: GrantBody::Copied(copied),
                ..
            } => named(grant) && holds(&plan.members, copied, Held::Plan),
            Target::Delete {
                grant,
                expected_revision,
                ..
            } => named(grant) && at(expected_revision),
            Target::Add {
                grant,
                list,
                id,
                expected_revision,
                ..
            } => {
                let member = match list {
                    List::Bindings => "binding_id",
                    List::Audiences => "resource_server_id",
                };
                named(grant)
                    && text(&plan.members, member) == Some(id.as_str())
                    && at(expected_revision)
            }
            Target::Create { .. }
            | Target::Update { .. }
            | Target::Disable { .. }
            | Target::Remove { .. } => false,
        }
    }

    /// The failure the service's answer to this write cannot avoid, if it
    /// is a 2xx: [`ReadFailure::UnacceptedBody`] for a create or full
    /// replace whose body the service never applies as sent
    /// ([`GrantBody::Unaccepted`]); else none.
    const fn refused(&self) -> Option<ReadFailure> {
        match self.target {
            Target::Create {
                read: GrantBody::Unaccepted,
                ..
            }
            | Target::Update {
                read: GrantBody::Unaccepted,
                ..
            } => Some(ReadFailure::UnacceptedBody),
            _ => None,
        }
    }

    /// The failure that a response of the status `seen` (whole, or what
    /// was received of it) shows: for a write the service refuses
    /// ([`Self::refused`]), any 2xx (success) status, that refusal's; for
    /// the create of a dormant impersonation grant (applied at once, flag
    /// or not), [`ReadFailure::NeverPending`] for the 202 only; for a write
    /// sent without `--acknowledge-widening` that the service answers with
    /// no 2xx at all (any other create, a delete, an addition, an update
    /// that sends the status `enabled`: each widens, and the service
    /// refuses it unacknowledged), [`ReadFailure::Unacknowledged`] for any
    /// 2xx; for the short disable, as a disable or as an update, and a
    /// removal (applied at once, never queued),
    /// [`ReadFailure::NeverPending`] for the 202; for any other full replace
    /// sent without the flag (the service applies a disable-only one at
    /// once and refuses any other), [`ReadFailure::UnacknowledgedPending`]
    /// for the 202; else none. A 200, or a status cut off before its digits
    /// tell it is 202, may be the service's to a full replace to
    /// `disabled`, and is none.
    fn contradicted(&self, seen: Seen) -> Option<ReadFailure> {
        if let (Some(failure), Seen::Success | Seen::Pending) = (self.refused(), seen) {
            return Some(failure);
        }
        if self.is_dormant_create() {
            return (seen == Seen::Pending).then_some(ReadFailure::NeverPending);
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
                }
                | Target::Add {
                    acknowledge_widening: false,
                    ..
                },
                Seen::Success | Seen::Pending,
            ) => Some(ReadFailure::Unacknowledged),
            (
                Target::Update {
                    acknowledge_widening: false,
                    read: GrantBody::Copied(copied),
                    ..
                },
                Seen::Success | Seen::Pending,
            ) if copied.status == "enabled" => Some(ReadFailure::Unacknowledged),
            (
                Target::Disable { .. }
                | Target::Remove { .. }
                | Target::Update {
                    read: GrantBody::ShortDisable,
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

/// The IDs of the list `list` of the grant `value`, when it holds an array
/// of strings there.
fn list_of(value: &Value, list: List) -> Option<Vec<&str>> {
    match value.member(list.member()) {
        Some(Value::Array(items)) => items.iter().map(Value::as_str).collect(),
        _ => None,
    }
}

/// Whether `ids` holds `id`.
fn lists(ids: &[&str], id: &PathValue) -> bool {
    ids.contains(&id.as_str())
}

/// How a grant's members are held: in an answer's object, or in a plan
/// (`resource_constraints` as its JSON text, a create's lists as sent).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Held {
    Answer,
    Plan,
}

/// Whether `value` (an applied grant, or a create's or an update's plan,
/// as `held`) holds what a create or a full replace sent that the service
/// copies (`copied`): `name`, `status` and `activation_state`; `scopes`
/// element for element; `default_scopes` `null` or element for element;
/// `max_ttl` and `valid_until` the integers sent (`valid_until` `null` for
/// none); `resource_constraints` the same members and values as `jsonb`
/// keeps them ([`same_json`]; in a plan, the object its JSON text holds,
/// [`json_text`]); and a create's `actor_principal_id`,
/// `target_service_id` (`null` for none) and `mode`, and its two lists:
/// in a plan as sent, in an answer the IDs sent sorted byte-wise (the
/// service answers its rows in that order, and a body that names one
/// twice is [`GrantBody::Unaccepted`]).
fn holds(value: &Value, copied: &GrantCopied, held: Held) -> bool {
    let constraints = match (held, value.member("resource_constraints")) {
        (Held::Answer, Some(stored)) => same_json(&copied.resource_constraints, stored),
        (Held::Plan, Some(Value::String(stored))) => {
            json_text(stored).is_some_and(|stored| same_json(&copied.resource_constraints, &stored))
        }
        _ => false,
    };
    let default_scopes = copied.default_scopes.as_ref().map_or_else(
        || value.member("default_scopes") == Some(&Value::Null),
        |defaults| holds_list(value, "default_scopes", defaults),
    );
    let valid_until = copied.valid_until.map_or_else(
        || value.member("valid_until") == Some(&Value::Null),
        |at| is_integer(value, "valid_until", at),
    );
    let references = copied.references.as_ref().is_none_or(|references| {
        let target = references.target_service_id.as_deref().map_or_else(
            || value.member("target_service_id") == Some(&Value::Null),
            |target| text(value, "target_service_id") == Some(target),
        );
        let in_order = |ids: &[String]| match held {
            Held::Plan => ids.to_vec(),
            Held::Answer => {
                let mut sorted = ids.to_vec();
                sorted.sort_unstable();
                sorted
            }
        };
        text(value, "actor_principal_id") == Some(references.actor_principal_id.as_str())
            && target
            && text(value, "mode") == Some(references.mode.as_str())
            && holds_list(
                value,
                "allowed_binding_ids",
                &in_order(&references.allowed_binding_ids),
            )
            && holds_list(
                value,
                "resource_server_ids",
                &in_order(&references.resource_server_ids),
            )
    });
    text(value, "name") == Some(copied.name.as_str())
        && holds_list(value, "scopes", &copied.scopes)
        && default_scopes
        && constraints
        && is_integer(value, "max_ttl", copied.max_ttl)
        && valid_until
        && text(value, "status") == Some(copied.status.as_str())
        && text(value, "activation_state") == Some(copied.activation_state.as_str())
        && references
}

/// The names of a create's plan's members, sorted byte-wise as its
/// canonical text writes them (`CreateGrantPlan::to_plan`,
/// `service/src/operation/grant_plan.rs`).
const CREATE_PLAN: [&str; 18] = [
    "activation_state",
    "actor_principal_id",
    "allowed_binding_ids",
    "bindings",
    "default_scopes",
    "grant_id",
    "max_ttl",
    "mode",
    "name",
    "requester_credential_id",
    "resource_constraints",
    "resource_server_ids",
    "resource_servers",
    "scopes",
    "service_principal",
    "status",
    "target_service_id",
    "valid_until",
];

/// The names of an update's plan's members, sorted
/// (`UpdateGrantPlan::to_plan`).
const UPDATE_PLAN: [&str; 12] = [
    "activation_state",
    "changed",
    "default_scopes",
    "grant_id",
    "max_ttl",
    "name",
    "prior",
    "requester_credential_id",
    "resource_constraints",
    "scopes",
    "status",
    "valid_until",
];

/// The names of a delete's plan's members, sorted
/// (`DeleteGrantPlan::to_plan`).
const DELETE_PLAN: [&str; 3] = ["grant", "grant_id", "requester_credential_id"];

/// The names of a binding addition's plan's members, sorted
/// (`BindingAddPlan::to_plan`).
const BINDING_ADD_PLAN: [&str; 5] = [
    "binding",
    "binding_id",
    "grant",
    "grant_id",
    "requester_credential_id",
];

/// The names of an audience addition's plan's members, sorted
/// (`AudienceAddPlan::to_plan`).
const AUDIENCE_ADD_PLAN: [&str; 5] = [
    "assignment",
    "grant",
    "grant_id",
    "requester_credential_id",
    "resource_server_id",
];

/// The eight mutable members of a grant, sorted byte-wise: the names an
/// update plan's `changed` may hold (the service's `CHANGE_MEMBERS`).
const CHANGE_MEMBERS: [&str; 8] = [
    "activation_state",
    "default_scopes",
    "max_ttl",
    "name",
    "resource_constraints",
    "scopes",
    "status",
    "valid_until",
];

/// The members of a grant that an approve of an addition to either list
/// leaves as they were: with the two lists and the revision, a stored
/// grant's sixteen members.
const KEPT_MEMBERS: [&str; 13] = [
    "activation_state",
    "actor_principal_id",
    "default_scopes",
    "id",
    "max_ttl",
    "mode",
    "name",
    "resource_constraints",
    "scopes",
    "status",
    "target_service_id",
    "tenant_id",
    "valid_until",
];

/// Which kind of grant plan.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PlanKind {
    Create,
    Update,
    Delete,
    Add(List),
}

/// The plan of a service grant operation, any of the five kinds
/// (`service/src/operation/grant_plan.rs`).
pub(super) struct GrantPlan {
    /// Which kind.
    kind: PlanKind,
    /// The plan as parsed, compared by member.
    members: Value,
}

impl GrantPlan {
    /// The plan of the text `plan` of an operation of `kind` when it is
    /// exactly the service's members of that kind, in their canonical
    /// order, each of its type and within the bounds the service and the
    /// store keep, every stored row it carries whole; else `None`, and for
    /// any other `kind`. Each ID is a stored one ([`is_stored_id`], at most
    /// [`MAX_ID_BYTES`]; the `requester_credential_id` compared with
    /// nothing).
    ///
    /// - A create's new members a grant the table stores
    ///   ([`is_stored_grant`]; each mutable member of its type,
    ///   [`is_planned_grant_member`]), not an impersonation grant (whose
    ///   create the service applies at once, or refuses); its two lists
    ///   as sent, no ID twice, at most [`MAX_GRANT_LIST`] each; its
    ///   `bindings` one complete binding snapshot per listed ID, strictly
    ///   increasing by ID ([`is_planned_binding`]), each of `tenant` (the
    ///   operation's) and of the grant's actor (the service selects no
    ///   other); its `resource_servers` one complete resource server
    ///   snapshot per listed ID, strictly increasing by ID
    ///   ([`is_planned_resource_server`]); its `service_principal` `null`
    ///   without a target, else a complete service principal snapshot of
    ///   `tenant` whose `id` is the target
    ///   ([`is_planned_service_principal`]).
    /// - An update's new members of their types, `activation_state`
    ///   `not_required` (the service updates no impersonation grant, and
    ///   no other may require a reapproval) and `default_scopes` among
    ///   `scopes`; its `changed` some of [`CHANGE_MEMBERS`], strictly
    ///   increasing byte-wise, and its `prior` exactly those members, each
    ///   of its type and unlike its new value (the service lists only the
    ///   members that differ); the stored row the plan was read from (its
    ///   `prior` value of a member it changes, else its new one) a row the
    ///   table holds ([`is_change`]); and not a disable-only update, which
    ///   the service applies at once.
    /// - A delete's `grant` a complete stored grant of `tenant`
    ///   ([`is_planned_grant`]), its `id` the `grant_id`, `disabled` and
    ///   not an impersonation grant (the service queues no other delete).
    /// - A binding addition's `grant` a complete stored grant of `tenant`,
    ///   its `id` the `grant_id`, not an impersonation grant, not listing
    ///   the `binding_id` and listing fewer than [`MAX_GRANT_LIST`]; its
    ///   `binding` a complete binding snapshot ([`is_planned_binding`]),
    ///   its `id` the `binding_id`, of `tenant` and of the grant's actor.
    /// - An audience addition's `grant` the same, not listing the
    ///   `resource_server_id`; its `assignment` a complete snapshot of the
    ///   enabled assignment of that resource server to `tenant`
    ///   ([`is_planned_assignment`]).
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
        let ids = id("grant_id") && id("requester_credential_id");
        let grant_of = |grant: &Value| {
            get("grant_id").is_some_and(|id| is_planned_grant(grant, tenant, id))
                && text(grant, "mode") != Some("impersonation")
        };
        let (kind, fits) = match kind {
            GRANT_CREATE_KIND => (
                PlanKind::Create,
                is_named(fields, &CREATE_PLAN) && is_created(fields, tenant),
            ),
            GRANT_UPDATE_KIND => (
                PlanKind::Update,
                is_named(fields, &UPDATE_PLAN)
                    && is_mutable(fields)
                    && is_change(fields, get("changed"), get("prior")),
            ),
            GRANT_DELETE_KIND => (
                PlanKind::Delete,
                is_named(fields, &DELETE_PLAN)
                    && get("grant").is_some_and(|grant| {
                        grant_of(grant) && text(grant, "status") == Some("disabled")
                    }),
            ),
            GRANT_BINDING_ADD_KIND => (
                PlanKind::Add(List::Bindings),
                is_named(fields, &BINDING_ADD_PLAN)
                    && id("binding_id")
                    && matches!(
                        (get("grant"), get("binding"), get("binding_id")),
                        (Some(grant), Some(binding), Some(binding_id))
                            if grant_of(grant)
                                && has_room(grant, List::Bindings, binding_id)
                                && is_planned_binding(binding)
                                && binding.member("id") == Some(binding_id)
                                && text(binding, "tenant_id") == Some(tenant)
                                && binding.member("workload_principal_id")
                                    == grant.member("actor_principal_id")
                    ),
            ),
            GRANT_AUDIENCE_ADD_KIND => (
                PlanKind::Add(List::Audiences),
                is_named(fields, &AUDIENCE_ADD_PLAN)
                    && id("resource_server_id")
                    && matches!(
                        (get("grant"), get("assignment"), get("resource_server_id")),
                        (Some(grant), Some(assignment), Some(server))
                            if grant_of(grant)
                                && has_room(grant, List::Audiences, server)
                                && is_planned_assignment(assignment, tenant, server)
                    ),
            ),
            _ => return None,
        };
        (ids && fits).then_some(Self { kind, members })
    }

    /// The plan's `grant_id`.
    fn grant_id(&self) -> Option<&str> {
        text(&self.members, "grant_id")
    }

    /// Whether the grant `object` (of the grant read's shape, of the
    /// operation's tenant, checked by the caller) is what the approve of
    /// this plan writes at `expected_revision` (the approve's
    /// `--expected-revision`, already checked equal to the operation's): a
    /// create's new row, at revision 1 from `expected_revision` 0, its `id`
    /// the plan's `grant_id`, every member the plan gives it the plan's
    /// (its two lists the plan's IDs, sorted); an update's row at one past
    /// a stored `expected_revision`, its `id` the plan's `grant_id`, its
    /// eight mutable members the plan's new ones, not an impersonation
    /// grant; a delete's grant as it was, at a stored `expected_revision`,
    /// every member the plan's `grant`'s; an addition's row at one past a
    /// stored `expected_revision`, every member the plan's `grant`'s but
    /// its list, which is the plan's grant's with the ID added, sorted.
    /// A `resource_constraints` is compared as `jsonb` keeps it: the object
    /// the plan's JSON text holds ([`json_text`], [`same_json`]). Any other
    /// `expected_revision` is not one of such an operation: no answer
    /// matches.
    pub(super) fn is_applied(&self, object: &Value, expected_revision: ExpectedRevision) -> bool {
        let is_named_grant = text(object, "id").is_some() && text(object, "id") == self.grant_id();
        let same = |planned: &Value, name: &str| {
            matches!((planned.member(name), object.member(name)), (Some(planned), Some(stored))
                if same_member(name, planned, stored))
        };
        match self.kind {
            PlanKind::Create => {
                let lists = [List::Bindings, List::Audiences].into_iter().all(|list| {
                    list_of(&self.members, list).is_some_and(|mut ids| {
                        ids.sort_unstable();
                        list_of(object, list) == Some(ids)
                    })
                });
                expected_revision.get() == 0
                    && is_integer(object, "revision", 1)
                    && is_named_grant
                    && lists
                    && CHANGE_MEMBERS
                        .into_iter()
                        .chain(["actor_principal_id", "target_service_id", "mode"])
                        .all(|name| same(&self.members, name))
            }
            PlanKind::Update => {
                stored_successor(expected_revision)
                    .is_some_and(|revision| is_integer(object, "revision", revision))
                    && is_named_grant
                    && text(object, "mode") != Some("impersonation")
                    && CHANGE_MEMBERS
                        .into_iter()
                        .all(|name| same(&self.members, name))
            }
            PlanKind::Delete => {
                expected_revision.is_stored()
                    && is_integer(object, "revision", expected_revision.get())
                    && matches!(
                        (self.members.member("grant"), object),
                        (Some(planned @ Value::Object(fields)), Value::Object(members))
                            if fields.len() == members.len()
                                && members.iter().all(|(name, _)| same(planned, name))
                    )
            }
            PlanKind::Add(list) => {
                let Some(planned) = self.members.member("grant") else {
                    return false;
                };
                let added = match list {
                    List::Bindings => text(&self.members, "binding_id"),
                    List::Audiences => text(&self.members, "resource_server_id"),
                };
                let other = match list {
                    List::Bindings => List::Audiences,
                    List::Audiences => List::Bindings,
                };
                let grown = list_of(planned, list)
                    .zip(added)
                    .is_some_and(|(mut ids, added)| {
                        ids.push(added);
                        ids.sort_unstable();
                        list_of(object, list) == Some(ids)
                    });
                stored_successor(expected_revision)
                    .is_some_and(|revision| is_integer(object, "revision", revision))
                    && is_integer(planned, "revision", expected_revision.get())
                    && grown
                    && KEPT_MEMBERS
                        .into_iter()
                        .chain([other.member()])
                        .all(|name| same(planned, name))
            }
        }
    }
}

/// Whether the planned grant member `name`, `planned`, is the stored one,
/// `stored`, an approve's answer holds: the same value, but a
/// `resource_constraints`, which the plan holds as its JSON text, the
/// object that text holds as `jsonb` keeps it ([`json_text`],
/// [`same_json`]).
fn same_member(name: &str, planned: &Value, stored: &Value) -> bool {
    if name == "resource_constraints" {
        planned
            .as_str()
            .and_then(json_text)
            .is_some_and(|planned| same_json(&planned, stored))
    } else {
        planned == stored
    }
}

/// Whether the stored grant `grant` of an addition's plan leaves room for
/// `id` in its list `list`: not listing it, and listing fewer than
/// [`MAX_GRANT_LIST`] (the service refuses an addition to a full list,
/// `ListSetFull`).
fn has_room(grant: &Value, list: List, id: &Value) -> bool {
    id.as_str().is_some_and(|id| {
        list_of(grant, list).is_some_and(|ids| ids.len() < MAX_GRANT_LIST && !ids.contains(&id))
    })
}

/// Whether `fields` are exactly the members `names`, in that order.
fn is_named(fields: &[(String, Value)], names: &[&str]) -> bool {
    fields.len() == names.len()
        && fields
            .iter()
            .zip(names)
            .all(|((name, _), expected)| name == expected)
}

/// Whether `fields` (a create's or an update's plan) hold the grant's
/// eight mutable members, each of its type ([`is_planned_grant_member`]).
fn is_mutable(fields: &[(String, Value)]) -> bool {
    CHANGE_MEMBERS.into_iter().all(|name| {
        json::member_in(fields, name).is_some_and(|value| is_planned_grant_member(name, value))
    })
}

/// Whether `fields`, a create's plan of `tenant`, hold its members as the
/// service writes them ([`GrantPlan::parse`]).
fn is_created(fields: &[(String, Value)], tenant: &str) -> bool {
    let get = |name: &str| json::member_in(fields, name);
    let stored = |id: &str| is_stored_id(id, MAX_ID_BYTES);
    let target = match get("target_service_id") {
        Some(Value::Null) => Some(None),
        Some(Value::String(target)) if stored(target) => Some(Some(target)),
        _ => None,
    };
    let actor = get("actor_principal_id");
    let principal = match (target, get("service_principal")) {
        (Some(None), Some(Value::Null)) => true,
        (Some(Some(_)), Some(principal)) => get("target_service_id")
            .is_some_and(|target| is_planned_service_principal(principal, tenant, target)),
        _ => false,
    };
    // A listed set as sent: IDs a column holds, none twice, at most the
    // service's bound; and its IDs sorted, each once.
    let listed = |name: &str| -> Option<Vec<&str>> {
        let Some(Value::Array(items)) = get(name) else {
            return None;
        };
        let mut ids: Vec<&str> = items.iter().map(Value::as_str).collect::<Option<_>>()?;
        if ids.len() > MAX_GRANT_LIST || !ids.iter().all(|id| stored(id)) {
            return None;
        }
        ids.sort_unstable();
        ids.windows(2).all(|pair| pair[0] < pair[1]).then_some(ids)
    };
    // Its stored rows: one per listed ID, by ID, strictly increasing.
    let rows = |name: &str, ids: &[&str], row: &dyn Fn(&Value, &Value) -> bool| {
        matches!(get(name), Some(Value::Array(rows))
        if rows.len() == ids.len()
            && rows.iter().zip(ids).all(|(item, id)| {
                row(item, &Value::String((*id).to_owned()))
            }))
    };
    let bindings = listed("allowed_binding_ids").is_some_and(|ids| {
        rows("bindings", &ids, &|binding, id| {
            is_planned_binding(binding)
                && binding.member("id") == Some(id)
                && text(binding, "tenant_id") == Some(tenant)
                && binding.member("workload_principal_id") == actor
        })
    });
    let servers = listed("resource_server_ids").is_some_and(|ids| {
        rows("resource_servers", &ids, &|server, id| {
            is_planned_resource_server(server, id)
        })
    });
    actor
        .and_then(Value::as_str)
        .is_some_and(stored)
        && is_mutable(fields)
        && is_stored_grant(fields)
        // Not an impersonation grant, whose create the service applies at
        // once or refuses.
        && matches!(
            get("mode").and_then(Value::as_str),
            Some("direct" | "delegation")
        )
        && principal
        && bindings
        && servers
}

/// Whether an update plan's `changed` and `prior`, of the plan `fields`,
/// are the service's: `changed` some of [`CHANGE_MEMBERS`], strictly
/// increasing byte-wise; `prior` exactly those members in that order (its
/// canonical order too), each of its type ([`is_planned_grant_member`])
/// and unlike the plan's new value; the new row's and the stored row's
/// (its `prior` value of a member it changes, else its new one)
/// `activation_state` `not_required` (the service updates no
/// impersonation grant, and the table holds no other grant that requires
/// a reapproval) and `default_scopes` `null` or not empty and each one of
/// its `scopes` (`service_grant_default_scopes_check`, which the stored row
/// satisfies and the service checks of the new one before it queues); and
/// not a disable-only update (`changed` empty or `status` alone, to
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
    // `disabled` (`update_service_grant`).
    let disable_only = names.iter().all(|name| *name == "status")
        && matches!(json::member_in(fields, "status"),
            Some(Value::String(status)) if status == "disabled");
    !disable_only
        && row_fits(fields, &[])
        && row_fits(fields, prior)
        && names.iter().all(|name| CHANGE_MEMBERS.contains(name))
        && names.windows(2).all(|pair| pair[0] < pair[1])
        && is_named(prior, &names)
        && prior.iter().all(|(name, value)| {
            is_planned_grant_member(name, value) && json::member_in(fields, name) != Some(value)
        })
}

/// Whether the row an update plan's members `fields` give, each member of
/// `prior` in place of the new one, can be a stored grant's that the
/// service updates: `default_scopes` `null` or not empty and each one of
/// its `scopes`, `activation_state` `not_required` ([`is_change`]).
fn row_fits(fields: &[(String, Value)], prior: &[(String, Value)]) -> bool {
    let member =
        |name: &str| json::member_in(prior, name).or_else(|| json::member_in(fields, name));
    let defaults = match (member("default_scopes"), member("scopes")) {
        (Some(Value::Null), Some(_)) => true,
        (Some(Value::Array(defaults)), Some(Value::Array(scopes))) => {
            !defaults.is_empty() && defaults.iter().all(|scope| scopes.contains(scope))
        }
        _ => false,
    };
    defaults && member("activation_state").and_then(Value::as_str) == Some("not_required")
}

/// Sends `write` at `remote` over one connection: the instance read, then
/// the write with `Connection: close`. `progress` is told each step as it
/// starts. The checked answer ([`GrantWrite::answer`]).
///
/// # Errors
///
/// [`RemoteError`]: a refusal (exit 1), a write's unknown outcome
/// ([`RemoteError::is_unknown`], exit 5), else exit 6: nothing was changed.
pub fn write_grant(
    remote: &Remote<'_>,
    write: &GrantWrite,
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
