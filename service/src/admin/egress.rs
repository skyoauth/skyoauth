//! The audited, authorized writes of the instance-global egress allowlist
//! (identity-registry IR-152; public-api section 7.1, the
//! `/admin/v1/egress-allowlist` row; tasks section 3 "Egress and secret
//! namespaces", T11.2): [`create_egress_entry`], [`enable_egress_entry`] and
//! [`disable_egress_entry`]. See the [module docs](super) for the steps,
//! the lock order and the errors; this module's own rules, the widening
//! gate (IR-052, not D3) included, are under "Egress allowlist" there.
//!
//! An entry is immutable but for its `status` and has no delete (IR-152;
//! `0002`): a create takes [`EgressEntryCreate`], without an ID, and the
//! other two writes set only `status` at the expected revision. A disabled
//! entry is enabled again with [`enable_egress_entry`].
//!
//! A create, enabled or disabled, and an enable are widening (IR-052,
//! IR-152) and take the gate's request steps 3 and 4 as a gated trust write
//! does: `acknowledge_widening`, then the policy row `FOR SHARE` and the
//! mode. A disable is not widening and skips both. With
//! `widening_second_approver` on and not single-actor, a create or an
//! enable goes pending ([`Gated::Pending`]): an instance operation of kind
//! `egress_allowlist_entry_create` or `egress_allowlist_entry_enable`
//! (`docs/proposals/egress-gated-operation-kinds.md`), whose plan
//! (`crate::operation::egress_plan`) a distinct instance `security_admin`
//! approves; the approval runs `apply_entry_create` or
//! `apply_entry_status`, the same post-authorization steps the write
//! applied at once runs, from the plan.
//!
//! The destination rule ([`is_valid_destination`]) is checked at a create,
//! and again at an enable on the stored destination, so an entry written
//! another way (SQL) that fails it cannot be enabled; a disable checks
//! nothing. A pending request runs the same checks, and so does its
//! approval.

use sqlx::{Postgres, Transaction};
use url::Url;

use super::operator::request_pending;
use super::workload::security_admin;
use super::{AdminRequest, AdminWriteError, Audited, widening_mode};
use crate::ids::IdKind;
use crate::operation::egress_plan::EgressEntryPlan;
use crate::operation::{Gated, OUTCOME_SUCCESS, OperationKind, Requester, UnstampedEvent};
use crate::persistence::registry::{
    self, AuditActor, AuditEvent, EgressAllowlistEntry, EgressPurpose, NewEgressAllowlistEntry,
    RegistryError, Status, append_audit_event,
};
use crate::trust::source::is_canonical_destination;
use crate::trust::write::{Mode, in_savepoint};

/// The audit action of a create (identity-registry IR-059; the names of
/// [`AUDIT_ACTIONS`](crate::persistence::registry::AUDIT_ACTIONS)).
const CREATE: &str = "egress_allowlist_entry.create";
/// The audit action of [`enable_egress_entry`] (IR-059's own example).
const ENABLE: &str = "egress_allowlist_entry.enable";
/// The audit action of [`disable_egress_entry`].
const DISABLE: &str = "egress_allowlist_entry.disable";

/// An entry by ID, `FOR NO KEY UPDATE`: the lock the approve of an
/// `egress_allowlist_entry_enable` takes after the operation row
/// (`egress_allowlist_entry` is a `0002` table, which the `0005` order puts
/// after `administrative_operation`).
const LOCK_ENTRY: &str = "SELECT id, purpose, exact_destination, status, revision \
     FROM egress_allowlist_entry WHERE id = $1 FOR NO KEY UPDATE";

/// The longest `exact_destination`, in bytes: the `0002` column check
/// (lead decision), checked here first so that a longer one is
/// [`AdminWriteError::InvalidDestination`] before any ID is generated.
pub const MAX_DESTINATION_BYTES: usize = 2048;

/// The input of [`create_egress_entry`]: an entry without its ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressEntryCreate {
    pub purpose: EgressPurpose,
    /// The exact URL a source's destination must equal byte for byte. It
    /// must pass [`is_valid_destination`].
    pub exact_destination: String,
    pub status: Status,
}

/// Whether `destination` may be an entry's `exact_destination` (see the
/// module docs, "Egress allowlist"): at most [`MAX_DESTINATION_BYTES`]
/// bytes, the canonical-form `https` rule that a trust source's destination
/// must pass ([`crate::trust::source`], "Syntax"): no ASCII whitespace,
/// control character or backslash; the text the URL parser serializes; no
/// incomplete escape and no escape of an unreserved character; scheme
/// `https`, a non-empty host, no userinfo and no fragment; and no `*` in the
/// host. A query is allowed, and so is a literal `*` in the path or the
/// query, as for a source: matching is byte equality, so it is never a
/// wildcard there.
pub fn is_valid_destination(destination: &str) -> bool {
    destination.len() <= MAX_DESTINATION_BYTES
        && is_canonical_destination(destination)
        && !host_has_star(destination)
}

/// Whether the host of the canonical `destination` has a `*`, which the
/// URL parser takes in a domain (`https://*.idp.example/`) and which reads
/// like a pattern while it matches one exact text. Unparsable is `true`.
fn host_has_star(destination: &str) -> bool {
    Url::parse(destination)
        .ok()
        .and_then(|url| url.host_str().map(|host| host.contains('*')))
        .unwrap_or(true)
}

/// The write's event, last, with a generated ID, at the request's `now`,
/// with `outcome` (`success`, or for a widening write the gate's outcome).
async fn append_egress_event(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    event: UnstampedEvent,
    outcome: &str,
) -> Result<AuditEvent, AdminWriteError> {
    let id = request.ids.new_id(IdKind::AuditEvent)?;
    Ok(append_audit_event(transaction, &event.stamp(&id, request.now, outcome)).await?)
}

/// The event of a write of `row`, without its ID, time and outcome: an
/// instance event (no tenant) with the requester as actor and the entry as
/// its object, at the row's revision.
fn egress_event(
    requester: &Requester,
    action: &'static str,
    previous_revision: Option<i64>,
    row: &EgressAllowlistEntry,
) -> UnstampedEvent {
    UnstampedEvent {
        tenant_id: None,
        actor: AuditActor::Operator(requester.admin_id.clone()),
        action,
        object_id: row.id.clone(),
        previous_revision,
        new_revision: Some(row.revision),
    }
}

/// The registry write of a create, after its checks and with its ID chosen
/// (D26): the insert of `new`, where the `0002` checks and the unique keys
/// run (a `(purpose, exact_destination)` pair another entry has, enabled or
/// disabled, is [`RegistryError::AlreadyExists`] naming
/// `egress_allowlist_entry_purpose_exact_destination_key`, a taken ID
/// `AlreadyExists` too). No authorization, gate, check or event of its own:
/// [`create_egress_entry`] and the approve of an
/// `egress_allowlist_entry_create` run those. Returns the row and its
/// `egress_allowlist_entry.create` event, unstamped.
pub(crate) async fn apply_entry_create(
    transaction: &mut Transaction<'_, Postgres>,
    requester: &Requester,
    new: &NewEgressAllowlistEntry,
) -> Result<(EgressAllowlistEntry, UnstampedEvent), AdminWriteError> {
    let row = registry::create_egress_allowlist_entry(&mut **transaction, new).await?;
    let event = egress_event(requester, CREATE, None, &row);
    Ok((row, event))
}

/// The registry write of a status write, after its authorization and gate:
/// sets the status of the entry `id` at `expected_revision` with the
/// registry's compare-and-set, which is the revision check (a missing entry
/// is `NotFound`, another revision `StaleRevision`). An enable (`status`
/// enabled) then checks the stored destination of the row it wrote: one
/// that fails [`is_valid_destination`] is
/// [`AdminWriteError::InvalidStoredDestination`], and the caller's
/// savepoint takes the update back. A disable checks nothing. Returns the
/// row and its `egress_allowlist_entry.enable` or `.disable` event,
/// unstamped. The direct enable and disable and the approve of an
/// `egress_allowlist_entry_enable` call it.
pub(crate) async fn apply_entry_status(
    transaction: &mut Transaction<'_, Postgres>,
    requester: &Requester,
    (id, expected_revision): (&str, i64),
    status: Status,
) -> Result<(EgressAllowlistEntry, UnstampedEvent), AdminWriteError> {
    let row =
        registry::update_egress_allowlist_entry(&mut **transaction, id, expected_revision, status)
            .await?;
    if status == Status::Enabled && !is_valid_destination(&row.exact_destination) {
        return Err(AdminWriteError::InvalidStoredDestination);
    }
    let action = match status {
        Status::Enabled => ENABLE,
        Status::Disabled => DISABLE,
    };
    let event = egress_event(requester, action, Some(expected_revision), &row);
    Ok((row, event))
}

/// The entry `id` `FOR NO KEY UPDATE`, or `None`: the approve of an
/// `egress_allowlist_entry_enable` locks the entry it updates after the
/// operation row, and checks what it found before the compare-and-set.
pub(crate) async fn lock_egress_entry(
    transaction: &mut Transaction<'_, Postgres>,
    id: &str,
) -> Result<Option<EgressAllowlistEntry>, AdminWriteError> {
    Ok(sqlx::query_as(LOCK_ENTRY)
        .bind(id)
        .fetch_optional(&mut **transaction)
        .await?)
}

/// Creates an egress allowlist entry with a generated ID
/// ([`IdKind::EgressEntry`]), enabled or disabled as `new.status` says, and
/// appends `egress_allowlist_entry.create`. A widening write, enabled or
/// disabled (IR-052, IR-152): after the authorization,
/// `acknowledge_widening` and the policy row and mode, so it applies at
/// once only with `widening_second_approver` off (outcome
/// `success_widening`) or single-actor (`success_single_actor`). Then a
/// destination that is not valid ([`is_valid_destination`]) is
/// [`AdminWriteError::InvalidDestination`], before any ID is generated,
/// applied or pending; applied, a `(purpose, exact_destination)` pair
/// another entry has, enabled or disabled, is
/// [`RegistryError::AlreadyExists`] naming
/// `egress_allowlist_entry_purpose_exact_destination_key`.
///
/// Otherwise the create goes pending: the entry's ID, then the operation's
/// and its event's, in that order, and an `egress_allowlist_entry_create`
/// operation whose plan holds the entry's ID, `purpose`,
/// `exact_destination` and `status`. The request reads no unique key, so a
/// pair that exists already is the approval's `AlreadyExists`, not the
/// request's (`docs/proposals/egress-gated-operation-kinds.md`, E4).
pub async fn create_egress_entry(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    new: &EgressEntryCreate,
    acknowledge_widening: bool,
) -> Result<Gated<Audited<EgressAllowlistEntry>>, AdminWriteError> {
    in_savepoint(transaction, async |transaction| {
        let requester = security_admin(transaction, request).await?;
        let mode = widening_mode(transaction, acknowledge_widening, true).await?;
        if !is_valid_destination(&new.exact_destination) {
            return Err(AdminWriteError::InvalidDestination);
        }
        let id = request.ids.new_id(IdKind::EgressEntry)?;
        let outcome = match mode {
            Mode::Apply(outcome) => outcome,
            Mode::Pending => {
                let plan = EgressEntryPlan {
                    requester_credential_id: requester.credential_id.clone(),
                    entry_id: id,
                    entry: new.clone(),
                };
                let kind = OperationKind::EgressAllowlistEntryCreate;
                let plan = plan.to_plan();
                let pending =
                    request_pending(transaction, request, &requester, (kind, None), 0, plan)
                        .await?;
                return Ok(Gated::Pending(pending));
            }
        };
        let new = NewEgressAllowlistEntry {
            id,
            purpose: new.purpose,
            exact_destination: new.exact_destination.clone(),
            status: new.status,
        };
        let (row, event) = apply_entry_create(transaction, &requester, &new).await?;
        let event = append_egress_event(transaction, request, event, outcome).await?;
        Ok(Gated::Applied(Audited { row, event }))
    })
    .await
}

/// A status write applied at once: [`apply_entry_status`], then its event
/// with `outcome`.
async fn write_egress_status(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    requester: &Requester,
    target: (&str, i64),
    status: Status,
    outcome: &'static str,
) -> Result<Audited<EgressAllowlistEntry>, AdminWriteError> {
    let (row, event) = apply_entry_status(transaction, requester, target, status).await?;
    let event = append_egress_event(transaction, request, event, outcome).await?;
    Ok(Audited { row, event })
}

/// Enables the egress allowlist entry `id` at `expected_revision` and
/// appends `egress_allowlist_entry.enable`, also when it is already
/// enabled. A disabled entry's re-enable is this write.
///
/// A widening write (IR-052, IR-152), gated as [`create_egress_entry`] is:
/// `acknowledge_widening`, then the policy row and the mode, before the
/// entry row is read or locked. Applied at once, the stored destination is
/// checked again ([`is_valid_destination`]), on the row the
/// revision-checked update returns (its destination is immutable): one
/// that fails the rule, which only an entry written another way can have
/// (SQL, a fixture), is [`AdminWriteError::InvalidStoredDestination`], with
/// nothing written, no event and no ID taken; such an entry can still be
/// disabled.
///
/// Pending, the stored entry is read without a lock and checked as the
/// direct write checks it: a missing entry is [`RegistryError::NotFound`],
/// another revision than `expected_revision`
/// [`RegistryError::StaleRevision`], a stored destination that fails the
/// rule [`AdminWriteError::InvalidStoredDestination`]; then an
/// `egress_allowlist_entry_enable` operation at `expected_revision` whose
/// plan holds the entry's ID and its stored `purpose`,
/// `exact_destination` and `status`.
pub async fn enable_egress_entry(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    id: &str,
    expected_revision: i64,
    acknowledge_widening: bool,
) -> Result<Gated<Audited<EgressAllowlistEntry>>, AdminWriteError> {
    in_savepoint(transaction, async |transaction| {
        let requester = security_admin(transaction, request).await?;
        let outcome = match widening_mode(transaction, acknowledge_widening, true).await? {
            Mode::Apply(outcome) => outcome,
            Mode::Pending => {
                let stored = registry::get_egress_allowlist_entry(&mut **transaction, id).await?;
                if stored.revision != expected_revision {
                    return Err(RegistryError::StaleRevision.into());
                }
                if !is_valid_destination(&stored.exact_destination) {
                    return Err(AdminWriteError::InvalidStoredDestination);
                }
                let plan = EgressEntryPlan {
                    requester_credential_id: requester.credential_id.clone(),
                    entry_id: stored.id,
                    entry: EgressEntryCreate {
                        purpose: stored.purpose,
                        exact_destination: stored.exact_destination,
                        status: stored.status,
                    },
                };
                let kind = OperationKind::EgressAllowlistEntryEnable;
                let plan = plan.to_plan();
                let pending = request_pending(
                    transaction,
                    request,
                    &requester,
                    (kind, None),
                    expected_revision,
                    plan,
                )
                .await?;
                return Ok(Gated::Pending(pending));
            }
        };
        let target = (id, expected_revision);
        let applied = write_egress_status(
            transaction,
            request,
            &requester,
            target,
            Status::Enabled,
            outcome,
        )
        .await?;
        Ok(Gated::Applied(applied))
    })
    .await
}

/// Disables the egress allowlist entry `id` at `expected_revision` and
/// appends `egress_allowlist_entry.disable`, also when it is already
/// disabled. From its commit, a trust source write that sets a destination
/// to it is refused, at the write or at its approval (IR-152; see the
/// module docs, "Egress allowlist"); sources that already use it are left
/// as they are. Not widening (IR-152), so never gated: no acknowledgement,
/// no policy row, outcome `success`.
pub async fn disable_egress_entry(
    transaction: &mut Transaction<'_, Postgres>,
    request: &AdminRequest<'_>,
    id: &str,
    expected_revision: i64,
) -> Result<Audited<EgressAllowlistEntry>, AdminWriteError> {
    in_savepoint(transaction, async |transaction| {
        let requester = security_admin(transaction, request).await?;
        let target = (id, expected_revision);
        write_egress_status(
            transaction,
            request,
            &requester,
            target,
            Status::Disabled,
            OUTCOME_SUCCESS,
        )
        .await
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::persistence::registry::is_audit_action;

    #[test]
    fn every_action_is_in_the_table() {
        for action in [CREATE, ENABLE, DISABLE] {
            assert!(is_audit_action(action), "{action}");
        }
    }

    #[test]
    fn the_bound_is_the_columns() {
        assert_eq!(MAX_DESTINATION_BYTES, 2048);
    }

    /// The writer's own bounds on top of the shared rule: the length, at
    /// the column's limit and one byte over it, and `*` in the host only.
    #[test]
    fn a_destination_has_the_writers_bounds() {
        let base = "https://idp.example/";
        let at_limit = format!("{base}{}", "a".repeat(MAX_DESTINATION_BYTES - base.len()));
        assert_eq!(at_limit.len(), MAX_DESTINATION_BYTES);
        assert!(is_canonical_destination(&at_limit));
        assert!(is_valid_destination(&at_limit));
        let over = format!("{at_limit}a");
        assert!(is_canonical_destination(&over));
        assert!(!is_valid_destination(&over));
        for host in ["https://*.idp.example/", "https://idp.*/", "https://*/"] {
            // The shared rule alone takes it, so only the writer's bound
            // refuses it.
            assert!(is_canonical_destination(host), "{host}");
            assert!(!is_valid_destination(host), "{host}");
        }
        for literal in [
            "https://idp.example/*",
            "https://idp.example/keys/*/jwks",
            "https://idp.example/keys?kid=*",
            "https://idp.example/*?kid=*",
        ] {
            assert!(is_valid_destination(literal), "{literal}");
        }
        assert!(host_has_star("not a url"));
    }
}
