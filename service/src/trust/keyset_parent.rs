//! The audited write path of a trust keyset itself, the stable tenant-owned
//! parent of its versions (`trust_keyset`, `0004`; ADR-005 item 5; T11.9):
//! [`submit_create_keyset`] creates one and [`submit_update_keyset`]
//! replaces its name and status, each in the caller's transaction, through
//! the second-approver gate of [`crate::operation`] where the write widens.
//! Each authorizes the tenant's `trust_admin`, checks the expected revision
//! of an update, writes the row with the registry's crate-private writers
//! and appends its audit event, or queues a pending operation for a
//! distinct instance `security_admin` to approve. No route and no command
//! calls them yet.
//!
//! # The gate
//!
//! - **A create** widens, enabled or disabled: it needs
//!   `acknowledge_widening` ([`KeysetWriteError::WideningNotAcknowledged`]),
//!   and, with `widening_second_approver` on, it is a pending
//!   `trust_keyset_create` operation at expected revision 0, whose plan
//!   holds the keyset's ID, name and status (its tenant is the
//!   operation's), unless `single_actor_mode` is on and the requester also
//!   holds instance `security_admin`. With the flag off it applies at once
//!   with the outcome `success_widening`; under `single_actor_mode`,
//!   `success_single_actor`.
//! - **An update** is classified on the stored row, after the row is locked
//!   and its revision checked, never from the caller's word. A re-enable
//!   (a disabled keyset made enabled, renamed in the same write or not)
//!   widens and is gated as a create is: a pending `trust_keyset_enable`
//!   operation at the stored revision, whose plan holds the keyset's ID and
//!   the name the request asks for. Every other update applies at once
//!   with the outcome `success`, and `acknowledge_widening` is not read: a
//!   rename (of an enabled or a disabled keyset), a disable, a rename and a
//!   disable together, and an update of an enabled keyset that changes
//!   nothing (lead ruling: only a create and a disabled-to-enabled update
//!   are gated).
//!
//! # A disabled tenant
//!
//! A disabled tenant takes no create and no re-enable
//! ([`KeysetWriteError::TenantDisabled`]), at the request and at the
//! approve, as for the keyset version writes; the refusal comes after the
//! authorization and the gate's flag and policy steps, so a caller refused
//! before learns nothing of the tenant's status. An update that is
//! disable-only (its status `disabled` and its name the stored one: a
//! disable, or a disabled keyset written unchanged) is never refused for
//! the tenant. Any other update that applies directly, a rename (with a
//! disable or not, of an enabled or a disabled keyset) and an unchanged
//! update of an enabled keyset, is refused with `TenantDisabled` in a
//! disabled tenant (inferred: what [`crate::trust::source`] does for a
//! trust source update that is not disable-only, which it refuses in a
//! disabled tenant).
//!
//! # Values
//!
//! Before any statement, D27: the plainly typed `0004` checks of the
//! caller's values, a create's ID and name not empty, an update's name not
//! empty (`trust_keyset_id_check`, `trust_keyset_name_check`). Before a
//! pending operation is queued, every `0004` check of those values the
//! write would run (also no space or control character in the name, at most
//! 2048 bytes of name and 255 of ID), so that no operation is queued that no
//! approve can write. An applied write leaves them to its statement, which
//! refuses the same. Each refusal is [`RegistryError::Invariant`] naming the
//! constraint, as the registry maps the database's, the first by name. A
//! name or an ID already taken is not read at a pending request: the
//! approve's insert or compare-and-set refuses it
//! ([`RegistryError::AlreadyExists`]), and an applied write's statement
//! refuses it at once.
//!
//! # Audit event
//!
//! `trust_keyset.create` for a create (no previous revision, revision 1).
//! An update appends `trust_keyset.enable` or `trust_keyset.disable` when
//! only the status changed, and `trust_keyset.update` otherwise, a write
//! that changes nothing included: the rule of the audited writes of
//! [`crate::admin`] (`of_update`). Its previous revision is the stored one.
//! The actor is the requester; at an approve the event takes the
//! approval's ID, time and outcome `success`.
//!
//! # Order and locks
//!
//! A create: the isolation (`READ COMMITTED` only), the requester's rows
//! `FOR SHARE` with its instance `security_admin` binding, if any (Q4),
//! the acknowledgement, the policy row `FOR SHARE`
//! ([`KeysetWriteError::PolicyUnavailable`] when missing), the tenant row
//! `FOR SHARE`, then the insert and the event, or the operation.
//!
//! An update: the isolation, the requester's rows, the policy row
//! `FOR SHARE` (for every update, as a trust source update takes it: one
//! lock order whatever the class), the tenant row `FOR SHARE`, the keyset
//! row `FOR NO KEY UPDATE` ([`RegistryError::NotFound`], then
//! [`RegistryError::StaleRevision`]), the class, then for a re-enable the
//! acknowledgement, the mode and the tenant's status, and the
//! compare-and-set and the event, or the operation. The compare-and-set
//! takes the row `FOR UPDATE` when it changes the name (a column of the
//! unique key `(tenant_id, name)`). The keyset version writes lock the same
//! row `FOR NO KEY UPDATE` after the tenant row, so a version write and a
//! keyset update serialize on it.
//!
//! An approve (see [`crate::operation`], "Approve") reads no policy row:
//! the operation's tenant row `FOR SHARE` after the operation row, then
//! the insert, or the keyset row `FOR NO KEY UPDATE` at the operation's
//! expected revision and the compare-and-set to `enabled` with the plan's
//! name.
//!
//! Nothing reads a keyset's status today: a version write or a trust source
//! write does not check it.
//!
//! # Errors
//!
//! The error is [`KeysetWriteError`], shared with the keyset version
//! writes (inferred: one error per table family, so the approval and the
//! admin API map both alike). Every refusal rolls the write's savepoint
//! back: no row, no event and no operation.

use sqlx::{Postgres, Transaction};

use super::keyset::{KeysetWriteError, TENANT_ENABLED, require_enabled_tenant};
use super::write::{
    Mode, authorize_gated_requester, authorize_widening_write, in_savepoint, lock_policy_shared,
    require_acknowledged, require_read_committed, widening_mode,
};
use crate::operation::{
    Gated, OUTCOME_SUCCESS, OperationKind, PendingRequest, Requester, Submission, UnstampedEvent,
    insert_pending,
    keyset_plan::{CreateKeysetPlan, EnableKeysetPlan},
};
use crate::persistence::registry::{
    AuditActor, InvariantKind, NewTrustKeyset, RegistryError, Status, TrustKeyset,
    TrustKeysetChanges, append_audit_event, create_trust_keyset, update_trust_keyset,
};

/// The audit actions of a keyset (identity-registry IR-059).
const CREATE_ACTION: &str = "trust_keyset.create";
const UPDATE_ACTION: &str = "trust_keyset.update";
const ENABLE_ACTION: &str = "trust_keyset.enable";
const DISABLE_ACTION: &str = "trust_keyset.disable";

/// The stored keyset of an update or an approved re-enable, every column,
/// locked for the rest of the transaction.
const LOCK_KEYSET_ROW: &str = "SELECT id, tenant_id, name, status, revision FROM trust_keyset \
     WHERE tenant_id = $1 AND id = $2 FOR NO KEY UPDATE";

/// The `0004` bound of a keyset's name, in bytes.
const MAX_NAME_BYTES: usize = 2048;

/// The `0004` bound of a keyset's ID, in bytes.
const MAX_ID_BYTES: usize = 255;

/// Which `0004` checks of the caller's values to run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Checks {
    /// D27's plainly typed ones (not empty), before any statement.
    Typed,
    /// All of them, before a pending operation is queued.
    All,
}

/// Whether `value` holds a character `[[:space:][:cntrl:]]` matches under
/// the `"C"` collation, as the `0004` `_no_space_check` tests it (as
/// [`crate::trust::source`] tests a source's names).
fn has_space(value: &str) -> bool {
    value.chars().any(|c| c == ' ' || c.is_control())
}

/// The first, by name, of the `0004` checks that refuse a keyset's `id`
/// (a create's; `None` for an update, whose ID is the stored row's) and
/// `name`, with `scope`'s checks only, as the registry maps the database's
/// refusal.
fn check_values(id: Option<&str>, name: &str, scope: Checks) -> Result<(), KeysetWriteError> {
    // Each check: whether it refuses, whether D27 types it plainly, its name.
    let checks = [
        (id.is_some_and(str::is_empty), true, "trust_keyset_id_check"),
        (
            id.is_some_and(|id| id.len() > MAX_ID_BYTES),
            false,
            "trust_keyset_id_octet_length_check",
        ),
        (name.is_empty(), true, "trust_keyset_name_check"),
        (has_space(name), false, "trust_keyset_name_no_space_check"),
        (
            name.len() > MAX_NAME_BYTES,
            false,
            "trust_keyset_name_octet_length_check",
        ),
    ];
    let refused = checks
        .into_iter()
        .filter(|(fails, typed, _)| *fails && (*typed || scope == Checks::All))
        .map(|(_, _, constraint)| constraint)
        .min();
    match refused {
        Some(constraint) => Err(RegistryError::Invariant {
            kind: InvariantKind::Check,
            constraint: Some(constraint),
        }
        .into()),
        None => Ok(()),
    }
}

/// The event of the create of `keyset` by `requester`, unstamped (D26).
pub(crate) fn created_event(requester: &Requester, keyset: &TrustKeyset) -> UnstampedEvent {
    keyset_event(requester, CREATE_ACTION, None, keyset)
}

/// The event of the update of `stored` to `keyset` by `requester`,
/// unstamped (D26): `trust_keyset.enable` or `trust_keyset.disable` when
/// only the status changed, `trust_keyset.update` otherwise (see the module
/// docs, "Audit event").
pub(crate) fn updated_event(
    requester: &Requester,
    stored: &TrustKeyset,
    keyset: &TrustKeyset,
) -> UnstampedEvent {
    keyset_event(
        requester,
        update_action(stored, keyset),
        Some(stored.revision),
        keyset,
    )
}

/// The action of an update of `stored` that wrote `keyset`, as
/// `crate::admin`'s `of_update`.
fn update_action(stored: &TrustKeyset, keyset: &TrustKeyset) -> &'static str {
    let status_only = keyset.name == stored.name;
    match (status_only && stored.status != keyset.status, keyset.status) {
        (true, Status::Enabled) => ENABLE_ACTION,
        (true, Status::Disabled) => DISABLE_ACTION,
        (false, _) => UPDATE_ACTION,
    }
}

fn keyset_event(
    requester: &Requester,
    action: &'static str,
    previous_revision: Option<i64>,
    keyset: &TrustKeyset,
) -> UnstampedEvent {
    UnstampedEvent {
        tenant_id: Some(keyset.tenant_id.clone()),
        actor: AuditActor::Operator(requester.admin_id.clone()),
        action,
        object_id: keyset.id.clone(),
        previous_revision,
        new_revision: Some(keyset.revision),
    }
}

/// `event` stamped with the request's event ID, its `now` and `outcome`,
/// through the audit head.
async fn append_keyset_event(
    transaction: &mut Transaction<'_, Postgres>,
    event: UnstampedEvent,
    submission: &Submission<'_>,
    outcome: &str,
) -> Result<(), KeysetWriteError> {
    let event = event.stamp(submission.event_id, submission.now, outcome);
    append_audit_event(transaction, &event).await?;
    Ok(())
}

/// The tenant row of `tenant_id` `FOR SHARE` (the statement of the keyset
/// version writes): whether the tenant is enabled. A tenant that does not
/// exist is [`RegistryError::NotFound`], which the authorization before it
/// makes unreachable.
async fn lock_tenant_enabled(
    transaction: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
) -> Result<bool, KeysetWriteError> {
    let enabled: Option<bool> = sqlx::query_scalar(TENANT_ENABLED)
        .bind(tenant_id)
        .fetch_optional(&mut **transaction)
        .await?;
    Ok(enabled.ok_or(RegistryError::NotFound)?)
}

/// The keyset `id` of `tenant_id`, every column, `FOR NO KEY UPDATE`: a
/// missing row is [`RegistryError::NotFound`] (another tenant's keyset
/// included), another revision than `expected_revision`
/// [`RegistryError::StaleRevision`]. An update's request and the approve
/// of a re-enable take it.
pub(crate) async fn lock_keyset_row(
    transaction: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
    id: &str,
    expected_revision: i64,
) -> Result<TrustKeyset, KeysetWriteError> {
    let stored: TrustKeyset = sqlx::query_as(LOCK_KEYSET_ROW)
        .bind(tenant_id)
        .bind(id)
        .fetch_optional(&mut **transaction)
        .await?
        .ok_or(RegistryError::NotFound)?;
    if stored.revision != expected_revision {
        return Err(RegistryError::StaleRevision.into());
    }
    Ok(stored)
}

/// What an update of a stored keyset is, decided on the locked row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UpdateClass {
    /// A disabled keyset made enabled, renamed or not: widening, gated.
    Reenable,
    /// The status `disabled` and the name the stored one: a disable, or a
    /// disabled keyset written unchanged. Applied at once in any tenant.
    DisableOnly,
    /// Any other update: a rename (with a disable or not) and an unchanged
    /// update of an enabled keyset. Applied at once, but not in a disabled
    /// tenant.
    Other,
}

/// The class of an update of `stored` to `changes`.
fn update_class(stored: &TrustKeyset, changes: &TrustKeysetChanges) -> UpdateClass {
    if stored.status == Status::Disabled && changes.status == Status::Enabled {
        UpdateClass::Reenable
    } else if changes.status == Status::Disabled && changes.name == stored.name {
        UpdateClass::DisableOnly
    } else {
        UpdateClass::Other
    }
}

/// Requests the create of the trust keyset `new` for the `trust_admin` of
/// `new.tenant_id` whose credential has `submission.public_identity`: a
/// widening write, enabled or disabled (see the module docs, "The gate").
///
/// Before any statement: D27 on its ID and name. Then, in a savepoint, only
/// under `READ COMMITTED`: the requester's rows `FOR SHARE` (with its
/// instance `security_admin` binding, if any; Q4), `acknowledge_widening`
/// ([`KeysetWriteError::WideningNotAcknowledged`]), the policy row
/// `FOR SHARE` ([`KeysetWriteError::PolicyUnavailable`]), the tenant row
/// `FOR SHARE` ([`KeysetWriteError::TenantDisabled`] for a disabled tenant,
/// whatever the mode), and the mode:
///
/// - `widening_second_approver` off: the keyset inserted at revision 1 and
///   its `trust_keyset.create` event appended, outcome `success_widening`
///   (D23);
/// - on, `single_actor_mode` on and the requester also an instance
///   `security_admin`: the same, outcome `success_single_actor` (Q4);
/// - otherwise every `0004` check of its ID and name (see the module docs,
///   "Values"), then a pending `trust_keyset_create` operation at expected
///   revision 0. No keyset is written.
///
/// An ID or a name already taken is [`RegistryError::AlreadyExists`] when
/// the create applies, and at the approve when it is pending. The caller
/// commits on `Ok` and rolls back on `Err`.
pub async fn submit_create_keyset(
    transaction: &mut Transaction<'_, Postgres>,
    submission: &Submission<'_>,
    new: &NewTrustKeyset,
) -> Result<Gated<TrustKeyset>, KeysetWriteError> {
    check_values(Some(&new.id), &new.name, Checks::Typed)?;
    in_savepoint(transaction, async |savepoint| {
        create_keyset_steps(savepoint, submission, new).await
    })
    .await
}

/// The steps of [`submit_create_keyset`], in its savepoint.
async fn create_keyset_steps(
    transaction: &mut Transaction<'_, Postgres>,
    submission: &Submission<'_>,
    new: &NewTrustKeyset,
) -> Result<Gated<TrustKeyset>, KeysetWriteError> {
    require_read_committed::<KeysetWriteError>(transaction).await?;
    let (requester, mode) =
        authorize_widening_write::<KeysetWriteError>(transaction, submission, &new.tenant_id)
            .await?;
    // A create widens: the tenant row `FOR SHARE` after the policy row,
    // whatever the mode.
    require_enabled_tenant(transaction, &new.tenant_id).await?;
    match mode {
        Mode::Apply(outcome) => {
            let keyset = create_trust_keyset(&mut **transaction, new).await?;
            let event = created_event(&requester, &keyset);
            append_keyset_event(transaction, event, submission, outcome).await?;
            Ok(Gated::Applied(keyset))
        }
        Mode::Pending => {
            // The insert's checks of the create's own values: none is
            // queued that no approve can insert.
            check_values(Some(&new.id), &new.name, Checks::All)?;
            let plan = CreateKeysetPlan {
                requester_credential_id: requester.credential_id.clone(),
                keyset_id: new.id.clone(),
                name: new.name.clone(),
                status: new.status,
            };
            let request = PendingRequest {
                kind: OperationKind::TrustKeysetCreate,
                tenant_id: Some(&new.tenant_id),
                // A create has no target revision.
                expected_revision: 0,
                plan: plan.to_plan(),
            };
            let pending =
                insert_pending::<KeysetWriteError>(transaction, submission, &requester, request)
                    .await?;
            Ok(Gated::Pending(pending))
        }
    }
}

/// Requests the update of the trust keyset `id` of `tenant_id` at
/// `expected_revision` to `changes` (its name and status, both replaced),
/// for the `trust_admin` whose credential has `submission.public_identity`.
///
/// **Only a re-enable is gated.** An unchanged enabled update applies
/// directly; only create and disabled-to-enabled are gated. The class is
/// decided on the stored row under its lock, after the revision check (see
/// the module docs, "The gate"):
///
/// - a re-enable, the stored keyset `disabled` and `changes.status`
///   `enabled`, its name changed in the same write or not: without
///   `acknowledge_widening`, [`KeysetWriteError::WideningNotAcknowledged`];
///   with no policy row, [`KeysetWriteError::PolicyUnavailable`]; in a
///   disabled tenant, [`KeysetWriteError::TenantDisabled`]; then the mode, as
///   [`submit_create_keyset`]'s: applied at once with `success_widening` or
///   `success_single_actor`, or every `0004` check of the requested name and
///   a pending `trust_keyset_enable` operation at the stored revision, whose
///   plan holds the requested name. The keyset is not written;
/// - any other update applies at once with the outcome `success`, whatever
///   the policy and the flag, and the acknowledgement is not read: a rename
///   of an enabled or a disabled keyset, a disable, a rename and a disable,
///   and an update of an enabled keyset that changes nothing. In a disabled
///   tenant only a disable-only update (the status `disabled`, the name
///   unchanged) applies; the others are
///   [`KeysetWriteError::TenantDisabled`].
///
/// Before any statement: D27 on the name. Then, in a savepoint, only under
/// `READ COMMITTED`: the requester's rows `FOR SHARE`, the policy row
/// `FOR SHARE`, the tenant row `FOR SHARE`, the stored row
/// `FOR NO KEY UPDATE` ([`RegistryError::NotFound`], another tenant's
/// keyset included; [`RegistryError::StaleRevision`]), the class. A name
/// another keyset of the tenant holds is [`RegistryError::AlreadyExists`]
/// when the update applies, and at the approve when it is pending. The
/// event is `trust_keyset.enable` or `.disable` for a status-only change and
/// `trust_keyset.update` otherwise. The caller commits on `Ok` and rolls
/// back on `Err`.
pub async fn submit_update_keyset(
    transaction: &mut Transaction<'_, Postgres>,
    submission: &Submission<'_>,
    tenant_id: &str,
    id: &str,
    expected_revision: i64,
    changes: &TrustKeysetChanges,
) -> Result<Gated<TrustKeyset>, KeysetWriteError> {
    check_values(None, &changes.name, Checks::Typed)?;
    let target = (tenant_id, id, expected_revision);
    in_savepoint(transaction, async |savepoint| {
        update_keyset_steps(savepoint, submission, target, changes).await
    })
    .await
}

/// The steps of [`submit_update_keyset`], in its savepoint. `target` is the
/// tenant, the ID and the expected revision.
async fn update_keyset_steps(
    transaction: &mut Transaction<'_, Postgres>,
    submission: &Submission<'_>,
    (tenant_id, id, expected_revision): (&str, &str, i64),
    changes: &TrustKeysetChanges,
) -> Result<Gated<TrustKeyset>, KeysetWriteError> {
    require_read_committed::<KeysetWriteError>(transaction).await?;
    let gated =
        authorize_gated_requester::<KeysetWriteError>(transaction, submission, tenant_id).await?;
    // The policy row and the tenant row before the keyset row, for every
    // update: only the stored row decides the class, and one lock order
    // holds whatever it is.
    let policy = lock_policy_shared::<KeysetWriteError>(transaction).await?;
    let tenant_enabled = lock_tenant_enabled(transaction, tenant_id).await?;
    let stored = lock_keyset_row(transaction, tenant_id, id, expected_revision).await?;
    let mode = match update_class(&stored, changes) {
        UpdateClass::Reenable => {
            require_acknowledged::<KeysetWriteError>(submission)?;
            let mode = widening_mode::<KeysetWriteError>(&gated, policy.as_ref())?;
            if !tenant_enabled {
                return Err(KeysetWriteError::TenantDisabled);
            }
            mode
        }
        UpdateClass::DisableOnly => Mode::Apply(OUTCOME_SUCCESS),
        UpdateClass::Other => {
            if !tenant_enabled {
                return Err(KeysetWriteError::TenantDisabled);
            }
            Mode::Apply(OUTCOME_SUCCESS)
        }
    };
    let requester = &gated.requester;
    match mode {
        Mode::Apply(outcome) => {
            let keyset =
                update_trust_keyset(&mut **transaction, tenant_id, id, stored.revision, changes)
                    .await?;
            let event = updated_event(requester, &stored, &keyset);
            append_keyset_event(transaction, event, submission, outcome).await?;
            Ok(Gated::Applied(keyset))
        }
        Mode::Pending => {
            // The compare-and-set's checks of the requested name: none is
            // queued that no approve can write.
            check_values(None, &changes.name, Checks::All)?;
            let plan = EnableKeysetPlan {
                requester_credential_id: requester.credential_id.clone(),
                keyset_id: stored.id.clone(),
                name: changes.name.clone(),
            };
            let request = PendingRequest {
                kind: OperationKind::TrustKeysetEnable,
                tenant_id: Some(tenant_id),
                expected_revision: stored.revision,
                plan: plan.to_plan(),
            };
            let pending =
                insert_pending::<KeysetWriteError>(transaction, submission, requester, request)
                    .await?;
            Ok(Gated::Pending(pending))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keyset(name: &str, status: Status) -> TrustKeyset {
        TrustKeyset {
            id: "ks_1".into(),
            tenant_id: "ten_a".into(),
            name: name.into(),
            status,
            revision: 3,
        }
    }

    fn changes(name: &str, status: Status) -> TrustKeysetChanges {
        TrustKeysetChanges {
            name: name.into(),
            status,
        }
    }

    #[test]
    fn the_statement_and_the_actions_are_the_tables() {
        assert_eq!(
            LOCK_KEYSET_ROW,
            "SELECT id, tenant_id, name, status, revision FROM trust_keyset \
             WHERE tenant_id = $1 AND id = $2 FOR NO KEY UPDATE"
        );
        assert_eq!(
            [CREATE_ACTION, UPDATE_ACTION, ENABLE_ACTION, DISABLE_ACTION],
            [
                "trust_keyset.create",
                "trust_keyset.update",
                "trust_keyset.enable",
                "trust_keyset.disable",
            ]
        );
    }

    /// Only a disabled keyset made enabled is a re-enable, renamed or not;
    /// a disable-only update keeps the name and sets `disabled`; every
    /// other update, an unchanged enabled one included, is neither.
    #[test]
    fn an_update_is_classified_on_the_stored_row() {
        use Status::{Disabled, Enabled};
        for (stored, requested, class) in [
            ((Disabled, "a"), (Enabled, "a"), UpdateClass::Reenable),
            ((Disabled, "a"), (Enabled, "b"), UpdateClass::Reenable),
            ((Enabled, "a"), (Disabled, "a"), UpdateClass::DisableOnly),
            ((Disabled, "a"), (Disabled, "a"), UpdateClass::DisableOnly),
            ((Enabled, "a"), (Enabled, "a"), UpdateClass::Other),
            ((Enabled, "a"), (Enabled, "b"), UpdateClass::Other),
            ((Enabled, "a"), (Disabled, "b"), UpdateClass::Other),
            ((Disabled, "a"), (Disabled, "b"), UpdateClass::Other),
        ] {
            let stored = keyset(stored.1, stored.0);
            let changes = changes(requested.1, requested.0);
            assert_eq!(
                update_class(&stored, &changes),
                class,
                "{stored:?} {changes:?}"
            );
        }
    }

    /// The action of an update follows `crate::admin`'s `of_update`: enable
    /// or disable when only the status changed, update otherwise.
    #[test]
    fn an_update_names_its_action_as_the_admin_writes_do() {
        use Status::{Disabled, Enabled};
        for (stored, written, action) in [
            ((Disabled, "a"), (Enabled, "a"), ENABLE_ACTION),
            ((Enabled, "a"), (Disabled, "a"), DISABLE_ACTION),
            ((Disabled, "a"), (Enabled, "b"), UPDATE_ACTION),
            ((Enabled, "a"), (Disabled, "b"), UPDATE_ACTION),
            ((Enabled, "a"), (Enabled, "b"), UPDATE_ACTION),
            ((Enabled, "a"), (Enabled, "a"), UPDATE_ACTION),
            ((Disabled, "a"), (Disabled, "a"), UPDATE_ACTION),
        ] {
            let stored = keyset(stored.1, stored.0);
            let written = keyset(written.1, written.0);
            assert_eq!(update_action(&stored, &written), action, "{written:?}");
        }
    }

    #[test]
    fn values_are_refused_by_their_first_check() {
        let refused =
            |id: Option<&str>, name: &str, scope: Checks| match check_values(id, name, scope) {
                Ok(()) => None,
                Err(KeysetWriteError::Registry(RegistryError::Invariant {
                    kind: InvariantKind::Check,
                    constraint,
                })) => constraint,
                Err(other) => panic!("{other:?}"),
            };
        let long_id = "i".repeat(MAX_ID_BYTES + 1);
        let long_name = "n".repeat(MAX_NAME_BYTES + 1);
        for scope in [Checks::Typed, Checks::All] {
            assert_eq!(refused(Some("ks_1"), "keys", scope), None);
            assert_eq!(refused(None, "keys", scope), None);
            assert_eq!(refused(Some(""), "", scope), Some("trust_keyset_id_check"));
            assert_eq!(refused(None, "", scope), Some("trust_keyset_name_check"));
            assert_eq!(
                refused(
                    Some(&"i".repeat(MAX_ID_BYTES)),
                    &"n".repeat(MAX_NAME_BYTES),
                    scope
                ),
                None
            );
        }
        // Only the typed checks run before any statement.
        for (id, name) in [
            (Some(long_id.as_str()), "keys"),
            (None, "two words"),
            (None, "tab\there"),
            (None, long_name.as_str()),
        ] {
            assert_eq!(refused(id, name, Checks::Typed), None, "{name}");
        }
        assert_eq!(
            refused(Some(&long_id), "two words", Checks::All),
            Some("trust_keyset_id_octet_length_check")
        );
        assert_eq!(
            refused(None, "two words", Checks::All),
            Some("trust_keyset_name_no_space_check")
        );
        assert_eq!(
            refused(None, "line\u{85}break", Checks::All),
            Some("trust_keyset_name_no_space_check")
        );
        assert_eq!(
            refused(None, &long_name, Checks::All),
            Some("trust_keyset_name_octet_length_check")
        );
        // The empty name sorts before its other checks.
        assert_eq!(
            refused(Some(&long_id), "", Checks::All),
            Some("trust_keyset_id_octet_length_check")
        );
    }
}
