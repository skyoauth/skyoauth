//! Operator identities, their mTLS credentials and their role bindings
//! (`0005`), the operator authorization lookups [`authorize_operator`]
//! and [`authorize_operator_locked`], and the credential lookup
//! [`authenticate_operator`] (design section 7.2; identity-registry
//! section 5.2; ADR-013 items 1 and 2; public-api API-002 and API-120;
//! T13.1, T13.2).
//!
//! # Rows
//!
//! All three tables are instance authority, so rows are read by their own
//! ID. Writes take caller-supplied IDs (T10.2 generates them).
//!
//! - An [`AdminIdentity`] is created with [`create_admin_identity`], read
//!   with [`get_admin_identity`], listed with [`list_admin_identities`] and
//!   disabled with [`disable_admin_identity`]. It has no revision: the
//!   logical model gives it none (`0005`).
//! - An [`AdminCredential`] is created unrevoked with
//!   [`create_admin_credential`], read with [`get_admin_credential`],
//!   listed per operator with [`list_admin_credentials`] and revoked with
//!   [`revoke_admin_credential`], which sets `revoked_at` and
//!   `status = 'disabled'` in one statement. It has no revision either.
//! - An [`AdminRoleBinding`] is created with [`create_admin_role_binding`],
//!   read with [`get_admin_role_binding`], listed with
//!   [`list_admin_role_bindings`] and changed with
//!   [`update_admin_role_binding`], a compare-and-set on its revision like
//!   every other registry update. Only its `status` is mutable: its
//!   operator, role and tenant are immutable (`admin_role_binding_immutable`),
//!   so another scope is another binding.
//!
//! The writers that add operator access, [`create_admin_identity`],
//! [`create_admin_credential`], [`insert_admin_credential`],
//! [`create_admin_role_binding`] and [`update_admin_role_binding`],
//! authorize no one and write no audit event, so they are not public
//! (second-approver proposal, PR 10): the creates are called by
//! [`bootstrap_instance`](super::bootstrap_instance) and
//! [`restore_operator`](super::restore_operator), which audit the
//! enrollment, and, with the update, by the audited, authorized operator
//! writes of [`crate::admin::operator`] (S5b), so they are crate-private
//! (`pub(crate)`); [`insert_admin_credential`], which stores an identity
//! string as given, stays visible only within the registry (`pub(super)`).
//! The two status writes of that module, [`disable_enabled_admin_identity`]
//! and [`revoke_unrevoked_admin_credential`], are crate-private too: they
//! write no event. Tests reach them through the registry's `test_support`
//! module.
//!
//! # The credential's identity and trust anchor
//!
//! [`create_admin_credential`] takes the DER `SubjectPublicKeyInfo` of the
//! operator's mTLS key ([`NewAdminCredentialKey`]), never an identity
//! string: it derives `public_identity` and the key's `key_algorithm`
//! (`ed25519` or `p256`) itself with
//! [`canonical_public_identity_with_algorithm`], so a key that is not a
//! valid Ed25519 or ECDSA P-256 key in its one accepted DER form is refused
//! with that function's [`IdentityError`] (identity-registry section 7.3;
//! the lead, 2026-11-24). It checks `trust_anchor_ref` with
//! [`is_valid_trust_anchor_ref`], the one format check of every enrollment
//! (the deployment-local transport and [`bootstrap_instance`]'s caller use
//! it too): the name of the configured trust anchor of the mTLS chain,
//! checked for its `0005` format only and resolved nowhere (the lead,
//! 2026-12-04: a trust anchor reference is validated for its format only,
//! never resolved and never returned by a list). Both refusals are
//! [`RegistryError::Other`] wrapping an encode error (the [`IdentityError`]
//! itself, or fixed text for the anchor), before any statement runs.
//!
//! [`insert_admin_credential`] is the floor underneath: it stores a
//! [`NewAdminCredential`]'s `public_identity` and the `key_algorithm` it is
//! given as given, with only the database's checks. It is called by
//! [`create_admin_credential`] with the identity and algorithm it derived
//! and by [`restore_operator`](super::restore_operator) with the identity
//! of the signed restoration plan, which the deployment-local transport
//! derived from the DER key when it issued the challenge, and the
//! algorithm the issue recorded on the operation row, outside the plan
//! (`docs/proposals/signature-algorithm-policy.md`, section 5, "Restore:
//! the replacement key's algorithm"); tests reach it through
//! `test_support::create_admin_credential` to set up rows with any identity
//! string, which records `ed25519` (an identity string has no key).
//! `key_algorithm` is immutable (`0005`'s `admin_credential_immutable`) and
//! not in the runtime role's `UPDATE` list: a new key is a new credential.
//!
//! [`bootstrap_instance`]: super::bootstrap_instance
//!
//! # Lists
//!
//! [`list_admin_identities`], [`list_admin_credentials`] (one operator's)
//! and [`list_admin_role_bindings`] page by ID byte-wise with a
//! [`Page`](super::Page), as every registry list does (the registry module,
//! "Reads and pages"). They return IDs, statuses, roles, scopes and the
//! row's times and revision only: a listed credential is an
//! [`AdminCredentialSummary`], without `public_identity` or
//! `trust_anchor_ref` (the lead, 2026-12-04: list reads expose IDs, status,
//! roles and scope only); [`get_admin_credential`] by ID still returns
//! both. A list of an operator with no credential, or of an
//! unknown operator, is empty.
//! That does not stop a caller outside the crate from enrolling a
//! `security_admin` while `bootstrap_instance` stays public, before the
//! instance is bootstrapped; `restore_operator` enrolls only after it has
//! verified the recovery key's signature itself, and
//! `issue_recovery_challenge` enrolls no one
//! (`docs/proposals/recovery-verified-response.md`).
//! [`disable_admin_identity`] and [`revoke_admin_credential`] only narrow,
//! but they authorize no one and write no audit event either, so they are
//! not public: the audited, authorized writes are
//! [`crate::admin::operator::disable_operator`] and
//! [`crate::admin::operator::revoke_operator_credential`], which call the
//! status compare-and-sets of "One-way state" instead. Nothing in the crate
//! calls the two, so they are visible only within the registry
//! (`pub(super)`) with the `expect(dead_code)` of the registry's other
//! writers that nothing calls, and tests reach them as
//! `test_support::disable_admin_identity` and
//! `test_support::revoke_admin_credential` (the lead, 2026-12-04, R8).
//!
//! A second row with the same ID, or a credential whose `public_identity`
//! is already registered, is [`RegistryError::AlreadyExists`] naming only
//! the constraint (`admin_identity_pkey`, `admin_credential_pkey`,
//! `admin_credential_public_identity_key`, `admin_role_binding_pkey`, or
//! `admin_role_binding_admin_id_role_tenant_id_key` for a second binding of
//! one operator, role and scope), never the colliding value.
//!
//! # One-way state
//!
//! Revocation is one-way, and the database enforces it, not only this
//! module:
//!
//! - `admin_credential_set_once` (`0005`, `skyoauth_reject_change_once_set('revoked_at')`)
//!   rejects an `UPDATE` that clears or changes a set `revoked_at` with
//!   `SK001` ([`RegistryError::Guard`]).
//! - `admin_credential_revoked_disabled_check` (`0005`) rejects a revoked
//!   credential whose `status` is not `disabled` with `23514`
//!   ([`RegistryError::Invariant`]), so a revoked credential cannot be
//!   re-enabled while `revoked_at` stays set, and the set-once guard keeps
//!   it set.
//! - `admin_credential_immutable` (`0005`) keeps `public_identity`,
//!   `admin_id` and `trust_anchor_ref` unchanged, so a revoked key cannot be
//!   moved off its row, and `admin_credential_no_delete` and
//!   `admin_credential_no_truncate` (`0006`) keep the row, so
//!   `admin_credential_public_identity_key` refuses the key's registration
//!   again for as long as the row exists.
//!
//! [`revoke_admin_credential`] of a credential already revoked keeps the
//! first `revoked_at` and returns the row unchanged (inferred: a repeated
//! revocation is not an error, and the first time is the fact).
//!
//! The audited writes of [`crate::admin::operator`] use status
//! compare-and-sets instead (the lead, 2026-12-04; identity-registry
//! OQ-IR-16): [`disable_enabled_admin_identity`] disables only an
//! `enabled` identity, and [`revoke_unrevoked_admin_credential`] revokes
//! only a credential whose `revoked_at` is unset (one created `disabled`
//! included). The status stands in for the revision the two tables do not
//! have: each moves one way only, so a write that finds the row already
//! past it, a replay say, changes nothing and is
//! [`RegistryError::StaleRevision`], as a replayed revision write is; a
//! missing row is [`RegistryError::NotFound`]. No column is added.
//!
//! Only credential revocation is one-way in the database. The registry has
//! no setter that enables or otherwise updates an identity or a credential,
//! and no way to disable a credential without revoking it: public-api
//! section 7.1 names enrollment and disable only, so after it is created an
//! identity can only be disabled ([`disable_admin_identity`]) and a
//! credential only revoked ([`revoke_admin_credential`]). The database does
//! not forbid re-enabling either: no guard keeps `admin_identity.status`, or
//! the `status` of an unrevoked credential (one created `disabled`), from
//! going back to `enabled` by other means, and this module adds none (no
//! migration in this slice). The lead ruling that re-enabling is a plain
//! status change (2026-11-21) applies to the tables the registry
//! updates: a role binding is re-enabled rather than assigned twice
//! (`0005`, inferred there), so [`update_admin_role_binding`] changes its
//! status both ways.
//!
//! # Reserved actor IDs
//!
//! Bootstrap acts for the deployment operator and break-glass recovery for
//! the holder of the offline recovery key; neither is an operator identity
//! (design section 7.2; `administrative_operation.actor_id` is no foreign
//! key for that reason). They are recorded as the actor IDs
//! [`DEPLOYMENT_OPERATOR_ACTOR`] and [`recovery_key_actor`]`(epoch)`, with
//! the audit actor type `operator` (lead pick, 2026-11-21;
//! identity-registry section 5.2). So that no real operator can act under
//! those IDs, [`create_admin_identity`] rejects `deployment_operator` and
//! every ID that begins with `recovery_key:` with
//! [`RegistryError::ReservedActorId`] before any statement runs. The
//! comparison is exact and byte-wise, as every ID comparison of the
//! registry is: `Deployment_Operator` is another ID. Since `0009` the
//! database refuses the same IDs with `admin_identity_id_not_reserved_check`,
//! the backstop for an identity inserted by other means, which maps to
//! [`RegistryError::Invariant`] naming the check.
//!
//! # Authorization lookup
//!
//! [`authorize_operator`] answers one question: does the enabled,
//! unrevoked credential with exactly this `public_identity` belong to an
//! enabled operator that holds an enabled binding of exactly this role in
//! exactly this scope? It runs one statement that joins the credential, its
//! identity and the identity's bindings and returns at most one row:
//! `public_identity` is unique, and so is a binding's operator, role and
//! tenant (`NULLS NOT DISTINCT`). Every comparison is an equality on a
//! `COLLATE "C"` column, so it is byte-wise whatever the database
//! collation: no case folding, trimming or normalization.
//!
//! - Roles do not inherit one another (public-api API-120): only a binding
//!   of the requested role counts, so `security_admin` does not satisfy a
//!   `trust_admin` request.
//! - Scope fails closed: [`OperatorScope::Instance`] needs a binding with
//!   no tenant, and [`OperatorScope::Tenant`] a binding of exactly that
//!   tenant. An instance-scoped `auditor` does not satisfy a tenant request
//!   and a tenant `auditor` does not satisfy an instance request
//!   (OQ-ADR013-3; lead pick, 2026-11-21). The schema already keeps
//!   `security_admin` instance-only and the three tenant roles tenant-only
//!   (`admin_role_binding_scope_check`), so a request of the other scope
//!   for them finds nothing.
//! - Every miss (an unknown key; a disabled or revoked credential; a
//!   disabled identity; no binding, or a disabled one, of that role and
//!   scope) is the same `Ok(None)`: the statement returns no row, and the
//!   Rust code after it has one path for no row. As for
//!   [`select_grant`](super::select_grant), the claim is only that every
//!   miss gives the same value; the database does different work for
//!   different misses, and no claim is made about timing (inferred).
//! - The inputs are not validated before the statement, as for
//!   [`select_grant`](super::select_grant): an empty or over-long
//!   `public_identity` or tenant ID matches no row and is `Ok(None)`. A NUL
//!   character fails the statement with `22021`, [`RegistryError::Other`],
//!   as everywhere in the registry; the request layer rejects it first. A
//!   store failure is an `Err`, which the caller denies too.
//!
//! What it does not do: it reads no clock, writes no audit event and no
//! `administrative_operation` row, and changes nothing. It does not check
//! the TLS handshake, the certificate chain or the deployment trust anchor
//! (`trust_anchor_ref`); the caller canonicalizes the presented key into
//! `public_identity` after the handshake (T13.1). It has no OIDC, email,
//! group or WIF path: those never grant operator authority (API-002). It
//! does not decide which role an endpoint needs (T14.1, T14.2). The T13.3
//! caller writes the audit event of the authorized write in the same
//! transaction.
//!
//! Tenant status is not part of either lookup: an operator bound to a
//! disabled tenant is still found. ADR-014 item 11 lists what a disabled
//! tenant denies (issuance, live checks, admission and refresh) and does
//! not name operator writes; T14 must check the tenant's status where a
//! write needs it. The audited role binding writes of
//! [`crate::admin::operator`] do: a tenant-scoped binding is not created or
//! enabled in a disabled tenant (the lead, 2026-12-04), while the lookup
//! stays as it is.
//!
//! # Active instance `security_admin`
//!
//! [`lock_active_security_admin`] answers whether any operator can still
//! pass an instance `security_admin` request of [`authorize_operator`]: an
//! enabled identity with an enabled, unrevoked credential and an enabled
//! `security_admin` binding with no tenant, and, since slice 4 of the
//! signature algorithm policy (the lead's ruling, 2026-12-28), a
//! credential whose key algorithm the policy does not mark `blocked` (the
//! caller passes the blocked keys; [`usable_security_admin_exists`] is the
//! same count without a lock). The narrowing writes of
//! [`crate::admin::operator`] ask it after their write, in their savepoint,
//! and refuse a write that leaves none (the user, 2026-12-04). On a hit it
//! locks that operator's identity, credential and binding `FOR SHARE`, in
//! the `0005` order, and repeats the check on the three, as the locked
//! lookup does; a change in between makes it look again (it waited for that
//! change's commit, so under `READ COMMITTED` the next look sees it). The
//! locks hold until the caller's transaction ends, so a concurrent write
//! that would narrow that operator waits for it, and then, looking again,
//! sees this write. It looks at the credential it is given first: the
//! requester's, whose rows the caller's locked lookup already holds, so a
//! write that does not narrow its own requester takes no new lock. A write
//! that narrows its requester locks another operator's rows after its own
//! write, outside the `0005` order: against a concurrent write doing the
//! same the other way round, PostgreSQL fails one with `40P01`
//! ([`RegistryError::Retry`]), and its retry sees the other's commit.
//!
//! [`authorize_operator`] takes no row locks: its answer is a point in
//! time. Under `READ COMMITTED` a revocation, a disable or a binding change
//! can commit between the lookup and the caller's write, also when both run
//! in one transaction. A decision that must hold until the caller's
//! transaction commits uses [`authorize_operator_locked`].
//!
//! # Authentication lookup
//!
//! [`authenticate_operator`] answers the first half of that question only:
//! is there an enabled, unrevoked credential with exactly this
//! `public_identity`, of an enabled operator identity? It is the same
//! statement without the binding join, role and scope, one row of
//! `EXISTS`, byte-wise, unlocked and clock-free, with the same handling of
//! inputs and store failures. A request layer that has denied a request
//! after [`authorize_operator`] uses it to tell a credential that
//! authenticates no one (401) from an operator that lacks the role
//! (403; errors-retry ERR-001, ERR-010, ERR-011). It grants nothing.
//!
//! # Any-binding lookup
//!
//! [`authorize_any_binding`] answers the one question of the
//! instance-identity read (public-api OQ-API-16; lead decision,
//! 2026-12-03): does the enabled, unrevoked credential with exactly this
//! `public_identity`, of an enabled operator, hold an enabled binding of
//! any role, in the instance scope or in a tenant whose status is
//! `enabled`? It is [`authorize_operator`]'s statement without the role and
//! scope predicates, plus the tenant's status: a binding on a disabled
//! tenant does not count (unlike the two lookups above, which read no
//! tenant status). One row of `EXISTS`, byte-wise, unlocked and
//! clock-free, with the same handling of inputs and store failures; every
//! miss is the same `Ok(false)`. It is the role check of API-002 for that
//! one route, which reads no other row of the caller's: no other route
//! takes it as an authorization.
//!
//! # Locked lookup
//!
//! [`authorize_operator_locked`] runs in the caller's transaction (it takes
//! a [`Transaction`], as the audit append does, so that its statements run
//! on one connection in one open transaction; inferred). It runs the same
//! lookup; on a miss of this first lookup it returns `None` and locks
//! nothing. On a hit it locks
//! the three returned rows by ID, one statement and one row each, in the
//! `0005` lock order of `service/migrations/README.md`: the
//! `admin_identity` row, then the `admin_credential` row, then the
//! `admin_role_binding` row. It then repeats the lookup and returns its
//! result only if it equals the first one; any difference, a miss
//! included, is `None` (inferred: a change between the two lookups is
//! denied rather than followed); a `None` from the repeat keeps the locks
//! already taken. The locks are held until the caller's transaction ends,
//! so a revocation, an identity disable or a binding update of those rows
//! waits for that commit or rollback, and the decision holds until the
//! authorized write commits. This holds for locks taken in the caller's
//! transaction itself: when `transaction` is a savepoint, rolling that
//! savepoint back releases the locks taken in it.
//!
//! - The lock strength is `FOR SHARE` (inferred: the README prescribes
//!   `FOR NO KEY UPDATE` for rows a write updates or an operation
//!   references, and nothing for an authorization check). `FOR SHARE`
//!   conflicts with the `UPDATE` of a status or `revoked_at`, which takes a
//!   `FOR NO KEY UPDATE` row lock, and not with another `FOR SHARE` or with
//!   the `FOR KEY SHARE` of a foreign-key check, so concurrent
//!   authorizations of one operator do not wait for each other.
//! - The repeat catches a change committed after the first lookup and
//!   before a lock was granted: under `READ COMMITTED` the repeat reads the
//!   rows as committed after the locks. Under `REPEATABLE READ` or
//!   `SERIALIZABLE`, a lock on a row changed after the transaction's
//!   snapshot fails with `40001` ([`RegistryError::Retry`]), as for any
//!   locking writer (README, `0005` lock order).
//! - No deadlock with the registry's writers: every locker of these rows
//!   takes them in the same table order, identity, credential, binding, and
//!   this lookup holds at most one row of each table. A revocation, an
//!   identity disable and a binding update lock only the one row they
//!   change among these tables (a binding update then also takes the
//!   `recovery_state` row, which no lookup locks; see "Writes and a
//!   restoration"), and a writer that follows the README's step 1 locks its rows
//!   in that same order, so no cycle of waits forms.
//! - Caveat for the caller: once the lookup holds its locks, the caller's
//!   own later locks of operator rows come after them, outside the README
//!   order. A transaction that then updates one of the rows it holds
//!   `FOR SHARE` (upgrading the lock), or locks another operator's rows,
//!   can deadlock with a transaction that does the same the other way
//!   round; PostgreSQL then fails one of them with `40P01`, an `Err` and so
//!   a deny. T13.3 decides how its writes order these locks.
//!
//! # Writes and a restoration
//!
//! A break-glass restoration
//! ([`restore_operator`](super::restore_operator)) revokes every unrevoked
//! credential and must not leave behind operator access that a concurrent
//! write adds. So the four writes that can add enabled operator access,
//! [`create_admin_identity`], [`create_admin_credential`],
//! [`create_admin_role_binding`] and [`update_admin_role_binding`] (the
//! status change that re-enables a binding), lock the `recovery_state` row
//! `FOR SHARE` in their one statement (there is no setter that enables an
//! identity or a credential; see "One-way state"). The lock conflicts with
//! the restoration's `FOR NO KEY UPDATE` of that row and with nothing
//! else of the registry: an issue of a recovery challenge takes it
//! `FOR SHARE` too. Before bootstrap there is no row and nothing is locked;
//! bootstrap's own writes find the row it inserted. The choice of lock and
//! its order are inferred.
//!
//! - The three creates take the lock first, before they insert (a
//!   materialized `WITH` the insert selects from). The inserted row is new,
//!   so no other transaction holds it; locking first keeps a create from
//!   holding a key the restoration is about to insert (its replacement's
//!   IDs) while it waits for the row the restoration holds.
//! - The binding update takes the lock in its `RETURNING`, after it has
//!   locked and updated the binding row, in the `0005` table order of the
//!   migrations README (binding, then the recovery state), and only when it
//!   updated a row.
//!
//! The restoration locks every unrevoked credential `FOR NO KEY UPDATE`,
//! then the `recovery_state` row, and revokes in a later statement. It runs
//! only under `READ COMMITTED` and refuses other levels
//! ([`RestoreError::UnsupportedIsolation`](super::RestoreError::UnsupportedIsolation)):
//! under `REPEATABLE READ` or `SERIALIZABLE` its revocation would read a
//! snapshot older than a write it waited for. A write that holds the row
//! `FOR SHARE` makes the restoration wait for its commit, and the
//! revocation, under `READ COMMITTED`, then sees the row it wrote: a
//! credential enrolled that way is revoked with the others. A write that
//! starts while the restoration holds the row waits for it to commit, then
//! writes. So a caller re-authorizes after its write, in the same
//! transaction: under `READ COMMITTED` that lookup sees the revocation and
//! denies, and the caller rolls back. A write under `REPEATABLE READ` or
//! `SERIALIZABLE` that waited for a restoration that committed fails with
//! `40001` ([`RegistryError::Retry`]) instead, since the restoration changed
//! the row it waited for.
//!
//! The order for a caller is the README's: [`authorize_operator_locked`]
//! (identity, credential, binding `FOR SHARE`) first, then the write
//! (`recovery_state` `FOR SHARE`). The restoration takes credentials before
//! the recovery state too: a restoration waiting at its credential lock for
//! a credential the caller holds holds no `recovery_state` lock yet, and the
//! caller's write goes through. That does not rule out every cycle. A
//! credential that a write committed after the restoration's credential lock
//! and before its `recovery_state` lock is not among the credentials it
//! locked; a caller that authorizes on that credential and then writes
//! waits for the restoration's `recovery_state` lock while the
//! restoration's revocation waits for the caller's `FOR SHARE` on the
//! credential. PostgreSQL fails one of them with `40P01`
//! ([`RegistryError::Retry`]), either one, and the failure is closed: a
//! restoration that is the victim leaves nothing and its challenge
//! unconsumed, and its caller retries; a writer that is the victim denies.
//! Closing the cycle needs a lock before the authorization, a change of the
//! `0005` order (a follow-up of the migrations README). A caller that writes
//! first and then takes a locked lookup holds the recovery state while it
//! waits for a credential, outside the documented order: against a
//! restoration that holds the credentials and waits for the recovery state
//! it fails with `40P01` ([`RegistryError::Retry`]), a deny.
//!
//! # Time
//!
//! Time is always an explicit argument here, never the database's `now()`
//! (lead pick, 2026-11-21): [`NewAdminIdentity::created_at`] and
//! the `now` of [`revoke_admin_credential`]. Times are written as
//! whole microseconds, truncated toward the past, and a time outside the
//! `0007` range is [`RegistryError::Other`] before any statement runs, as
//! everywhere in the registry.

use std::time::{Duration, SystemTime};

use sqlx::{
    Connection as _, FromRow, PgExecutor, PgPool, Postgres, Row, Transaction, postgres::PgRow,
};

use super::KeyAlgorithm;
use super::{
    AdminRole, Page, RegistryError, Status, list_page, micros,
    mirror::{CloseUnlessKept, SET_TIMEOUTS},
    model::{Origin, required_timestamp, since_epoch, text, timestamp},
    trust::COUNT_BEGIN,
    updated,
};
use crate::identity::{IdentityError, canonical_public_identity_with_algorithm};

/// The longest `trust_anchor_ref`, in bytes (`0005`).
pub const MAX_TRUST_ANCHOR_REF: usize = 2048;

/// The encode error of a `trust_anchor_ref` that
/// [`is_valid_trust_anchor_ref`] refuses.
pub(super) const TRUST_ANCHOR_REF_REFUSED: &str =
    "trust anchor reference is empty, over 2048 bytes, or has a space or control character";

/// Whether `value` is a well-formed `trust_anchor_ref`: the `0005` checks
/// of `admin_credential.trust_anchor_ref`, 1 to [`MAX_TRUST_ANCHOR_REF`]
/// bytes, and none of the characters that `(trust_anchor_ref COLLATE "C")
/// !~ '[[:space:][:cntrl:]]'` refuses. Under the `C` collation PostgreSQL's
/// `[:space:]` is the ASCII space and U+0009 to U+000D, and `[:cntrl:]` is
/// U+0000 to U+001F and U+007F to U+009F (the C1 controls included, U+0085
/// say): together, the space and Unicode's `Cc` category, which is
/// [`char::is_control`]. Other Unicode spaces (U+00A0, U+2028, U+3000) pass
/// the database's check and this one.
///
/// The value names the configured trust anchor of the operator's mTLS
/// chain; only its format is checked, and nothing resolves it (the lead,
/// 2026-12-04: a trust anchor reference is validated for its format only
/// and never resolved). The one check of every enrollment: the
/// registry-private
/// `create_admin_credential`, [`bootstrap_instance`](super::bootstrap_instance), a restoration plan
/// ([`issue_recovery_challenge`](super::issue_recovery_challenge) and
/// [`restore_operator`](super::restore_operator)) and the deployment-local
/// transport, which refuses the request with it before calling the
/// registry.
pub fn is_valid_trust_anchor_ref(value: &str) -> bool {
    (1..=MAX_TRUST_ANCHOR_REF).contains(&value.len())
        && !value.chars().any(|c| c == ' ' || c.is_control())
}

/// [`is_valid_trust_anchor_ref`] as the registry's encode error, before any
/// statement.
pub(super) fn check_trust_anchor_ref(value: &str) -> Result<(), RegistryError> {
    if is_valid_trust_anchor_ref(value) {
        Ok(())
    } else {
        Err(sqlx::Error::Encode(TRUST_ANCHOR_REF_REFUSED.into()).into())
    }
}

/// The canonical public identity of the DER `SubjectPublicKeyInfo`
/// `public_key_der` and the key's algorithm
/// ([`canonical_public_identity_with_algorithm`]); a key it refuses is
/// [`RegistryError::Other`] wrapping the [`IdentityError`] as an encode
/// error, which names no input byte.
pub(super) fn derive_public_identity(
    public_key_der: &[u8],
) -> Result<(String, KeyAlgorithm), RegistryError> {
    canonical_public_identity_with_algorithm(public_key_der)
        .map_err(|err: IdentityError| sqlx::Error::Encode(Box::new(err)).into())
}

/// The actor ID of the deployment operator, who runs bootstrap (design
/// section 7.2; T13.4). Not an operator identity; reserved, so no
/// [`AdminIdentity`] can have it (lead pick, 2026-11-21).
pub const DEPLOYMENT_OPERATOR_ACTOR: &str = "deployment_operator";

/// The prefix of the actor ID of an offline recovery key holder, followed by
/// the key's `recovery_key_epoch` (see [`recovery_key_actor`]). Every ID
/// that begins with it is reserved (lead pick, 2026-11-21).
pub const RECOVERY_KEY_ACTOR_PREFIX: &str = "recovery_key:";

/// The actor ID of the holder of the recovery key of `epoch`, as
/// break-glass recovery records it (design section 7.2; T13.5):
/// `recovery_key:<epoch>` with the epoch in decimal.
pub fn recovery_key_actor(epoch: i64) -> String {
    format!("{RECOVERY_KEY_ACTOR_PREFIX}{epoch}")
}

/// Whether `id` is reserved for an actor that is not an operator identity:
/// exactly [`DEPLOYMENT_OPERATOR_ACTOR`], or any ID that begins with
/// [`RECOVERY_KEY_ACTOR_PREFIX`]. Byte-wise, with no case folding.
pub fn is_reserved_actor_id(id: &str) -> bool {
    id == DEPLOYMENT_OPERATOR_ACTOR || id.starts_with(RECOVERY_KEY_ACTOR_PREFIX)
}

/// An independent `adm_*` operator identity (design section 7.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminIdentity {
    pub id: String,
    /// Set `disabled` when the identity is disabled (the audited write is
    /// [`crate::admin::operator::disable_operator`]); never enabled again by
    /// the registry.
    pub status: Status,
    /// Immutable.
    pub created_at: SystemTime,
}

impl FromRow<'_, PgRow> for AdminIdentity {
    fn from_row(row: &PgRow) -> Result<Self, sqlx::Error> {
        const ORIGIN: Origin = Origin::new("admin_identity");
        Ok(Self {
            id: row.try_get("id")?,
            status: text(row, "status")?,
            created_at: required_timestamp(row, ORIGIN, "created_at")?,
        })
    }
}

/// The input of the registry-private `create_admin_identity` (tests reach
/// it through the `test-support` feature). `created_at` is the caller's
/// `now`, not the database's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewAdminIdentity {
    /// Neither [`DEPLOYMENT_OPERATOR_ACTOR`] nor an ID beginning with
    /// [`RECOVERY_KEY_ACTOR_PREFIX`].
    pub id: String,
    pub status: Status,
    pub created_at: SystemTime,
}

/// A registered mTLS public credential of an operator (design section 7.2;
/// T13.1). Every column but `status` and `revoked_at` is immutable.
///
/// The row's `key_algorithm` (`0005`) is not a member: the workspace's
/// tests build this type as a struct literal, so a member would change
/// every one of them; the readers that need it read the column (the
/// start's count, [`count_identities_by_policy_key`](super::count_identities_by_policy_key)).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminCredential {
    pub id: String,
    pub admin_id: String,
    /// The canonical public-key identity, unique across every credential,
    /// revoked ones included.
    pub public_identity: String,
    pub trust_anchor_ref: String,
    /// `disabled` once revoked.
    pub status: Status,
    /// Set once, when the credential is revoked (the audited write is
    /// [`crate::admin::operator::revoke_operator_credential`]).
    pub revoked_at: Option<SystemTime>,
}

impl FromRow<'_, PgRow> for AdminCredential {
    fn from_row(row: &PgRow) -> Result<Self, sqlx::Error> {
        const ORIGIN: Origin = Origin::new("admin_credential");
        Ok(Self {
            id: row.try_get("id")?,
            admin_id: row.try_get("admin_id")?,
            public_identity: row.try_get("public_identity")?,
            trust_anchor_ref: row.try_get("trust_anchor_ref")?,
            status: text(row, "status")?,
            revoked_at: timestamp(row, ORIGIN, "revoked_at")?,
        })
    }
}

/// A credential as [`list_admin_credentials`] lists it: its IDs, status and
/// revocation time, without the `public_identity` and `trust_anchor_ref`
/// that [`get_admin_credential`] returns (the lead, 2026-12-04: list reads
/// expose IDs, status, roles and scope only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminCredentialSummary {
    pub id: String,
    pub admin_id: String,
    /// `disabled` once revoked.
    pub status: Status,
    pub revoked_at: Option<SystemTime>,
}

impl FromRow<'_, PgRow> for AdminCredentialSummary {
    fn from_row(row: &PgRow) -> Result<Self, sqlx::Error> {
        const ORIGIN: Origin = Origin::new("admin_credential");
        Ok(Self {
            id: row.try_get("id")?,
            admin_id: row.try_get("admin_id")?,
            status: text(row, "status")?,
            revoked_at: timestamp(row, ORIGIN, "revoked_at")?,
        })
    }
}

/// The input of the registry-private `create_admin_credential`: the
/// operator's mTLS key as its DER `SubjectPublicKeyInfo`, from which the
/// writer derives `public_identity` (see the module documentation, "The
/// credential's identity and trust anchor"). Tests reach the writer through
/// the `test-support` feature (`test_support::create_admin_credential_from_key`).
/// The credential starts unrevoked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewAdminCredentialKey {
    pub id: String,
    pub admin_id: String,
    /// The DER `SubjectPublicKeyInfo` of the operator's mTLS key: a valid
    /// Ed25519 or ECDSA P-256 key in its one accepted form
    /// ([`canonical_public_identity_with_algorithm`]), from which the
    /// writer derives `public_identity` and `key_algorithm`.
    pub public_key_der: Vec<u8>,
    /// Checked with [`is_valid_trust_anchor_ref`].
    pub trust_anchor_ref: String,
    pub status: Status,
}

/// The input of the registry-private `insert_admin_credential`, the floor
/// that stores `public_identity` as given (tests reach it through the
/// `test-support` feature, as `test_support::create_admin_credential`). The
/// credential starts unrevoked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewAdminCredential {
    pub id: String,
    pub admin_id: String,
    pub public_identity: String,
    pub trust_anchor_ref: String,
    pub status: Status,
}

/// One explicit role assignment of an operator (design section 7.2;
/// T13.2): `tenant_id` is `None` for the instance scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminRoleBinding {
    pub id: String,
    /// Immutable.
    pub admin_id: String,
    /// Immutable.
    pub role: AdminRole,
    /// Immutable. `None` for `security_admin` and an instance `auditor`,
    /// set for the three tenant roles and a tenant `auditor`.
    pub tenant_id: Option<String>,
    pub status: Status,
    pub revision: i64,
}

impl FromRow<'_, PgRow> for AdminRoleBinding {
    fn from_row(row: &PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            id: row.try_get("id")?,
            admin_id: row.try_get("admin_id")?,
            role: text(row, "role")?,
            tenant_id: row.try_get("tenant_id")?,
            status: text(row, "status")?,
            revision: row.try_get("revision")?,
        })
    }
}

/// The input of the registry-private `create_admin_role_binding` (tests
/// reach it through the `test-support` feature).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewAdminRoleBinding {
    pub id: String,
    pub admin_id: String,
    pub role: AdminRole,
    pub tenant_id: Option<String>,
    pub status: Status,
}

/// The mutable columns of a role binding, replaced by the registry-private
/// `update_admin_role_binding` (tests only, through the `test-support`
/// feature).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminRoleBindingChanges {
    pub status: Status,
}

/// The scope an operator request acts in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperatorScope<'a> {
    /// The instance: only a binding with no tenant satisfies it.
    Instance,
    /// One tenant, by exact ID: only a binding of that tenant satisfies it.
    Tenant(&'a str),
}

/// What [`authorize_operator`] checks: the presented credential's canonical
/// `public_identity`, and the role and scope the operation needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OperatorRequest<'a> {
    /// The canonical public-key identity of the presented mTLS credential,
    /// compared byte-wise with `admin_credential.public_identity`.
    pub public_identity: &'a str,
    pub scope: OperatorScope<'a>,
    pub role: AdminRole,
}

/// The rows that authorized an operator request: the operator, the
/// credential it presented and the binding that grants the role.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizedOperator {
    pub admin_id: String,
    pub credential_id: String,
    pub binding_id: String,
    pub role: AdminRole,
}

impl FromRow<'_, PgRow> for AuthorizedOperator {
    fn from_row(row: &PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            admin_id: row.try_get("admin_id")?,
            credential_id: row.try_get("credential_id")?,
            binding_id: row.try_get("binding_id")?,
            role: text(row, "role")?,
        })
    }
}

macro_rules! identity_columns {
    () => {
        concat!("id, status, ", micros!("created_at"))
    };
}

macro_rules! credential_columns {
    () => {
        concat!(
            "id, admin_id, public_identity, trust_anchor_ref, status, ",
            micros!("revoked_at")
        )
    };
}

/// The columns of an [`AdminCredentialSummary`]: no `public_identity` and
/// no `trust_anchor_ref`.
macro_rules! credential_summary_columns {
    () => {
        concat!("id, admin_id, status, ", micros!("revoked_at"))
    };
}

macro_rules! binding_columns {
    () => {
        "id, admin_id, role, tenant_id, status, revision"
    };
}

/// [`list_admin_identities`]: `$1` is the cursor and `$2` the limit.
const LIST_IDENTITIES: &str = list_page!("admin_identity", identity_columns!());

/// [`list_admin_credentials`]: `$1` is the operator, `$2` the cursor and
/// `$3` the limit.
const LIST_CREDENTIALS: &str = concat!(
    "SELECT ",
    credential_summary_columns!(),
    " FROM admin_credential WHERE admin_id = $1 \
     AND ($2::text IS NULL OR id > $2 COLLATE \"C\") ORDER BY id COLLATE \"C\" LIMIT $3"
);

/// [`list_admin_role_bindings`]: `$1` is the cursor and `$2` the limit.
const LIST_BINDINGS: &str = list_page!("admin_role_binding", binding_columns!());

/// An authorization statement that finds the credential by `$credential`.
/// `$2` is the role and `$3` the tenant, `NULL` for the instance scope. The
/// scope predicate is true for an instance request only on a binding with
/// no tenant, and for a tenant request only on a binding of exactly that
/// tenant; `b.tenant_id = NULL` is never true, so an instance request never
/// reaches the second disjunct.
macro_rules! authorize_statement {
    ($credential:literal) => {
        concat!(
            "SELECT i.id AS admin_id, c.id AS credential_id, \
             b.id AS binding_id, b.role \
             FROM admin_credential c \
             JOIN admin_identity i ON i.id = c.admin_id \
             JOIN admin_role_binding b ON b.admin_id = i.id \
             WHERE ",
            $credential,
            " AND c.status = 'enabled' \
               AND c.revoked_at IS NULL \
               AND i.status = 'enabled' \
               AND b.status = 'enabled' \
               AND b.role = $2 \
               AND (($3::text IS NULL AND b.tenant_id IS NULL) OR b.tenant_id = $3::text)"
        )
    };
}

/// The authorization statement of [`authorize_operator`]: `$1` is the
/// `public_identity`.
const AUTHORIZE_OPERATOR: &str = authorize_statement!("c.public_identity = $1");

/// The statement of [`authenticate_operator`]: the credential and identity
/// predicates of [`AUTHORIZE_OPERATOR`], without the binding. `$1` is the
/// `public_identity`.
const AUTHENTICATE_OPERATOR: &str = "SELECT EXISTS (SELECT FROM admin_credential c \
     JOIN admin_identity i ON i.id = c.admin_id \
     WHERE c.public_identity = $1 \
       AND c.status = 'enabled' \
       AND c.revoked_at IS NULL \
       AND i.status = 'enabled')";

/// The statement of [`authorize_any_binding`]: the credential and identity
/// predicates of [`AUTHORIZE_OPERATOR`], an enabled binding of any role,
/// and, for a tenant binding, an enabled tenant. `$1` is the
/// `public_identity`. The tenant is read by its key (the binding's foreign
/// key), so an instance binding (no tenant) needs no tenant row.
const AUTHORIZE_ANY_BINDING: &str = "SELECT EXISTS (SELECT FROM admin_credential c \
     JOIN admin_identity i ON i.id = c.admin_id \
     JOIN admin_role_binding b ON b.admin_id = i.id \
     WHERE c.public_identity = $1 \
       AND c.status = 'enabled' \
       AND c.revoked_at IS NULL \
       AND i.status = 'enabled' \
       AND b.status = 'enabled' \
       AND (b.tenant_id IS NULL OR EXISTS (SELECT FROM tenant t \
         WHERE t.id = b.tenant_id AND t.status = 'enabled')))";

/// The same lookup by the credential's ID (`$1`) and its operator's ID
/// (`$4`), for an operator known by its IDs rather than by a presented key:
/// the requester of an approval
/// ([`authorize_approval_locked`](super::authorize_approval_locked)).
const AUTHORIZE_CREDENTIAL: &str = authorize_statement!("c.id = $1 AND c.admin_id = $4");

/// The row locks of [`authorize_operator_locked`], in the `0005` lock order:
/// identity, credential, binding, each by its ID.
const LOCK_IDENTITY: &str = "SELECT FROM admin_identity WHERE id = $1 FOR SHARE";
const LOCK_CREDENTIAL: &str = "SELECT FROM admin_credential WHERE id = $1 FOR SHARE";
const LOCK_BINDING: &str = "SELECT FROM admin_role_binding WHERE id = $1 FOR SHARE";

/// The predicates of an active instance `security_admin`: those of
/// [`AUTHORIZE_OPERATOR`] for the role `security_admin` with no tenant,
/// whatever the credential's key.
macro_rules! active_security_admin {
    () => {
        "FROM admin_credential c \
         JOIN admin_identity i ON i.id = c.admin_id \
         JOIN admin_role_binding b ON b.admin_id = i.id \
         WHERE c.status = 'enabled' \
           AND c.revoked_at IS NULL \
           AND i.status = 'enabled' \
           AND b.status = 'enabled' \
           AND b.role = 'security_admin' \
           AND b.tenant_id IS NULL"
    };
}

/// [`lock_active_security_admin`]'s look: one active instance
/// `security_admin` whose credential's key algorithm is not among `$2`
/// (the policy's blocked keys), the credential `$1` first, then by ID
/// byte-wise.
const FIND_ACTIVE_SECURITY_ADMIN: &str = concat!(
    "SELECT i.id AS admin_id, c.id AS credential_id, b.id AS binding_id, b.role ",
    active_security_admin!(),
    " AND NOT (c.key_algorithm = ANY ($2::text[]))",
    " ORDER BY c.id = $1 DESC, i.id COLLATE \"C\", c.id COLLATE \"C\", b.id COLLATE \"C\" LIMIT 1"
);

/// [`lock_active_security_admin`]'s repeat on the three rows it locked:
/// `$1` the identity, `$2` the credential, `$3` the binding, `$4` the
/// blocked keys.
const IS_ACTIVE_SECURITY_ADMIN: &str = concat!(
    "SELECT EXISTS (SELECT ",
    active_security_admin!(),
    " AND NOT (c.key_algorithm = ANY ($4::text[]))",
    " AND i.id = $1 AND c.id = $2 AND b.id = $3)"
);

/// [`usable_security_admin_exists`]: whether any active instance
/// `security_admin` has a credential whose key algorithm is not among `$1`.
const USABLE_SECURITY_ADMIN_EXISTS: &str = concat!(
    "SELECT EXISTS (SELECT ",
    active_security_admin!(),
    " AND NOT (c.key_algorithm = ANY ($1::text[])))"
);

/// [`security_admin_lockout`]: whether bootstrap is closed and no active
/// instance `security_admin` has a credential whose key algorithm is not
/// among `$1`. One statement, so one snapshot.
const SECURITY_ADMIN_LOCKOUT: &str = concat!(
    "SELECT EXISTS (SELECT FROM recovery_state WHERE bootstrap_closed) \
     AND NOT EXISTS (SELECT ",
    active_security_admin!(),
    " AND NOT (c.key_algorithm = ANY ($1::text[])))"
);

/// [`disable_enabled_admin_identity`]: a status compare-and-set, `$1` the
/// ID, returning the row or `NULL`s and `found`, as [`compare_and_set!`]
/// does.
///
/// [`compare_and_set!`]: super::compare_and_set
const DISABLE_ENABLED_IDENTITY: &str = concat!(
    "WITH updated AS (UPDATE admin_identity SET status = 'disabled' \
     WHERE id = $1 AND status = 'enabled' RETURNING ",
    identity_columns!(),
    ") SELECT updated.*, EXISTS (SELECT FROM admin_identity WHERE id = $1) AS found \
     FROM (SELECT) AS one LEFT JOIN updated ON true"
);

/// [`revoke_unrevoked_admin_credential`]: a compare-and-set on `revoked_at`
/// being unset, `$1` the ID and `$2` the time, returning the row or `NULL`s
/// and `found`.
const REVOKE_UNREVOKED_CREDENTIAL: &str = concat!(
    "WITH updated AS (UPDATE admin_credential SET status = 'disabled', \
     revoked_at = timestamptz 'epoch' + $2::interval \
     WHERE id = $1 AND revoked_at IS NULL RETURNING ",
    credential_columns!(),
    ") SELECT updated.*, EXISTS (SELECT FROM admin_credential WHERE id = $1) AS found \
     FROM (SELECT) AS one LEFT JOIN updated ON true"
);

/// The start of the four writes that can add operator access (see the
/// module documentation, "Writes and a restoration"): the `recovery_state`
/// row `FOR SHARE`, no row before bootstrap.
macro_rules! share_recovery_state {
    () => {
        "WITH recovery AS MATERIALIZED (SELECT FROM recovery_state FOR SHARE) "
    };
}

/// The `FROM` of an insert after [`share_recovery_state!`]: one row, once
/// the lock is held, so the lock comes before the insert.
macro_rules! after_recovery_state {
    () => {
        "FROM (SELECT count(*) FROM recovery) AS locked"
    };
}

/// [`update_admin_role_binding`]: the registry's `compare_and_set!` whose `RETURNING`
/// takes the `recovery_state` lock, after the binding row is locked and
/// only when it is updated (the `0005` table order: binding, then the
/// recovery state).
const UPDATE_BINDING: &str = concat!(
    share_recovery_state!(),
    ", updated AS (UPDATE admin_role_binding SET status = $3, revision = revision + 1 \
     WHERE id = $1 AND revision = $2 RETURNING ",
    binding_columns!(),
    ", (SELECT count(*) FROM recovery) AS locked) \
     SELECT updated.*, EXISTS (SELECT FROM admin_role_binding WHERE id = $1) AS found \
     FROM (SELECT) AS one LEFT JOIN updated ON true"
);

/// The error of [`create_admin_identity`] for a reserved ID.
fn reserved(id: &str) -> Result<(), RegistryError> {
    if is_reserved_actor_id(id) {
        Err(RegistryError::ReservedActorId)
    } else {
        Ok(())
    }
}

/// Creates an operator identity with the caller's ID and `created_at`.
/// A reserved ID ([`is_reserved_actor_id`]) is
/// [`RegistryError::ReservedActorId`] and a time outside the `0007` range
/// [`RegistryError::Other`], both before any statement runs. Locks the
/// `recovery_state` row `FOR SHARE` before it inserts (see the module
/// documentation, "Writes and a restoration").
pub(crate) async fn create_admin_identity<'e>(
    executor: impl PgExecutor<'e>,
    new: &NewAdminIdentity,
) -> Result<AdminIdentity, RegistryError> {
    reserved(&new.id)?;
    let created_at = since_epoch(new.created_at)?;
    Ok(sqlx::query_as(concat!(
        share_recovery_state!(),
        "INSERT INTO admin_identity (id, status, created_at) \
         SELECT $1, $2, timestamptz 'epoch' + $3::interval ",
        after_recovery_state!(),
        " RETURNING ",
        identity_columns!()
    ))
    .bind(&new.id)
    .bind(new.status.as_str())
    .bind(created_at)
    .fetch_one(executor)
    .await?)
}

/// Reads an operator identity by ID.
pub async fn get_admin_identity<'e>(
    executor: impl PgExecutor<'e>,
    id: &str,
) -> Result<AdminIdentity, RegistryError> {
    sqlx::query_as(concat!(
        "SELECT ",
        identity_columns!(),
        " FROM admin_identity WHERE id = $1"
    ))
    .bind(id)
    .fetch_optional(executor)
    .await?
    .ok_or(RegistryError::NotFound)
}

/// Lists operator identities by ID, one [`Page`] (see the module
/// documentation, "Lists").
pub async fn list_admin_identities<'e>(
    executor: impl PgExecutor<'e>,
    page: Page<'_>,
) -> Result<Vec<AdminIdentity>, RegistryError> {
    Ok(sqlx::query_as(LIST_IDENTITIES)
        .bind(page.after_id())
        .bind(i64::from(page.limit()))
        .fetch_all(executor)
        .await?)
}

/// Disables an operator identity. Disabling a disabled identity changes
/// nothing and returns it. There is no function that enables it again (see
/// the module documentation, "One-way state"). Unauthorized and unaudited:
/// nothing in the crate calls it, and tests reach it through
/// `test_support`.
#[cfg_attr(
    not(feature = "test-support"),
    expect(dead_code, reason = "ungated: tests only, through test_support")
)]
pub(super) async fn disable_admin_identity<'e>(
    executor: impl PgExecutor<'e>,
    id: &str,
) -> Result<AdminIdentity, RegistryError> {
    sqlx::query_as(concat!(
        "UPDATE admin_identity SET status = 'disabled' WHERE id = $1 RETURNING ",
        identity_columns!()
    ))
    .bind(id)
    .fetch_optional(executor)
    .await?
    .ok_or(RegistryError::NotFound)
}

/// Disables the operator identity `id` only if it is `enabled`: the status
/// compare-and-set of the audited identity disable (see the module
/// documentation, "One-way state"). An identity already disabled is
/// [`RegistryError::StaleRevision`] and a missing one
/// [`RegistryError::NotFound`], both changing nothing.
pub(crate) async fn disable_enabled_admin_identity<'e>(
    executor: impl PgExecutor<'e>,
    id: &str,
) -> Result<AdminIdentity, RegistryError> {
    let row = sqlx::query(DISABLE_ENABLED_IDENTITY)
        .bind(id)
        .fetch_one(executor)
        .await?;
    updated(&row)
}

/// Registers a credential of an existing operator, unrevoked, for the key
/// whose DER `SubjectPublicKeyInfo` is `new.public_key_der`: derives its
/// `public_identity` and `key_algorithm` with
/// [`canonical_public_identity_with_algorithm`] and checks
/// `trust_anchor_ref` with [`is_valid_trust_anchor_ref`], both before any
/// statement (a refusal is [`RegistryError::Other`] wrapping an encode
/// error; see the module documentation, "The credential's identity and
/// trust anchor"), then inserts as [`insert_admin_credential`] does.
pub(crate) async fn create_admin_credential<'e>(
    executor: impl PgExecutor<'e>,
    new: &NewAdminCredentialKey,
) -> Result<AdminCredential, RegistryError> {
    let (public_identity, key_algorithm) = derive_public_identity(&new.public_key_der)?;
    check_trust_anchor_ref(&new.trust_anchor_ref)?;
    insert_admin_credential(
        executor,
        &NewAdminCredential {
            id: new.id.clone(),
            admin_id: new.admin_id.clone(),
            public_identity,
            trust_anchor_ref: new.trust_anchor_ref.clone(),
            status: new.status,
        },
        key_algorithm,
    )
    .await
}

/// Registers a credential of an existing operator, unrevoked, with
/// `new.public_identity` and `key_algorithm` as given: the floor of
/// [`create_admin_credential`], and the writer of a restoration's
/// replacement, whose identity the signed plan holds and whose algorithm
/// the challenge's operation row holds. Only the database checks the
/// values. A `public_identity` already registered, revoked or not, is
/// [`RegistryError::AlreadyExists`] with
/// `admin_credential_public_identity_key`. Locks the `recovery_state` row
/// `FOR SHARE` before it inserts (see the module documentation, "Writes and
/// a restoration").
///
/// `key_algorithm` is a parameter, not a member of [`NewAdminCredential`],
/// whose shape the workspace's tests build as a struct literal.
pub(super) async fn insert_admin_credential<'e>(
    executor: impl PgExecutor<'e>,
    new: &NewAdminCredential,
    key_algorithm: KeyAlgorithm,
) -> Result<AdminCredential, RegistryError> {
    Ok(sqlx::query_as(concat!(
        share_recovery_state!(),
        "INSERT INTO admin_credential \
         (id, admin_id, public_identity, trust_anchor_ref, status, key_algorithm) \
         SELECT $1, $2, $3, $4, $5, $6 ",
        after_recovery_state!(),
        " RETURNING ",
        credential_columns!()
    ))
    .bind(&new.id)
    .bind(&new.admin_id)
    .bind(&new.public_identity)
    .bind(&new.trust_anchor_ref)
    .bind(new.status.as_str())
    .bind(key_algorithm.as_str())
    .fetch_one(executor)
    .await?)
}

/// Reads a credential by ID.
pub async fn get_admin_credential<'e>(
    executor: impl PgExecutor<'e>,
    id: &str,
) -> Result<AdminCredential, RegistryError> {
    sqlx::query_as(concat!(
        "SELECT ",
        credential_columns!(),
        " FROM admin_credential WHERE id = $1"
    ))
    .bind(id)
    .fetch_optional(executor)
    .await?
    .ok_or(RegistryError::NotFound)
}

/// Lists the credentials of the operator `admin_id` by ID, one [`Page`],
/// revoked ones included, as [`AdminCredentialSummary`] rows: no
/// `public_identity` and no `trust_anchor_ref` (see the module
/// documentation, "Lists"). An unknown operator has an empty list.
pub async fn list_admin_credentials<'e>(
    executor: impl PgExecutor<'e>,
    admin_id: &str,
    page: Page<'_>,
) -> Result<Vec<AdminCredentialSummary>, RegistryError> {
    Ok(sqlx::query_as(LIST_CREDENTIALS)
        .bind(admin_id)
        .bind(page.after_id())
        .bind(i64::from(page.limit()))
        .fetch_all(executor)
        .await?)
}

/// Revokes a credential at `now`: sets `revoked_at` and `status =
/// 'disabled'` in one statement. A credential already revoked keeps its
/// first `revoked_at` and is returned unchanged (inferred). Revocation is
/// permanent, and the database guards keep it so (see the module
/// documentation, "One-way state"). A `now` outside the `0007` range is
/// [`RegistryError::Other`] before any statement runs. Unauthorized and
/// unaudited: nothing in the crate calls it, and tests reach it through
/// `test_support`.
#[cfg_attr(
    not(feature = "test-support"),
    expect(dead_code, reason = "ungated: tests only, through test_support")
)]
pub(super) async fn revoke_admin_credential<'e>(
    executor: impl PgExecutor<'e>,
    id: &str,
    now: SystemTime,
) -> Result<AdminCredential, RegistryError> {
    let now = since_epoch(now)?;
    sqlx::query_as(concat!(
        "UPDATE admin_credential SET status = 'disabled', \
         revoked_at = coalesce(revoked_at, timestamptz 'epoch' + $2::interval) \
         WHERE id = $1 RETURNING ",
        credential_columns!()
    ))
    .bind(id)
    .bind(now)
    .fetch_optional(executor)
    .await?
    .ok_or(RegistryError::NotFound)
}

/// Revokes the credential `id` at `now` only if it is unrevoked: sets
/// `revoked_at` and `status = 'disabled'` in one statement, the
/// compare-and-set of the audited revocation (see the module documentation,
/// "One-way state"). A credential already revoked is
/// [`RegistryError::StaleRevision`] and keeps its first `revoked_at`; a
/// missing one is [`RegistryError::NotFound`]. A `now` outside the `0007`
/// range is [`RegistryError::Other`] before any statement runs.
pub(crate) async fn revoke_unrevoked_admin_credential<'e>(
    executor: impl PgExecutor<'e>,
    id: &str,
    now: SystemTime,
) -> Result<AdminCredential, RegistryError> {
    let now = since_epoch(now)?;
    let row = sqlx::query(REVOKE_UNREVOKED_CREDENTIAL)
        .bind(id)
        .bind(now)
        .fetch_one(executor)
        .await?;
    updated(&row)
}

/// Creates a role binding at revision 1. `tenant_id` must be `None` for
/// `security_admin` and set for the three tenant roles
/// (`admin_role_binding_scope_check`); a second binding of the same
/// operator, role and scope, disabled or not, is
/// [`RegistryError::AlreadyExists`] with
/// `admin_role_binding_admin_id_role_tenant_id_key`. Locks the
/// `recovery_state` row `FOR SHARE` before it inserts (see the module
/// documentation, "Writes and a restoration").
pub(crate) async fn create_admin_role_binding<'e>(
    executor: impl PgExecutor<'e>,
    new: &NewAdminRoleBinding,
) -> Result<AdminRoleBinding, RegistryError> {
    Ok(sqlx::query_as(concat!(
        share_recovery_state!(),
        "INSERT INTO admin_role_binding (id, admin_id, role, tenant_id, status) \
         SELECT $1, $2, $3, $4, $5 ",
        after_recovery_state!(),
        " RETURNING ",
        binding_columns!()
    ))
    .bind(&new.id)
    .bind(&new.admin_id)
    .bind(new.role.as_str())
    .bind(new.tenant_id.as_deref())
    .bind(new.status.as_str())
    .fetch_one(executor)
    .await?)
}

/// Reads a role binding by ID.
pub async fn get_admin_role_binding<'e>(
    executor: impl PgExecutor<'e>,
    id: &str,
) -> Result<AdminRoleBinding, RegistryError> {
    sqlx::query_as(concat!(
        "SELECT ",
        binding_columns!(),
        " FROM admin_role_binding WHERE id = $1"
    ))
    .bind(id)
    .fetch_optional(executor)
    .await?
    .ok_or(RegistryError::NotFound)
}

/// Lists the role bindings of every operator by ID, one [`Page`],
/// disabled ones included: each one's operator, role, scope, status and
/// revision (see the module documentation, "Lists").
pub async fn list_admin_role_bindings<'e>(
    executor: impl PgExecutor<'e>,
    page: Page<'_>,
) -> Result<Vec<AdminRoleBinding>, RegistryError> {
    Ok(sqlx::query_as(LIST_BINDINGS)
        .bind(page.after_id())
        .bind(i64::from(page.limit()))
        .fetch_all(executor)
        .await?)
}

/// Replaces the status of the role binding `id` at `expected_revision` and
/// advances its revision by one. Its operator, role and tenant keep their
/// values. Re-enabling a disabled binding is a plain status change here;
/// whether it needs an approval belongs to the service layer
/// ([`crate::admin::operator`] gates it). Locks the `recovery_state` row
/// `FOR SHARE` after the binding row, when it updates one (see the module
/// documentation, "Writes and a restoration").
pub(crate) async fn update_admin_role_binding<'e>(
    executor: impl PgExecutor<'e>,
    id: &str,
    expected_revision: i64,
    changes: &AdminRoleBindingChanges,
) -> Result<AdminRoleBinding, RegistryError> {
    let row = sqlx::query(UPDATE_BINDING)
        .bind(id)
        .bind(expected_revision)
        .bind(changes.status.as_str())
        .fetch_one(executor)
        .await?;
    updated(&row)
}

/// The operator that `request` authorizes, or `None`: in one statement,
/// the enabled, unrevoked credential with exactly `request.public_identity`,
/// its enabled identity, and that identity's enabled binding of exactly
/// `request.role` in exactly `request.scope` (see the module
/// documentation, "Authorization lookup"). Every miss is the same
/// `Ok(None)`; a store failure is an `Err`, also a deny. Reads no clock,
/// writes nothing and takes no row locks: the answer is a point in time. A
/// decision that must hold until the caller's write commits uses
/// [`authorize_operator_locked`].
pub async fn authorize_operator<'e>(
    executor: impl PgExecutor<'e>,
    request: &OperatorRequest<'_>,
) -> Result<Option<AuthorizedOperator>, RegistryError> {
    let tenant_id = match request.scope {
        OperatorScope::Instance => None,
        OperatorScope::Tenant(tenant_id) => Some(tenant_id),
    };
    Ok(sqlx::query_as(AUTHORIZE_OPERATOR)
        .bind(request.public_identity)
        .bind(request.role.as_str())
        .bind(tenant_id)
        .fetch_optional(executor)
        .await?)
}

/// Whether `public_identity` names a usable credential: the enabled,
/// unrevoked credential with exactly that `public_identity`, of an enabled
/// identity, whatever its bindings (see the module documentation,
/// "Authentication lookup"). Every miss is the same `Ok(false)`. Reads no
/// clock, writes nothing and takes no row locks: the answer is a point in
/// time.
pub async fn authenticate_operator<'e>(
    executor: impl PgExecutor<'e>,
    public_identity: &str,
) -> Result<bool, RegistryError> {
    Ok(sqlx::query_scalar(AUTHENTICATE_OPERATOR)
        .bind(public_identity)
        .fetch_one(executor)
        .await?)
}

/// Whether `public_identity` names a usable credential (as
/// [`authenticate_operator`]) whose operator holds an enabled binding of
/// any role, an instance one or one on an enabled tenant (see the module
/// documentation, "Any-binding lookup"): the role check of the
/// instance-identity read alone (public-api OQ-API-16). Every miss is the
/// same `Ok(false)`. Reads no clock, writes nothing and takes no row locks:
/// the answer is a point in time.
pub(crate) async fn authorize_any_binding<'e>(
    executor: impl PgExecutor<'e>,
    public_identity: &str,
) -> Result<bool, RegistryError> {
    Ok(sqlx::query_scalar(AUTHORIZE_ANY_BINDING)
        .bind(public_identity)
        .fetch_one(executor)
        .await?)
}

/// [`authorize_operator`] for the credential `credential_id` of the operator
/// `admin_id`, by their IDs instead of a presented `public_identity`: the
/// same statuses, role and scope, every miss the same `Ok(None)`, no lock
/// and no clock. For
/// [`authorize_approval_locked`](super::authorize_approval_locked), which
/// checks the requester of an operation by the IDs its plan holds.
pub(super) async fn authorize_credential<'e>(
    executor: impl PgExecutor<'e>,
    admin_id: &str,
    credential_id: &str,
    scope: OperatorScope<'_>,
    role: AdminRole,
) -> Result<Option<AuthorizedOperator>, RegistryError> {
    let tenant_id = match scope {
        OperatorScope::Instance => None,
        OperatorScope::Tenant(tenant_id) => Some(tenant_id),
    };
    Ok(sqlx::query_as(AUTHORIZE_CREDENTIAL)
        .bind(credential_id)
        .bind(role.as_str())
        .bind(tenant_id)
        .bind(admin_id)
        .fetch_optional(executor)
        .await?)
}

/// [`authorize_operator`] whose decision holds until `transaction` ends: on
/// a hit, locks the identity, credential and binding rows `FOR SHARE` by ID,
/// in that order, repeats the lookup and returns the hit only if the repeat
/// gives the same one; otherwise `None` (see the module documentation,
/// "Locked lookup"). A miss of the first lookup locks nothing; a `None`
/// from the repeat keeps the locks until the transaction ends. Locks taken
/// in a savepoint are released if that savepoint is rolled back. Reads no
/// clock and writes nothing.
pub async fn authorize_operator_locked(
    transaction: &mut Transaction<'_, Postgres>,
    request: &OperatorRequest<'_>,
) -> Result<Option<AuthorizedOperator>, RegistryError> {
    let Some(first) = authorize_operator(&mut **transaction, request).await? else {
        return Ok(None);
    };
    for (lock, id) in [
        (LOCK_IDENTITY, &first.admin_id),
        (LOCK_CREDENTIAL, &first.credential_id),
        (LOCK_BINDING, &first.binding_id),
    ] {
        sqlx::query(lock)
            .bind(id)
            .execute(&mut **transaction)
            .await?;
    }
    let second = authorize_operator(&mut **transaction, request).await?;
    Ok(second.filter(|second| *second == first))
}

/// Whether an active instance `security_admin` is left: an enabled identity
/// with an enabled, unrevoked credential and an enabled `security_admin`
/// binding with no tenant, as [`authorize_operator`] would find for an
/// instance `security_admin` request on that credential. On a hit, locks
/// that identity, credential and binding `FOR SHARE` by ID, in that order,
/// and checks them again; if they changed meanwhile, looks again, with what
/// that change committed (see the module documentation, "Active instance
/// `security_admin`"). The credential `preferred_credential_id` (the
/// requester's) is looked at first. A credential whose key algorithm is in
/// `blocked` (the names of the signature algorithm policy's `blocked`
/// keys, which are the stored `key_algorithm` values) does not count: its
/// operator cannot sign in (`docs/proposals/signature-algorithm-policy.md`,
/// slice 4). `false` when none is left; the locks of a hit hold until the
/// transaction ends.
pub(crate) async fn lock_active_security_admin(
    transaction: &mut Transaction<'_, Postgres>,
    preferred_credential_id: &str,
    blocked: &[&'static str],
) -> Result<bool, RegistryError> {
    loop {
        let found: Option<AuthorizedOperator> = sqlx::query_as(FIND_ACTIVE_SECURITY_ADMIN)
            .bind(preferred_credential_id)
            .bind(blocked)
            .fetch_optional(&mut **transaction)
            .await?;
        let Some(found) = found else {
            return Ok(false);
        };
        for (lock, id) in [
            (LOCK_IDENTITY, &found.admin_id),
            (LOCK_CREDENTIAL, &found.credential_id),
            (LOCK_BINDING, &found.binding_id),
        ] {
            sqlx::query(lock)
                .bind(id)
                .execute(&mut **transaction)
                .await?;
        }
        let active: bool = sqlx::query_scalar(IS_ACTIVE_SECURITY_ADMIN)
            .bind(&found.admin_id)
            .bind(&found.credential_id)
            .bind(&found.binding_id)
            .bind(blocked)
            .fetch_one(&mut **transaction)
            .await?;
        if active {
            return Ok(true);
        }
    }
}

/// Whether an active instance `security_admin` whose credential's key
/// algorithm is not in `blocked` exists, as [`lock_active_security_admin`]
/// would count it, without a lock: a point in time, which the narrowing
/// writes read before their write to tell whether they could remove the
/// last one.
pub(crate) async fn usable_security_admin_exists(
    executor: impl PgExecutor<'_>,
    blocked: &[&'static str],
) -> Result<bool, RegistryError> {
    Ok(sqlx::query_scalar(USABLE_SECURITY_ADMIN_EXISTS)
        .bind(blocked)
        .fetch_one(executor)
        .await?)
}

/// Whether the instance is locked out of its admin API by the blocked keys
/// `blocked`: bootstrap is closed and no active instance `security_admin`
/// has a credential whose key algorithm is not in `blocked`, counted as
/// [`lock_active_security_admin`] counts (so not when bootstrap is still
/// open, which needs no `security_admin`). The start's check after the
/// policy mirror commits (signature-algorithm-policy, slice 4); it feeds a
/// log line only.
///
/// Bounded, cancel-safe and read only as
/// [`count_keyset_versions_by_policy_key`](super::count_keyset_versions_by_policy_key):
/// one connection of `pool`, a `READ ONLY` transaction with `lock_timeout`
/// and `statement_timeout` at `bound`, a connection dropped mid-statement
/// closed rather than returned. Takes no lock and writes nothing.
///
/// # Errors
///
/// [`RegistryError`] of the read, a timeout among them.
pub async fn security_admin_lockout(
    pool: &PgPool,
    bound: Duration,
    blocked: &[&'static str],
) -> Result<bool, RegistryError> {
    let mut guard = CloseUnlessKept::acquire(pool).await?;
    let mut transaction = guard.connection().begin_with(COUNT_BEGIN).await?;
    sqlx::query(SET_TIMEOUTS)
        .bind(format!("{}ms", bound.as_millis().max(1)))
        .execute(&mut *transaction)
        .await?;
    let locked_out: bool = sqlx::query_scalar(SECURITY_ADMIN_LOCKOUT)
        .bind(blocked)
        .fetch_one(&mut *transaction)
        .await?;
    transaction.commit().await?;
    guard.keep();
    Ok(locked_out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_reserved_actor_ids_are_exact_and_byte_wise() {
        assert_eq!(DEPLOYMENT_OPERATOR_ACTOR, "deployment_operator");
        assert_eq!(RECOVERY_KEY_ACTOR_PREFIX, "recovery_key:");
        assert_eq!(recovery_key_actor(1), "recovery_key:1");
        assert_eq!(
            recovery_key_actor(i64::MAX),
            "recovery_key:9223372036854775807"
        );
        for id in [
            "deployment_operator",
            "recovery_key:",
            "recovery_key:1",
            "recovery_key:anything",
            &recovery_key_actor(42),
        ] {
            assert!(is_reserved_actor_id(id), "{id}");
            assert!(matches!(reserved(id), Err(RegistryError::ReservedActorId)));
        }
        for id in [
            "",
            "adm_1",
            "deployment_operator ",
            " deployment_operator",
            "deployment_operator2",
            "Deployment_Operator",
            "deployment_operato",
            "recovery_key",
            "Recovery_key:1",
            "recovery-key:1",
            "x_recovery_key:1",
            "adm_deployment_operator",
        ] {
            assert!(!is_reserved_actor_id(id), "{id}");
            assert!(reserved(id).is_ok(), "{id}");
        }
    }

    #[test]
    fn roles_round_trip_and_reject_other_values() {
        for role in [
            AdminRole::SecurityAdmin,
            AdminRole::TrustAdmin,
            AdminRole::ClientAdmin,
            AdminRole::ProviderAdmin,
            AdminRole::Auditor,
        ] {
            assert_eq!(role.as_str().parse::<AdminRole>(), Ok(role));
            assert_eq!(role.to_string(), role.as_str());
        }
        for other in [
            "",
            "admin",
            "Auditor",
            "security_admin ",
            "instance_auditor",
        ] {
            assert!(other.parse::<AdminRole>().is_err(), "{other}");
        }
    }

    /// The `0005` format of a trust anchor reference: bounded, no space and
    /// no `Cc` control, other Unicode spaces allowed; a refusal is the fixed
    /// encode error.
    #[test]
    fn a_trust_anchor_ref_is_bounded_and_has_no_space_or_control() {
        for good in [
            "a",
            "deployment/operator-ca",
            "caf\u{e9}",
            "a\u{a0}b",
            "a\u{2028}b",
            "a\u{3000}b",
            "a\u{1680}b",
            &"k".repeat(2048),
            &"\u{e9}".repeat(1024),
        ] {
            assert!(is_valid_trust_anchor_ref(good), "{good}");
            assert!(check_trust_anchor_ref(good).is_ok(), "{good}");
        }
        for bad in [
            "",
            " a",
            "a b",
            "a\tb",
            "a\nb",
            "a\u{7f}",
            "a\0",
            "a\u{b}",
            "a\u{1f}",
            "a\u{80}",
            "a\u{85}",
            "a\u{9f}",
            &"k".repeat(2049),
            &"\u{e9}".repeat(1025),
        ] {
            assert!(!is_valid_trust_anchor_ref(bad), "{bad:?}");
            match check_trust_anchor_ref(bad) {
                Err(RegistryError::Other(sqlx::Error::Encode(err))) => {
                    assert_eq!(err.to_string(), TRUST_ANCHOR_REF_REFUSED);
                }
                other => panic!("{bad:?}: {other:?}"),
            }
        }
        assert_eq!(MAX_TRUST_ANCHOR_REF, 2048);
    }

    /// The identity is derived from exactly the bytes given, and a key the
    /// derivation refuses is the encode error wrapping its
    /// [`IdentityError`].
    #[test]
    fn the_public_identity_is_derived_from_the_der_key() {
        let mut spki = vec![
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
        ];
        spki.extend([0x11; 32]);
        assert_eq!(
            derive_public_identity(&spki).unwrap(),
            (
                crate::identity::canonical_public_identity(&spki).unwrap(),
                KeyAlgorithm::Ed25519
            )
        );
        for (bad, expected) in [
            (&[][..], IdentityError::Empty),
            (&spki[..spki.len() - 1], IdentityError::Truncated),
            (&[0x04, 0x00][..], IdentityError::NotSpki),
        ] {
            match derive_public_identity(bad) {
                Err(RegistryError::Other(sqlx::Error::Encode(err))) => {
                    assert_eq!(err.downcast_ref::<IdentityError>(), Some(&expected));
                }
                other => panic!("{bad:?}: {other:?}"),
            }
        }
    }

    /// The lists read no `public_identity` and no `trust_anchor_ref`, and
    /// page by ID byte-wise after the cursor.
    #[test]
    fn the_lists_page_by_id_and_leave_the_key_out() {
        for (sql, table) in [
            (LIST_IDENTITIES, "admin_identity"),
            (LIST_CREDENTIALS, "admin_credential"),
            (LIST_BINDINGS, "admin_role_binding"),
        ] {
            assert!(sql.contains(&format!(" FROM {table} ")), "{sql}");
            assert!(sql.contains("id > $"), "{sql}");
            assert!(sql.contains("ORDER BY id COLLATE \"C\" LIMIT $"), "{sql}");
            for absent in ["public_identity", "trust_anchor_ref", ";", "now()"] {
                assert!(!sql.contains(absent), "{absent}: {sql}");
            }
        }
        assert!(LIST_CREDENTIALS.contains("WHERE admin_id = $1 AND ($2::text IS NULL OR id > $2"));
    }

    #[test]
    fn the_locks_are_for_share_by_id() {
        for (lock, table) in [
            (LOCK_IDENTITY, "admin_identity"),
            (LOCK_CREDENTIAL, "admin_credential"),
            (LOCK_BINDING, "admin_role_binding"),
        ] {
            assert_eq!(lock, format!("SELECT FROM {table} WHERE id = $1 FOR SHARE"));
        }
    }

    /// The lookup by IDs is the lookup by key with only the credential
    /// predicate replaced.
    #[test]
    fn the_lookup_by_ids_differs_only_in_the_credential_predicate() {
        assert_eq!(
            AUTHORIZE_CREDENTIAL,
            AUTHORIZE_OPERATOR.replace(
                "WHERE c.public_identity = $1 AND",
                "WHERE c.id = $1 AND c.admin_id = $4 AND"
            )
        );
        assert_eq!(AUTHORIZE_CREDENTIAL.matches("c.public_identity").count(), 0);
    }

    #[test]
    fn the_statement_checks_every_status_role_and_scope() {
        for predicate in [
            "JOIN admin_identity i ON i.id = c.admin_id",
            "JOIN admin_role_binding b ON b.admin_id = i.id",
            "c.public_identity = $1",
            "c.status = 'enabled'",
            "c.revoked_at IS NULL",
            "i.status = 'enabled'",
            "b.status = 'enabled'",
            "b.role = $2",
            "(($3::text IS NULL AND b.tenant_id IS NULL) OR b.tenant_id = $3::text)",
        ] {
            assert_eq!(
                AUTHORIZE_OPERATOR.matches(predicate).count(),
                1,
                "{predicate}"
            );
        }
        // One statement, no ordering, no clock.
        for absent in [
            ";",
            "ORDER BY",
            "now()",
            "current_timestamp",
            "LIKE",
            "lower(",
        ] {
            assert!(!AUTHORIZE_OPERATOR.contains(absent), "{absent}");
        }
    }

    /// The any-binding statement holds every predicate of the lookup's
    /// credential, identity and binding, each once, and the enabled-tenant
    /// clause of a tenant binding, and no role or scope predicate: any role
    /// counts, an instance binding needs no tenant row, a binding on a
    /// tenant that is not `enabled` does not count (public-api OQ-API-16).
    #[test]
    fn the_any_binding_statement_checks_every_status_and_the_tenant() {
        for predicate in [
            "SELECT EXISTS (SELECT FROM admin_credential c ",
            "JOIN admin_identity i ON i.id = c.admin_id",
            "JOIN admin_role_binding b ON b.admin_id = i.id",
            "c.public_identity = $1",
            "c.status = 'enabled'",
            "c.revoked_at IS NULL",
            "i.status = 'enabled'",
            "b.status = 'enabled'",
            "(b.tenant_id IS NULL OR EXISTS (SELECT FROM tenant t \
             WHERE t.id = b.tenant_id AND t.status = 'enabled'))",
        ] {
            assert_eq!(
                AUTHORIZE_ANY_BINDING.matches(predicate).count(),
                1,
                "{predicate}"
            );
        }
        // Every predicate is a conjunct of the one `WHERE`: no `OR` but the
        // tenant clause's, and no other parameter.
        assert_eq!(AUTHORIZE_ANY_BINDING.matches(" OR ").count(), 1);
        assert_eq!(AUTHORIZE_ANY_BINDING.matches('$').count(), 1);
        // One statement, no role or scope, no ordering, no clock.
        for absent in [
            ";",
            "b.role",
            "$2",
            "ORDER BY",
            "now()",
            "current_timestamp",
            "LIKE",
            "lower(",
            "NOT ",
        ] {
            assert!(!AUTHORIZE_ANY_BINDING.contains(absent), "{absent}");
        }
    }

    /// An active instance `security_admin` is what the authorization
    /// statement accepts for the role `security_admin` and the instance
    /// scope, whatever the key: the same joins and predicates, with only the
    /// key dropped and the role and scope fixed.
    #[test]
    fn the_active_security_admin_is_what_the_lookup_accepts() {
        let words = |sql: &str| sql.split_whitespace().collect::<Vec<_>>().join(" ");
        let expected = AUTHORIZE_OPERATOR
            .replace("WHERE c.public_identity = $1 AND", "WHERE")
            .replace("b.role = $2", "b.role = 'security_admin'")
            .replace(
                "(($3::text IS NULL AND b.tenant_id IS NULL) OR b.tenant_id = $3::text)",
                "b.tenant_id IS NULL",
            );
        let select = "SELECT i.id AS admin_id, c.id AS credential_id, b.id AS binding_id, b.role ";
        let active = format!("{select}{}", active_security_admin!());
        assert_eq!(words(&active), words(&expected));
        // Usable: the active ones whose credential's key is not blocked.
        assert_eq!(
            words(FIND_ACTIVE_SECURITY_ADMIN),
            words(&format!(
                "{active} AND NOT (c.key_algorithm = ANY ($2::text[])) \
                 ORDER BY c.id = $1 DESC, i.id COLLATE \"C\", c.id COLLATE \"C\", \
                 b.id COLLATE \"C\" LIMIT 1"
            ))
        );
        assert_eq!(
            words(IS_ACTIVE_SECURITY_ADMIN),
            words(&format!(
                "SELECT EXISTS (SELECT {} AND NOT (c.key_algorithm = ANY ($4::text[])) \
                 AND i.id = $1 AND c.id = $2 AND b.id = $3)",
                active_security_admin!()
            ))
        );
        assert_eq!(
            words(USABLE_SECURITY_ADMIN_EXISTS),
            words(&format!(
                "SELECT EXISTS (SELECT {} AND NOT (c.key_algorithm = ANY ($1::text[])))",
                active_security_admin!()
            ))
        );
        // The start's lockout: bootstrap closed and none of them usable.
        assert_eq!(
            words(SECURITY_ADMIN_LOCKOUT),
            words(&format!(
                "SELECT EXISTS (SELECT FROM recovery_state WHERE bootstrap_closed) \
                 AND NOT EXISTS (SELECT {} AND NOT (c.key_algorithm = ANY ($1::text[])))",
                active_security_admin!()
            ))
        );
    }

    /// The status compare-and-sets change a row only from its one earlier
    /// state, by ID, and take the time from the caller.
    #[test]
    fn the_status_compare_and_sets_match_only_the_earlier_state() {
        for (sql, table, predicate) in [
            (
                DISABLE_ENABLED_IDENTITY,
                "admin_identity",
                "WHERE id = $1 AND status = 'enabled' RETURNING",
            ),
            (
                REVOKE_UNREVOKED_CREDENTIAL,
                "admin_credential",
                "WHERE id = $1 AND revoked_at IS NULL RETURNING",
            ),
        ] {
            assert!(sql.starts_with(&format!("WITH updated AS (UPDATE {table} SET ")));
            assert_eq!(sql.matches(predicate).count(), 1, "{sql}");
            assert!(sql.contains(&format!(
                "EXISTS (SELECT FROM {table} WHERE id = $1) AS found"
            )));
            for absent in [";", "now()", "current_timestamp"] {
                assert!(!sql.contains(absent), "{absent}: {sql}");
            }
        }
        assert!(
            REVOKE_UNREVOKED_CREDENTIAL.contains(
                "SET status = 'disabled', revoked_at = timestamptz 'epoch' + $2::interval"
            )
        );
    }

    /// The credential lookup has the credential and identity predicates of
    /// the authorization statement, and nothing of a binding.
    #[test]
    fn the_credential_lookup_checks_the_credential_and_its_identity() {
        for predicate in [
            "JOIN admin_identity i ON i.id = c.admin_id",
            "c.public_identity = $1",
            "c.status = 'enabled'",
            "c.revoked_at IS NULL",
            "i.status = 'enabled'",
        ] {
            assert_eq!(
                AUTHENTICATE_OPERATOR.matches(predicate).count(),
                1,
                "{predicate}"
            );
            assert_eq!(AUTHORIZE_OPERATOR.matches(predicate).count(), 1);
        }
        for absent in [
            "admin_role_binding",
            "b.",
            "$2",
            ";",
            "now()",
            "LIKE",
            "lower(",
        ] {
            assert!(!AUTHENTICATE_OPERATOR.contains(absent), "{absent}");
        }
    }
}
