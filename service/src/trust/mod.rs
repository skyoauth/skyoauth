//! Service-layer rules of trust keysets and trust sources that the
//! registry does not hold.
//!
//! - **Trust keyset versions** (T11.3, T11.9): [`submit_create_version`]
//!   and [`submit_enable_version`] are the audited write path of a keyset
//!   version create and enable, through the second-approver gate
//!   ([`crate::operation`]): applied at once, or a pending operation for a
//!   second approver. [`disable_version`] is the audited disable, never
//!   gated (a disable is not widening). Each authorizes the operator and,
//!   when the write is applied, checks the overlap of the keyset's enabled
//!   versions where a version becomes enabled, writes the row and appends
//!   its audit event, in the caller's transaction, after
//!   [`validate_upload`] has validated the upload outside it. See the
//!   [`keyset`] module for the rules, the lock order and what is not done
//!   here.
//! - **Trust keysets** (T11.9): [`submit_create_keyset`] and
//!   [`submit_update_keyset`] are the audited write path of a keyset
//!   itself, the parent of its versions, through the second-approver gate:
//!   a create and a re-enable (a disabled keyset made enabled) applied at
//!   once or pending, every other update (a rename, a disable, an unchanged
//!   write) applied at once as not widening. Each authorizes the tenant's
//!   `trust_admin`, checks the expected revision of an update and, when the
//!   write is applied, writes the row with the registry's crate-private
//!   keyset writers and appends its audit event, in the caller's
//!   transaction. See the [`keyset_parent`] module for the rules and the
//!   lock order.
//! - **Trust sources** (T11.2; identity-registry IR-152):
//!   [`submit_create_source`] and [`submit_update_source`] are the audited
//!   write path of a trust source, through the second-approver gate: a
//!   create and a widening update applied at once or pending, a
//!   disable-only update applied at once as not widening;
//!   [`submit_disable_source`] is the `PATCH`'s short disable, a
//!   status-only update that sets `status` `disabled` and decides on no
//!   other member, disable-only by construction, and always applies (its
//!   answer renders the stored `proof_bounds`, or `null` for bounds it
//!   cannot render: [`DisabledSource`]; the admin API's trust source reads
//!   answer each source they read the same way). Each
//!   authorizes
//!   the operator, checks the source's egress destinations against the
//!   egress allowlist and the algorithm names it adds against the known
//!   set and, when the write is applied, writes the row and
//!   appends its audit event, in the caller's transaction. See the
//!   [`source`] module for the rules, the lock order and what is not done
//!   here.
//!
//! The ungated writes (`create_version`, `enable_version`, `create_source`,
//! `update_source`) apply a create, an enable or an update, a widening one
//! or not, at once on one operator's authority, without the gate. They are
//! visible only within this module (`pub(super)`; second-approver
//! proposal, PR 7), so no other module of the crate, an endpoint included,
//! can call them. This package's integration tests reach them through a
//! `#[doc(hidden)]` module compiled only with the `test-support` feature,
//! which a normal build leaves off.
//!
//! Its gated writes are called by the admin router's keyset version routes
//! (S4-3) and trust source routes (S4-2; see [`crate::admin_http`]), which
//! the server serves only when its admin listener is configured; nothing
//! wires the module at startup (provisional lead pick, 2026-11-22). The
//! keyset writes of [`keyset_parent`] are called by the admin router's
//! keyset routes (`/admin/v1/tenants/{tenant}/keysets` and
//! `.../keysets/{keyset}`), which the operator's `remote keysets create`
//! and `update` send; the approval of their
//! pending operations ([`crate::operation`]) and the admin API's approve
//! route, which renders the keyset it wrote, are their only other path.

pub mod keyset;
pub mod keyset_parent;
pub mod source;
// The ungated writes for this package's integration tests (see the module
// docs). Absent from a normal build; `service/tests/ungated_writes_private.rs`
// checks that such a build exposes none of them.
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub mod test_support;
pub(crate) mod write;

pub use keyset::{
    IN_TRANSACTION_WAIT, IN_TRANSACTION_WORKERS, KeysetAudit, KeysetWriteError,
    MAX_ENABLED_VERSIONS_PER_KEYSET, NewKeysetVersion, VALIDATION_WORKERS, disable_version,
    submit_create_version, submit_create_version_with_flagged_event, submit_enable_version,
    submit_enable_version_with_flagged_event, validate_upload,
};
pub use keyset_parent::{submit_create_keyset, submit_update_keyset};
pub use source::{
    ALGORITHMS, AlgorithmNameReason, DISCOVERY_URL, DisabledSource, SourceAudit, SourceWriteError,
    TOKEN_REVIEW_ENDPOINT, submit_create_source, submit_create_source_with_flagged_event,
    submit_disable_source, submit_update_source, submit_update_source_with_flagged_event,
};
// Crate-private: the admin API's trust source reads answer each source as
// the short disable does, and the registry's rendered workload reads render
// their free-form member by the same rule.
pub(crate) use source::{rendered_json, rendered_source};
