//! The plan of the two egress kinds (`docs/proposals/egress-gated-operation-kinds.md`,
//! section 3): what a pending `egress_allowlist_entry_create` or
//! `egress_allowlist_entry_enable` stores, written by
//! [`crate::admin::egress`]'s gated writes from typed input and read back by
//! the approve. The plan holds exactly its members, with their JSON types; a
//! stored plan of any other shape is [`super::ApprovalError::PlanIntegrity`]
//! at the approve.
//!
//! A create's entry ID is generated at the request and stored here (as an
//! operator kind stores the IDs of the rows it creates), so the approve
//! applies exactly what was requested and the approver reads the ID the
//! entry will have. An enable's members are the stored entry's, read at the
//! request, so the approver sees which destination becomes reachable. No
//! member holds a secret: a destination is already served to every
//! tenant's `trust_admin` and `auditor` by the tenant view (IR-152). Every
//! member is bounded: an ID by the `0005` ID bound (255 bytes), the
//! destination by [`MAX_DESTINATION_BYTES`], `purpose` and `status` by
//! their names; a stored plan past a bound is refused as another shape is.
//! Whether the destination passes the destination rule is the approve's
//! check, the direct write's, so a refusal is the same typed error.

use serde_json::Value;

use super::PLAN_REQUESTER_CREDENTIAL_ID;
use crate::admin::egress::{EgressEntryCreate, MAX_DESTINATION_BYTES};
use crate::persistence::registry::{EgressPurpose, JsonObject, Status};

const ENTRY_ID: &str = "entry_id";
const PURPOSE: &str = "purpose";
const EXACT_DESTINATION: &str = "exact_destination";
const STATUS: &str = "status";

/// The `0005` bound of an ID column (`…_id_octet_length_check`).
const MAX_ID_BYTES: usize = 255;

/// A bounded, non-empty ID member.
fn id(plan: &JsonObject, name: &str) -> Option<String> {
    let value = plan.get(name)?.as_str()?;
    (!value.is_empty() && value.len() <= MAX_ID_BYTES).then(|| value.into())
}

/// The plan of an `egress_allowlist_entry_create` or
/// `egress_allowlist_entry_enable`: five members, the entry's ID, its
/// `purpose`, `exact_destination` and `status`. A create's are the new
/// entry's (its requested status, enabled or disabled); an enable's are the
/// stored entry's, read at the request (the `0002` immutability trigger keeps
/// the first two fixed and the operation's `expected_revision` pins the
/// status), so the approver can tell a re-enable from an enable of an
/// enabled entry. The status an enable writes is always `enabled`, which its
/// kind says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EgressEntryPlan {
    pub(crate) requester_credential_id: String,
    pub(crate) entry_id: String,
    pub(crate) entry: EgressEntryCreate,
}

impl EgressEntryPlan {
    pub(crate) fn to_plan(&self) -> JsonObject {
        JsonObject::from_iter([
            (
                PLAN_REQUESTER_CREDENTIAL_ID.into(),
                Value::String(self.requester_credential_id.clone()),
            ),
            (ENTRY_ID.into(), Value::String(self.entry_id.clone())),
            (
                PURPOSE.into(),
                Value::String(self.entry.purpose.as_str().into()),
            ),
            (
                EXACT_DESTINATION.into(),
                Value::String(self.entry.exact_destination.clone()),
            ),
            (
                STATUS.into(),
                Value::String(self.entry.status.as_str().into()),
            ),
        ])
    }

    /// The plan of a stored egress create or enable, or `None` when it is
    /// not exactly the five members with their types and bounds, `purpose`
    /// and `status` stored names.
    pub(crate) fn from_plan(plan: &JsonObject) -> Option<Self> {
        if plan.len() != 5 {
            return None;
        }
        let exact_destination = plan.get(EXACT_DESTINATION)?.as_str()?;
        if exact_destination.len() > MAX_DESTINATION_BYTES {
            return None;
        }
        Some(Self {
            requester_credential_id: id(plan, PLAN_REQUESTER_CREDENTIAL_ID)?,
            entry_id: id(plan, ENTRY_ID)?,
            entry: EgressEntryCreate {
                purpose: plan.get(PURPOSE)?.as_str()?.parse::<EgressPurpose>().ok()?,
                exact_destination: exact_destination.into(),
                status: plan.get(STATUS)?.as_str()?.parse::<Status>().ok()?,
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn plan() -> EgressEntryPlan {
        EgressEntryPlan {
            requester_credential_id: "crd_1".into(),
            entry_id: "egr_1".into(),
            entry: EgressEntryCreate {
                purpose: EgressPurpose::Jwks,
                exact_destination: "https://idp.example/jwks".into(),
                status: Status::Disabled,
            },
        }
    }

    /// Replaces or adds one member of `plan`.
    fn changed(plan: &JsonObject, name: &str, value: Value) -> JsonObject {
        let mut plan = plan.clone();
        plan.insert(name.into(), value);
        plan
    }

    fn without(plan: &JsonObject, name: &str) -> JsonObject {
        let mut plan = plan.clone();
        plan.remove(name);
        plan
    }

    /// The plan is its five members, `purpose` and `status` by their
    /// stored names, and reads back as itself; a missing, extra, mistyped
    /// or over-bound member is refused, and the bounds are inclusive.
    #[test]
    fn an_egress_plan_is_exactly_its_five_members() {
        let plan = plan();
        let stored = plan.to_plan();
        assert_eq!(
            Value::Object(stored.clone()),
            json!({
                "requester_credential_id": "crd_1",
                "entry_id": "egr_1",
                "purpose": "jwks",
                "exact_destination": "https://idp.example/jwks",
                "status": "disabled",
            })
        );
        assert_eq!(EgressEntryPlan::from_plan(&stored), Some(plan));
        for (purpose, expected) in [
            ("oidc_discovery", EgressPurpose::OidcDiscovery),
            ("token_review", EgressPurpose::TokenReview),
        ] {
            let other = changed(
                &changed(&stored, "purpose", json!(purpose)),
                "status",
                json!("enabled"),
            );
            let read = EgressEntryPlan::from_plan(&other).unwrap();
            assert_eq!(
                (read.entry.purpose, read.entry.status),
                (expected, Status::Enabled)
            );
        }
        let long_id = "a".repeat(MAX_ID_BYTES + 1);
        let long_destination = "a".repeat(MAX_DESTINATION_BYTES + 1);
        for bad in [
            without(&stored, "entry_id"),
            without(&stored, "requester_credential_id"),
            without(&stored, "exact_destination"),
            changed(&stored, "x", json!(null)),
            changed(&stored, "entry_id", json!(1)),
            changed(&stored, "entry_id", json!("")),
            changed(&stored, "entry_id", json!(long_id)),
            changed(&stored, "requester_credential_id", json!(null)),
            changed(&stored, "purpose", json!("JWKS")),
            changed(&stored, "purpose", json!("jwks_uri")),
            changed(&stored, "purpose", json!(1)),
            changed(&stored, "exact_destination", json!(null)),
            changed(
                &stored,
                "exact_destination",
                json!(["https://idp.example/"]),
            ),
            changed(&stored, "exact_destination", json!(long_destination)),
            changed(&stored, "status", json!("Enabled")),
            changed(&stored, "status", json!(true)),
        ] {
            assert_eq!(EgressEntryPlan::from_plan(&bad), None, "{bad:?}");
        }
        let at_bounds = changed(
            &changed(&stored, "entry_id", json!("a".repeat(MAX_ID_BYTES))),
            "exact_destination",
            json!("a".repeat(MAX_DESTINATION_BYTES)),
        );
        assert!(EgressEntryPlan::from_plan(&at_bounds).is_some());
    }
}
