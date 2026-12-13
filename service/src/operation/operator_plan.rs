//! The plans of the four operator kinds (S5c; proposal section 2, "The
//! plan"): what a pending `operator_enroll`, `operator_credential_add`,
//! `operator_role_binding_create` or `operator_role_binding_enable` stores,
//! written by [`crate::admin::operator`]'s gated writes from typed input
//! and read back by the approve. Each plan holds exactly its members, with
//! their JSON types; a stored plan of any other shape is
//! [`super::ApprovalError::PlanIntegrity`] at the approve.
//!
//! The IDs the write creates are generated at the request and stored here
//! (as a keyset create stores its version's ID), so the approve applies
//! exactly what was requested, and the approver reads the IDs the write
//! will create. No member holds a secret: a credential's key is its public
//! DER `SubjectPublicKeyInfo`, as canonical unpadded base64url, and its
//! trust anchor is a reference. Every member is bounded: an ID by the
//! `0005` ID bound (255 bytes), the key by
//! [`MAX_SPKI_DER_BYTES`] and the trust anchor reference by
//! [`MAX_TRUST_ANCHOR_REF`]; a stored plan past a bound is refused as
//! another shape is.

use serde_json::Value;

use super::PLAN_REQUESTER_CREDENTIAL_ID;
use crate::admin::operator::{OperatorKey, RoleBindingCreate};
use crate::identity::MAX_SPKI_DER_BYTES;
use crate::jwk::base64url;
use crate::persistence::registry::{AdminRole, JsonObject, MAX_TRUST_ANCHOR_REF};

const ADMIN_ID: &str = "admin_id";
const CREDENTIAL_ID: &str = "credential_id";
const CREDENTIAL_EVENT_ID: &str = "credential_event_id";
const PUBLIC_KEY_DER: &str = "public_key_der";
const TRUST_ANCHOR_REF: &str = "trust_anchor_ref";
const CREATED_AT_US: &str = "created_at_us";
const BINDING_ID: &str = "binding_id";
const ROLE: &str = "role";
const TENANT_ID: &str = "tenant_id";

/// The `0005` bound of an ID column (`…_id_octet_length_check`). The
/// egress plans (`super::egress_plan`) share it.
pub(super) const MAX_ID_BYTES: usize = 255;

/// A bounded, non-empty ID member. The egress plans share this rule.
pub(super) fn id(plan: &JsonObject, name: &str) -> Option<String> {
    let value = plan.get(name)?.as_str()?;
    (!value.is_empty() && value.len() <= MAX_ID_BYTES).then(|| value.into())
}

/// The key members of a plan: the key as canonical unpadded base64url of
/// at most [`MAX_SPKI_DER_BYTES`] bytes, and the trust anchor reference of
/// at most [`MAX_TRUST_ANCHOR_REF`] bytes. Whether the key is an accepted
/// one and the reference has the `0005` format is the approve's check, the
/// direct write's ([`crate::admin::operator`]'s key check), so a refusal is
/// the same typed error.
fn key(plan: &JsonObject) -> Option<OperatorKey> {
    let public_key_der = base64url::decode(plan.get(PUBLIC_KEY_DER)?.as_str()?).ok()?;
    let trust_anchor_ref = plan.get(TRUST_ANCHOR_REF)?.as_str()?;
    if public_key_der.len() > MAX_SPKI_DER_BYTES || trust_anchor_ref.len() > MAX_TRUST_ANCHOR_REF {
        return None;
    }
    Some(OperatorKey {
        public_key_der,
        trust_anchor_ref: trust_anchor_ref.into(),
    })
}

fn key_members(key: &OperatorKey) -> [(String, Value); 2] {
    [
        (
            PUBLIC_KEY_DER.into(),
            Value::String(base64url::encode(&key.public_key_der)),
        ),
        (
            TRUST_ANCHOR_REF.into(),
            Value::String(key.trust_anchor_ref.clone()),
        ),
    ]
}

/// The plan of an `operator_enroll`: seven members. `credential_event_id`
/// is the ID of the second domain event, `admin_credential.create` (the
/// approve's own IDs name one domain event; inferred). `created_at_us` is
/// the identity's `created_at`, the request's `now` in whole microseconds
/// since the epoch: the approve samples its clock once, after the write
/// (D28), so it cannot be the approve's time (inferred).
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct EnrollPlan {
    pub(crate) requester_credential_id: String,
    pub(crate) admin_id: String,
    pub(crate) credential_id: String,
    pub(crate) credential_event_id: String,
    pub(crate) key: OperatorKey,
    pub(crate) created_at_us: i64,
}

impl std::fmt::Debug for EnrollPlan {
    /// Leaves out the key and the trust anchor reference, as
    /// [`OperatorKey`] does.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnrollPlan").finish_non_exhaustive()
    }
}

impl EnrollPlan {
    pub(crate) fn to_plan(&self) -> JsonObject {
        let mut plan = JsonObject::from_iter([
            (
                PLAN_REQUESTER_CREDENTIAL_ID.into(),
                Value::String(self.requester_credential_id.clone()),
            ),
            (ADMIN_ID.into(), Value::String(self.admin_id.clone())),
            (
                CREDENTIAL_ID.into(),
                Value::String(self.credential_id.clone()),
            ),
            (
                CREDENTIAL_EVENT_ID.into(),
                Value::String(self.credential_event_id.clone()),
            ),
            (CREATED_AT_US.into(), Value::from(self.created_at_us)),
        ]);
        plan.extend(key_members(&self.key));
        plan
    }

    /// The plan of a stored enrollment, or `None` when it is not exactly
    /// the seven members with their types and bounds.
    pub(crate) fn from_plan(plan: &JsonObject) -> Option<Self> {
        if plan.len() != 7 {
            return None;
        }
        Some(Self {
            requester_credential_id: id(plan, PLAN_REQUESTER_CREDENTIAL_ID)?,
            admin_id: id(plan, ADMIN_ID)?,
            credential_id: id(plan, CREDENTIAL_ID)?,
            credential_event_id: id(plan, CREDENTIAL_EVENT_ID)?,
            key: key(plan)?,
            created_at_us: plan.get(CREATED_AT_US)?.as_i64()?,
        })
    }
}

/// The plan of an `operator_credential_add` (a rotation): five members.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct CredentialAddPlan {
    pub(crate) requester_credential_id: String,
    pub(crate) admin_id: String,
    pub(crate) credential_id: String,
    pub(crate) key: OperatorKey,
}

impl std::fmt::Debug for CredentialAddPlan {
    /// Leaves out the key and the trust anchor reference.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialAddPlan").finish_non_exhaustive()
    }
}

impl CredentialAddPlan {
    pub(crate) fn to_plan(&self) -> JsonObject {
        let mut plan = JsonObject::from_iter([
            (
                PLAN_REQUESTER_CREDENTIAL_ID.into(),
                Value::String(self.requester_credential_id.clone()),
            ),
            (ADMIN_ID.into(), Value::String(self.admin_id.clone())),
            (
                CREDENTIAL_ID.into(),
                Value::String(self.credential_id.clone()),
            ),
        ]);
        plan.extend(key_members(&self.key));
        plan
    }

    /// The plan of a stored rotation, or `None` when it is not exactly the
    /// five members with their types and bounds.
    pub(crate) fn from_plan(plan: &JsonObject) -> Option<Self> {
        if plan.len() != 5 {
            return None;
        }
        Some(Self {
            requester_credential_id: id(plan, PLAN_REQUESTER_CREDENTIAL_ID)?,
            admin_id: id(plan, ADMIN_ID)?,
            credential_id: id(plan, CREDENTIAL_ID)?,
            key: key(plan)?,
        })
    }
}

/// The plan of an `operator_role_binding_create` or
/// `operator_role_binding_enable`: five members, the binding's ID, its
/// operator, role and tenant (`null` for the instance scope). A create's
/// are the new binding's; an enable's are the stored binding's, read at
/// the request, so the approver sees which role becomes live (the `0005`
/// immutability trigger keeps them fixed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BindingPlan {
    pub(crate) requester_credential_id: String,
    pub(crate) binding_id: String,
    pub(crate) binding: RoleBindingCreate,
}

impl BindingPlan {
    pub(crate) fn to_plan(&self) -> JsonObject {
        JsonObject::from_iter([
            (
                PLAN_REQUESTER_CREDENTIAL_ID.into(),
                Value::String(self.requester_credential_id.clone()),
            ),
            (BINDING_ID.into(), Value::String(self.binding_id.clone())),
            (
                ADMIN_ID.into(),
                Value::String(self.binding.admin_id.clone()),
            ),
            (
                ROLE.into(),
                Value::String(self.binding.role.as_str().into()),
            ),
            (
                TENANT_ID.into(),
                self.binding
                    .tenant_id
                    .clone()
                    .map_or(Value::Null, Value::String),
            ),
        ])
    }

    /// The plan of a stored binding create or enable, or `None` when it is
    /// not exactly the five members with their types and bounds, the role a
    /// role.
    pub(crate) fn from_plan(plan: &JsonObject) -> Option<Self> {
        if plan.len() != 5 {
            return None;
        }
        let tenant_id = match plan.get(TENANT_ID)? {
            Value::Null => None,
            Value::String(_) => Some(id(plan, TENANT_ID)?),
            _ => return None,
        };
        Some(Self {
            requester_credential_id: id(plan, PLAN_REQUESTER_CREDENTIAL_ID)?,
            binding_id: id(plan, BINDING_ID)?,
            binding: RoleBindingCreate {
                admin_id: id(plan, ADMIN_ID)?,
                role: plan.get(ROLE)?.as_str()?.parse::<AdminRole>().ok()?,
                tenant_id,
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn key() -> OperatorKey {
        OperatorKey {
            public_key_der: vec![0x30, 0x2a, 0xfb, 0xff],
            trust_anchor_ref: "deployment/operator-ca".into(),
        }
    }

    fn enroll() -> EnrollPlan {
        EnrollPlan {
            requester_credential_id: "crd_1".into(),
            admin_id: "adm_2".into(),
            credential_id: "crd_2".into(),
            credential_event_id: "evt_2".into(),
            key: key(),
            created_at_us: 1_790_000_000_123_456,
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

    /// An enrollment's plan is its seven members, the key as unpadded
    /// base64url, and reads back as itself.
    #[test]
    fn an_enroll_plan_is_exactly_its_seven_members() {
        let plan = enroll();
        let stored = plan.to_plan();
        assert_eq!(
            Value::Object(stored.clone()),
            json!({
                "requester_credential_id": "crd_1",
                "admin_id": "adm_2",
                "credential_id": "crd_2",
                "credential_event_id": "evt_2",
                "public_key_der": "MCr7_w",
                "trust_anchor_ref": "deployment/operator-ca",
                "created_at_us": 1_790_000_000_123_456_i64,
            })
        );
        assert_eq!(EnrollPlan::from_plan(&stored), Some(plan));
        let long_id = "a".repeat(MAX_ID_BYTES + 1);
        let long_key = base64url::encode(&vec![0; MAX_SPKI_DER_BYTES + 1]);
        let long_anchor = "a".repeat(MAX_TRUST_ANCHOR_REF + 1);
        for bad in [
            without(&stored, "credential_event_id"),
            changed(&stored, "x", json!(1)),
            changed(&stored, "admin_id", json!(1)),
            changed(&stored, "admin_id", json!("")),
            changed(&stored, "admin_id", json!(long_id)),
            changed(&stored, "credential_id", json!(null)),
            changed(&stored, "public_key_der", json!("MCr7_w==")),
            changed(&stored, "public_key_der", json!("MCr7/w")),
            changed(&stored, "public_key_der", json!("")),
            changed(&stored, "public_key_der", json!(long_key)),
            changed(&stored, "trust_anchor_ref", json!(long_anchor)),
            changed(&stored, "trust_anchor_ref", json!(["a"])),
            changed(&stored, "created_at_us", json!(1.5)),
            changed(&stored, "created_at_us", json!("1")),
        ] {
            assert_eq!(EnrollPlan::from_plan(&bad), None, "{bad:?}");
        }
        // The bounds are inclusive.
        let at_bounds = changed(
            &changed(
                &stored,
                "public_key_der",
                json!(base64url::encode(&vec![0; MAX_SPKI_DER_BYTES])),
            ),
            "trust_anchor_ref",
            json!("a".repeat(MAX_TRUST_ANCHOR_REF)),
        );
        let at_bounds = changed(&at_bounds, "admin_id", json!("a".repeat(MAX_ID_BYTES)));
        assert!(EnrollPlan::from_plan(&at_bounds).is_some());
    }

    #[test]
    fn a_credential_add_plan_is_exactly_its_five_members() {
        let plan = CredentialAddPlan {
            requester_credential_id: "crd_1".into(),
            admin_id: "adm_2".into(),
            credential_id: "crd_3".into(),
            key: key(),
        };
        let stored = plan.to_plan();
        assert_eq!(
            Value::Object(stored.clone()),
            json!({
                "requester_credential_id": "crd_1",
                "admin_id": "adm_2",
                "credential_id": "crd_3",
                "public_key_der": "MCr7_w",
                "trust_anchor_ref": "deployment/operator-ca",
            })
        );
        assert_eq!(CredentialAddPlan::from_plan(&stored), Some(plan));
        for bad in [
            without(&stored, "trust_anchor_ref"),
            changed(&stored, "created_at_us", json!(1)),
            changed(&stored, "credential_id", json!(3)),
            changed(&stored, "public_key_der", json!(null)),
        ] {
            assert_eq!(CredentialAddPlan::from_plan(&bad), None, "{bad:?}");
        }
    }

    #[test]
    fn a_binding_plan_is_exactly_its_five_members() {
        let plan = BindingPlan {
            requester_credential_id: "crd_1".into(),
            binding_id: "arb_1".into(),
            binding: RoleBindingCreate {
                admin_id: "adm_2".into(),
                role: AdminRole::TrustAdmin,
                tenant_id: Some("ten_a".into()),
            },
        };
        let stored = plan.to_plan();
        assert_eq!(
            Value::Object(stored.clone()),
            json!({
                "requester_credential_id": "crd_1",
                "binding_id": "arb_1",
                "admin_id": "adm_2",
                "role": "trust_admin",
                "tenant_id": "ten_a",
            })
        );
        assert_eq!(BindingPlan::from_plan(&stored), Some(plan));
        let instance = changed(
            &changed(&stored, "tenant_id", json!(null)),
            "role",
            json!("security_admin"),
        );
        assert_eq!(
            BindingPlan::from_plan(&instance).map(|plan| plan.binding),
            Some(RoleBindingCreate {
                admin_id: "adm_2".into(),
                role: AdminRole::SecurityAdmin,
                tenant_id: None,
            })
        );
        for bad in [
            without(&stored, "tenant_id"),
            changed(&stored, "x", json!(null)),
            changed(&stored, "role", json!("Trust_admin")),
            changed(&stored, "role", json!("owner")),
            changed(&stored, "tenant_id", json!("")),
            changed(&stored, "tenant_id", json!(1)),
            changed(&stored, "binding_id", json!(null)),
        ] {
            assert_eq!(BindingPlan::from_plan(&bad), None, "{bad:?}");
        }
    }

    #[test]
    fn a_plan_prints_no_key() {
        let text = format!("{:?}", enroll());
        assert_eq!(text, "EnrollPlan { .. }");
        let text = format!(
            "{:?}",
            CredentialAddPlan {
                requester_credential_id: "crd_1".into(),
                admin_id: "adm_2".into(),
                credential_id: "crd_3".into(),
                key: key(),
            }
        );
        assert_eq!(text, "CredentialAddPlan { .. }");
    }
}
