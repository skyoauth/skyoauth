//! The plans of the three binding kinds (`docs/proposals/workload-admin-routes.md`,
//! "Plans"): what a pending `principal_binding_create`,
//! `principal_binding_update` or `principal_binding_delete` stores, written
//! by [`crate::admin`]'s gated binding writes from typed input and the
//! stored rows, and read back by the approve. Each plan holds exactly its
//! members, with their JSON types; a stored plan of any other shape is
//! [`super::ApprovalError::PlanIntegrity`] at the approve.
//!
//! The approver sees what it approves in the plan alone: an instance
//! `security_admin` cannot read a binding, a trust source or a tenant's
//! principal (public-api section 7.1 gives the `/bindings` and `/sources`
//! reads to the tenant's `trust_admin` only). So a create carries the
//! stored trust source and the stored workload principal it names, each
//! with its revision (both tables have one); an update its binding's ID,
//! the four new mutable members, `changed` (the members that differ from
//! the stored row, sorted byte-wise) and `prior` (their stored values); a
//! delete the stored binding. A binding's `claim_match_policy`, a map of
//! strings, stays an object, in the new members, in `prior` and in a
//! stored binding ([`super::grant_plan`]'s [`binding_object`]); a stored
//! principal is [`principal_object`]'s rendering. A stored trust source is
//! every column of the source read (`crate::trust`'s source reads), but
//! its `proof_bounds` is the text PostgreSQL prints for the stored `jsonb`
//! (a JSON string), as those reads take it
//! ([`TrustSourceText`]): no number but an `i64` has a canonical form in
//! the digest, and a stored value `serde_json` refuses refuses no binding
//! create, as it fails no source read. An optional member that is not set
//! is JSON `null`.
//!
//! Every plan names its binding by [`PLAN_BINDING_ID`]. The binding
//! delete's reference check reads that member only in a
//! `service_grant_binding_add`'s plan, by kind, so a binding kind's own
//! operation never references the binding it writes.
//!
//! The expected revision is the envelope's (`expected_revision`: 0 for a
//! create, the binding's for an update or a delete), not a member. The
//! tenant is the operation's, not a member either; the stored objects
//! name it. Whether the stored objects still are what the plan carries is
//! the approve's check: another revision is a moved object (409
//! `not_approvable`), the plan's revision with other content
//! [`super::ApprovalError::PlanIntegrity`] (a revision has one content, so
//! only a plan written outside the service can differ).

use std::collections::BTreeMap;

use serde_json::Value;

use super::PLAN_REQUESTER_CREDENTIAL_ID;
use super::grant_plan::{
    PLAN_BINDING_ID, binding_object, principal_object, read_binding, read_principal,
};
// The ID rule of the operator plans: non-empty, at most the `0005` bound.
use super::operator_plan::id;
use crate::persistence::registry::{
    BindingProfile, JsonObject, NewPrincipalBinding, Principal, PrincipalBinding,
    PrincipalBindingChanges, Status, TrustSource, TrustSourceText,
};

const ID: &str = "id";
const TENANT_ID: &str = "tenant_id";
const NAME: &str = "name";
const KIND: &str = "kind";
const EXACT_ISSUER: &str = "exact_issuer";
const DISCOVERY_URL: &str = "discovery_url";
const JWKS_KEYSET_ID: &str = "jwks_keyset_id";
const CLUSTER_ID: &str = "cluster_id";
const TOKEN_REVIEW_ENDPOINT: &str = "token_review_endpoint";
const CA_BUNDLE_REF: &str = "ca_bundle_ref";
const CA_FINGERPRINT: &str = "ca_fingerprint";
const REVIEWER_CREDENTIAL_REF: &str = "reviewer_credential_ref";
const REVIEW_TIMEOUT_MS: &str = "review_timeout_ms";
const AUDIENCES: &str = "audiences";
const ALGORITHMS: &str = "algorithms";
const PROOF_BOUNDS: &str = "proof_bounds";
const ASSERTION_PROFILE: &str = "assertion_profile";
const STALE_REVOCATION_ACKNOWLEDGED: &str = "stale_revocation_acknowledged";
const REPLAY_MODE: &str = "replay_mode";
const STATUS: &str = "status";
const REVISION: &str = "revision";
const TRUST_SOURCE_ID: &str = "trust_source_id";
const PROFILE: &str = "profile";
const CLAIM_MATCH_POLICY: &str = "claim_match_policy";
const WORKLOAD_PRINCIPAL_ID: &str = "workload_principal_id";
const TRUST_SOURCE: &str = "trust_source";
const WORKLOAD_PRINCIPAL: &str = "workload_principal";
const CHANGED: &str = "changed";
const PRIOR: &str = "prior";
const BINDING: &str = "binding";

/// The four mutable members of a binding ([`PrincipalBindingChanges`]),
/// sorted byte-wise: the names an update plan's `changed` may hold.
pub(crate) const CHANGE_MEMBERS: [&str; 4] = [CLAIM_MATCH_POLICY, NAME, PROFILE, STATUS];

/// An optional text as JSON: a string or `null`.
fn optional_text(value: Option<&String>) -> Value {
    value.map_or(Value::Null, |text| Value::String(text.clone()))
}

/// A string or `null`, or `None` (another type) wrapped in the outer
/// `Option`.
fn read_optional_text(value: &Value) -> Option<Option<String>> {
    match value {
        Value::Null => Some(None),
        Value::String(text) => Some(Some(text.clone())),
        _ => None,
    }
}

/// A list of texts as a JSON array of strings.
fn texts(values: &[String]) -> Value {
    Value::Array(values.iter().cloned().map(Value::String).collect())
}

/// A JSON array of strings, or `None`.
fn read_texts(value: &Value) -> Option<Vec<String>> {
    value
        .as_array()?
        .iter()
        .map(|item| item.as_str().map(str::to_owned))
        .collect()
}

/// A claim match policy as a JSON object of strings.
fn policy(policy: &BTreeMap<String, String>) -> Value {
    Value::Object(
        policy
            .iter()
            .map(|(claim, value)| (claim.clone(), Value::String(value.clone())))
            .collect(),
    )
}

/// A JSON object of strings, or `None`.
fn read_policy(value: &Value) -> Option<BTreeMap<String, String>> {
    value
        .as_object()?
        .iter()
        .map(|(claim, value)| Some((claim.clone(), value.as_str()?.to_owned())))
        .collect()
}

/// The JSON object `value` is, or `None`.
fn read_object(value: &Value) -> Option<&JsonObject> {
    value.as_object()
}

/// A revision: an integer of at least 1.
fn read_revision(value: &Value) -> Option<i64> {
    value.as_i64().filter(|revision| *revision >= 1)
}

/// The stored trust source as a plan carries it: every column of
/// [`TrustSource`], `proof_bounds` as the stored `jsonb`'s text (see the
/// module docs).
pub(crate) fn trust_source_object(stored: &TrustSourceText) -> JsonObject {
    let source = &stored.source;
    JsonObject::from_iter([
        (ID.into(), Value::String(source.id.clone())),
        (TENANT_ID.into(), Value::String(source.tenant_id.clone())),
        (NAME.into(), Value::String(source.name.clone())),
        (KIND.into(), Value::String(source.kind.as_str().into())),
        (
            EXACT_ISSUER.into(),
            Value::String(source.exact_issuer.clone()),
        ),
        (
            DISCOVERY_URL.into(),
            optional_text(source.discovery_url.as_ref()),
        ),
        (
            JWKS_KEYSET_ID.into(),
            optional_text(source.jwks_keyset_id.as_ref()),
        ),
        (CLUSTER_ID.into(), optional_text(source.cluster_id.as_ref())),
        (
            TOKEN_REVIEW_ENDPOINT.into(),
            optional_text(source.token_review_endpoint.as_ref()),
        ),
        (
            CA_BUNDLE_REF.into(),
            optional_text(source.ca_bundle_ref.as_ref()),
        ),
        (
            CA_FINGERPRINT.into(),
            optional_text(source.ca_fingerprint.as_ref()),
        ),
        (
            REVIEWER_CREDENTIAL_REF.into(),
            optional_text(source.reviewer_credential_ref.as_ref()),
        ),
        (
            REVIEW_TIMEOUT_MS.into(),
            source.review_timeout_ms.map_or(Value::Null, Value::from),
        ),
        (AUDIENCES.into(), texts(&source.audiences)),
        (
            ALGORITHMS.into(),
            source.algorithms.as_deref().map_or(Value::Null, texts),
        ),
        (
            PROOF_BOUNDS.into(),
            Value::String(stored.proof_bounds.clone()),
        ),
        (
            ASSERTION_PROFILE.into(),
            Value::String(source.assertion_profile.as_str().into()),
        ),
        (
            STALE_REVOCATION_ACKNOWLEDGED.into(),
            source
                .stale_revocation_acknowledged
                .map_or(Value::Null, Value::Bool),
        ),
        (
            REPLAY_MODE.into(),
            Value::String(source.replay_mode.as_str().into()),
        ),
        (STATUS.into(), Value::String(source.status.as_str().into())),
        (REVISION.into(), Value::from(source.revision)),
    ])
}

/// A stored trust source of a plan, or `None` when `object` is not exactly
/// what [`trust_source_object`] renders.
pub(crate) fn read_trust_source(object: &JsonObject) -> Option<TrustSourceText> {
    let text = |name: &str| object.get(name)?.as_str().map(str::to_owned);
    let optional = |name: &str| read_optional_text(object.get(name)?);
    let review_timeout_ms = match object.get(REVIEW_TIMEOUT_MS)? {
        Value::Null => None,
        value => Some(i32::try_from(value.as_i64()?).ok()?),
    };
    let algorithms = match object.get(ALGORITHMS)? {
        Value::Null => None,
        value => Some(read_texts(value)?),
    };
    let stale_revocation_acknowledged = match object.get(STALE_REVOCATION_ACKNOWLEDGED)? {
        Value::Null => None,
        value => Some(value.as_bool()?),
    };
    let source = TrustSourceText {
        source: TrustSource {
            id: text(ID)?,
            tenant_id: text(TENANT_ID)?,
            name: text(NAME)?,
            kind: text(KIND)?.parse().ok()?,
            exact_issuer: text(EXACT_ISSUER)?,
            discovery_url: optional(DISCOVERY_URL)?,
            jwks_keyset_id: optional(JWKS_KEYSET_ID)?,
            cluster_id: optional(CLUSTER_ID)?,
            token_review_endpoint: optional(TOKEN_REVIEW_ENDPOINT)?,
            ca_bundle_ref: optional(CA_BUNDLE_REF)?,
            ca_fingerprint: optional(CA_FINGERPRINT)?,
            reviewer_credential_ref: optional(REVIEWER_CREDENTIAL_REF)?,
            review_timeout_ms,
            audiences: read_texts(object.get(AUDIENCES)?)?,
            algorithms,
            proof_bounds: JsonObject::new(),
            assertion_profile: text(ASSERTION_PROFILE)?.parse().ok()?,
            stale_revocation_acknowledged,
            replay_mode: text(REPLAY_MODE)?.parse().ok()?,
            status: text(STATUS)?.parse().ok()?,
            revision: read_revision(object.get(REVISION)?)?,
        },
        proof_bounds: text(PROOF_BOUNDS)?,
    };
    (trust_source_object(&source) == *object).then_some(source)
}

/// The plan of a `principal_binding_create`: the requester's credential,
/// the generated binding ID, the binding's six members, and the stored
/// trust source and workload principal it names, ten members in all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CreateBindingPlan {
    pub(crate) requester_credential_id: String,
    pub(crate) binding_id: String,
    pub(crate) name: String,
    pub(crate) trust_source_id: String,
    pub(crate) profile: BindingProfile,
    pub(crate) claim_match_policy: BTreeMap<String, String>,
    pub(crate) workload_principal_id: String,
    pub(crate) status: Status,
    /// [`trust_source_object`] of the source `trust_source_id` names.
    pub(crate) trust_source: JsonObject,
    /// [`principal_object`] of the principal `workload_principal_id`
    /// names.
    pub(crate) workload_principal: JsonObject,
}

impl CreateBindingPlan {
    /// The plan of a create of `new` by the credential
    /// `requester_credential_id`, with the stored `source` and `principal`
    /// it names; `None` when the principal's `created_at` is outside the
    /// `0007` range (a row the registry reads never is).
    pub(crate) fn new(
        requester_credential_id: &str,
        new: &NewPrincipalBinding,
        source: &TrustSourceText,
        principal: &Principal,
    ) -> Option<Self> {
        Some(Self {
            requester_credential_id: requester_credential_id.into(),
            binding_id: new.id.clone(),
            name: new.name.clone(),
            trust_source_id: new.trust_source_id.clone(),
            profile: new.profile,
            claim_match_policy: new.claim_match_policy.clone(),
            workload_principal_id: new.workload_principal_id.clone(),
            status: new.status,
            trust_source: trust_source_object(source),
            workload_principal: principal_object(principal)?,
        })
    }

    pub(crate) fn to_plan(&self) -> JsonObject {
        JsonObject::from_iter([
            (
                PLAN_REQUESTER_CREDENTIAL_ID.into(),
                Value::String(self.requester_credential_id.clone()),
            ),
            (
                PLAN_BINDING_ID.into(),
                Value::String(self.binding_id.clone()),
            ),
            (NAME.into(), Value::String(self.name.clone())),
            (
                TRUST_SOURCE_ID.into(),
                Value::String(self.trust_source_id.clone()),
            ),
            (PROFILE.into(), Value::String(self.profile.as_str().into())),
            (CLAIM_MATCH_POLICY.into(), policy(&self.claim_match_policy)),
            (
                WORKLOAD_PRINCIPAL_ID.into(),
                Value::String(self.workload_principal_id.clone()),
            ),
            (STATUS.into(), Value::String(self.status.as_str().into())),
            (
                TRUST_SOURCE.into(),
                Value::Object(self.trust_source.clone()),
            ),
            (
                WORKLOAD_PRINCIPAL.into(),
                Value::Object(self.workload_principal.clone()),
            ),
        ])
    }

    /// The plan of a stored create, or `None` when it is not exactly the
    /// ten members with their types: the stored objects rendered as
    /// [`trust_source_object`] and [`principal_object`] render them, with
    /// the IDs `trust_source_id` and `workload_principal_id` name.
    pub(crate) fn from_plan(plan: &JsonObject) -> Option<Self> {
        if plan.len() != 10 {
            return None;
        }
        let text = |name: &str| plan.get(name)?.as_str().map(str::to_owned);
        let trust_source_id = id(plan, TRUST_SOURCE_ID)?;
        let workload_principal_id = id(plan, WORKLOAD_PRINCIPAL_ID)?;
        let trust_source = read_object(plan.get(TRUST_SOURCE)?)?;
        let workload_principal = read_object(plan.get(WORKLOAD_PRINCIPAL)?)?;
        if read_trust_source(trust_source)?.source.id != trust_source_id
            || read_principal(workload_principal)?.id != workload_principal_id
        {
            return None;
        }
        Some(Self {
            requester_credential_id: text(PLAN_REQUESTER_CREDENTIAL_ID)?,
            binding_id: id(plan, PLAN_BINDING_ID)?,
            name: text(NAME)?,
            trust_source_id,
            profile: text(PROFILE)?.parse().ok()?,
            claim_match_policy: read_policy(plan.get(CLAIM_MATCH_POLICY)?)?,
            workload_principal_id,
            status: text(STATUS)?.parse().ok()?,
            trust_source: trust_source.clone(),
            workload_principal: workload_principal.clone(),
        })
    }

    /// The binding to insert in `tenant_id`, the operation's.
    pub(crate) fn to_new(&self, tenant_id: &str) -> NewPrincipalBinding {
        NewPrincipalBinding {
            id: self.binding_id.clone(),
            tenant_id: tenant_id.into(),
            name: self.name.clone(),
            trust_source_id: self.trust_source_id.clone(),
            profile: self.profile,
            claim_match_policy: self.claim_match_policy.clone(),
            workload_principal_id: self.workload_principal_id.clone(),
            status: self.status,
        }
    }
}

/// The four mutable members of a binding as a plan holds them.
fn mutable_members(
    name: &str,
    profile: BindingProfile,
    claim_match_policy: &BTreeMap<String, String>,
    status: Status,
) -> [(&'static str, Value); 4] {
    [
        (CLAIM_MATCH_POLICY, policy(claim_match_policy)),
        (NAME, Value::String(name.into())),
        (PROFILE, Value::String(profile.as_str().into())),
        (STATUS, Value::String(status.as_str().into())),
    ]
}

/// The four mutable members of an object (a plan, or a plan with `prior`
/// in place of its new members), each of its type, or `None`.
fn read_changes(object: &JsonObject) -> Option<PrincipalBindingChanges> {
    Some(PrincipalBindingChanges {
        name: object.get(NAME)?.as_str()?.to_owned(),
        profile: object.get(PROFILE)?.as_str()?.parse().ok()?,
        claim_match_policy: read_policy(object.get(CLAIM_MATCH_POLICY)?)?,
        status: object.get(STATUS)?.as_str()?.parse().ok()?,
    })
}

/// The members of `changes` whose value differs from `stored`'s, sorted
/// byte-wise: an update plan's `changed`. The claim match policy is a map
/// of strings, so its comparison in Rust is the stored `jsonb`'s.
pub(crate) fn changed_members(
    stored: &PrincipalBinding,
    changes: &PrincipalBindingChanges,
) -> Vec<&'static str> {
    let differs = [
        (
            CLAIM_MATCH_POLICY,
            stored.claim_match_policy != changes.claim_match_policy,
        ),
        (NAME, stored.name != changes.name),
        (PROFILE, stored.profile != changes.profile),
        (STATUS, stored.status != changes.status),
    ];
    differs
        .into_iter()
        .filter_map(|(name, differs)| differs.then_some(name))
        .collect()
}

/// The stored values of the members `changed` names: the `prior` of an
/// update plan.
pub(crate) fn prior_members(stored: &PrincipalBinding, changed: &[&str]) -> JsonObject {
    mutable_members(
        &stored.name,
        stored.profile,
        &stored.claim_match_policy,
        stored.status,
    )
    .into_iter()
    .filter(|(name, _)| changed.contains(name))
    .map(|(name, value)| (name.to_owned(), value))
    .collect()
}

/// The plan of a `principal_binding_update`: the requester's credential,
/// the binding's ID, its four new mutable members, `changed` and `prior`
/// (the stored values of the members `changed` names), eight members in
/// all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UpdateBindingPlan {
    pub(crate) requester_credential_id: String,
    pub(crate) binding_id: String,
    changes: PrincipalBindingChanges,
    /// The members that differed from the stored row at the request,
    /// sorted byte-wise, without repeats.
    pub(crate) changed: Vec<String>,
    /// The stored value of each member of `changed`, and no other.
    pub(crate) prior: JsonObject,
}

impl UpdateBindingPlan {
    /// The plan of an update of the binding `stored` to `changes` by the
    /// credential `requester_credential_id`.
    pub(crate) fn new(
        requester_credential_id: &str,
        stored: &PrincipalBinding,
        changes: &PrincipalBindingChanges,
    ) -> Self {
        let changed = changed_members(stored, changes);
        Self {
            requester_credential_id: requester_credential_id.into(),
            binding_id: stored.id.clone(),
            changes: changes.clone(),
            prior: prior_members(stored, &changed),
            changed: changed.into_iter().map(str::to_owned).collect(),
        }
    }

    pub(crate) fn to_plan(&self) -> JsonObject {
        let mut plan = JsonObject::from_iter([
            (
                PLAN_REQUESTER_CREDENTIAL_ID.into(),
                Value::String(self.requester_credential_id.clone()),
            ),
            (
                PLAN_BINDING_ID.into(),
                Value::String(self.binding_id.clone()),
            ),
            (CHANGED.into(), texts(&self.changed)),
            (PRIOR.into(), Value::Object(self.prior.clone())),
        ]);
        let changes = &self.changes;
        let members = mutable_members(
            &changes.name,
            changes.profile,
            &changes.claim_match_policy,
            changes.status,
        );
        for (name, value) in members {
            plan.insert(name.into(), value);
        }
        plan
    }

    /// The plan of a stored update, or `None` when it is not exactly the
    /// eight members with their types: `changed` names of
    /// [`CHANGE_MEMBERS`], sorted byte-wise without repeats, and `prior`
    /// exactly those members, each with its type.
    pub(crate) fn from_plan(plan: &JsonObject) -> Option<Self> {
        if plan.len() != 8 {
            return None;
        }
        let changed = read_texts(plan.get(CHANGED)?)?;
        let known = changed
            .iter()
            .all(|name| CHANGE_MEMBERS.contains(&name.as_str()));
        let sorted = changed
            .windows(2)
            .all(|pair| pair[0].as_bytes() < pair[1].as_bytes());
        if !known || !sorted {
            return None;
        }
        let changes = read_changes(plan)?;
        let prior = read_object(plan.get(PRIOR)?)?.clone();
        // `prior` holds exactly the changed members, each of its type: the
        // plan with the prior ones in place of the new ones reads as
        // members.
        let mut members = plan.clone();
        for (name, value) in &prior {
            if !changed.contains(name) {
                return None;
            }
            members.insert(name.clone(), value.clone());
        }
        if prior.len() != changed.len() {
            return None;
        }
        read_changes(&members)?;
        Some(Self {
            requester_credential_id: plan.get(PLAN_REQUESTER_CREDENTIAL_ID)?.as_str()?.into(),
            binding_id: id(plan, PLAN_BINDING_ID)?,
            changes,
            changed,
            prior,
        })
    }

    /// The changes to write.
    pub(crate) fn to_changes(&self) -> PrincipalBindingChanges {
        self.changes.clone()
    }
}

/// The plan of a `principal_binding_delete`: the requester's credential,
/// the binding's ID and the stored binding ([`binding_object`]), three
/// members.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DeleteBindingPlan {
    pub(crate) requester_credential_id: String,
    pub(crate) binding_id: String,
    pub(crate) binding: JsonObject,
}

impl DeleteBindingPlan {
    /// The plan of a delete of the binding `stored` by the credential
    /// `requester_credential_id`.
    pub(crate) fn new(requester_credential_id: &str, stored: &PrincipalBinding) -> Self {
        Self {
            requester_credential_id: requester_credential_id.into(),
            binding_id: stored.id.clone(),
            binding: binding_object(stored),
        }
    }

    pub(crate) fn to_plan(&self) -> JsonObject {
        JsonObject::from_iter([
            (
                PLAN_REQUESTER_CREDENTIAL_ID.into(),
                Value::String(self.requester_credential_id.clone()),
            ),
            (
                PLAN_BINDING_ID.into(),
                Value::String(self.binding_id.clone()),
            ),
            (BINDING.into(), Value::Object(self.binding.clone())),
        ])
    }

    /// The plan of a stored delete, or `None` when it is not exactly the
    /// three members with their types, the binding a rendered binding
    /// whose ID is `binding_id`.
    pub(crate) fn from_plan(plan: &JsonObject) -> Option<Self> {
        if plan.len() != 3 {
            return None;
        }
        let binding_id = id(plan, PLAN_BINDING_ID)?;
        let binding = read_object(plan.get(BINDING)?)?;
        if read_binding(binding)?.id != binding_id {
            return None;
        }
        Some(Self {
            requester_credential_id: plan.get(PLAN_REQUESTER_CREDENTIAL_ID)?.as_str()?.into(),
            binding_id,
            binding: binding.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use serde_json::json;

    use super::*;
    use crate::operation::canonical_plan;
    use crate::persistence::registry::{
        AssertionProfile, PrincipalKind, ReplayMode, TrustSourceKind,
    };

    /// A change to a stored plan that its parse must refuse.
    type PlanEdit = Box<dyn Fn(&mut JsonObject)>;

    fn object(value: Value) -> JsonObject {
        match value {
            Value::Object(map) => map,
            other => panic!("not an object: {other}"),
        }
    }

    fn claims(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(claim, value)| ((*claim).to_owned(), (*value).to_owned()))
            .collect()
    }

    fn source() -> TrustSourceText {
        TrustSourceText {
            source: TrustSource {
                id: "tsrc_1".into(),
                tenant_id: "ten_a".into(),
                name: "github".into(),
                kind: TrustSourceKind::OidcDiscovery,
                exact_issuer: "https://token.actions.githubusercontent.com".into(),
                discovery_url: Some("https://idp.example/.well-known".into()),
                jwks_keyset_id: None,
                cluster_id: None,
                token_review_endpoint: None,
                ca_bundle_ref: None,
                ca_fingerprint: None,
                reviewer_credential_ref: None,
                review_timeout_ms: None,
                audiences: vec!["aud-1".into()],
                algorithms: Some(vec!["ES256".into()]),
                proof_bounds: JsonObject::new(),
                assertion_profile: AssertionProfile::OnDemandJwt,
                stale_revocation_acknowledged: None,
                replay_mode: ReplayMode::SingleUse,
                status: Status::Enabled,
                revision: 3,
            },
            proof_bounds: "{\"max_ttl\": 1.5}".into(),
        }
    }

    fn principal() -> Principal {
        Principal {
            id: "wp_1".into(),
            tenant_id: "ten_a".into(),
            kind: PrincipalKind::Workload,
            name: "deployer".into(),
            status: Status::Enabled,
            created_at: UNIX_EPOCH + Duration::from_micros(1_790_000_000_123_456),
            revision: 2,
        }
    }

    fn new_binding() -> NewPrincipalBinding {
        NewPrincipalBinding {
            id: "bnd_1".into(),
            tenant_id: "ten_a".into(),
            name: "deploy-main".into(),
            trust_source_id: "tsrc_1".into(),
            profile: BindingProfile::GithubProduction,
            claim_match_policy: claims(&[("repository", "org/repo"), ("ref", "refs/heads/main")]),
            workload_principal_id: "wp_1".into(),
            status: Status::Enabled,
        }
    }

    fn stored_binding() -> PrincipalBinding {
        let new = new_binding();
        PrincipalBinding {
            id: new.id,
            tenant_id: new.tenant_id,
            name: new.name,
            trust_source_id: new.trust_source_id,
            profile: new.profile,
            claim_match_policy: new.claim_match_policy,
            workload_principal_id: new.workload_principal_id,
            status: Status::Disabled,
            revision: 4,
        }
    }

    fn create_plan() -> CreateBindingPlan {
        CreateBindingPlan::new("crd_1", &new_binding(), &source(), &principal()).unwrap()
    }

    fn names(object: &JsonObject) -> Vec<&str> {
        object.keys().map(String::as_str).collect()
    }

    /// Every edit refuses the plan.
    #[track_caller]
    fn assert_refused<T: std::fmt::Debug>(
        plan: &JsonObject,
        edits: Vec<PlanEdit>,
        from_plan: fn(&JsonObject) -> Option<T>,
    ) {
        for (n, edit) in edits.into_iter().enumerate() {
            let mut bad = plan.clone();
            edit(&mut bad);
            assert!(from_plan(&bad).is_none(), "edit {n}: {bad:?}");
        }
    }

    /// A create plan holds its ten members: the binding's, a policy that
    /// stays an object, the stored source (`proof_bounds` as the stored
    /// text) and principal, each with its revision; it digests, and reads
    /// back to itself.
    #[test]
    fn a_create_plan_has_its_members_and_digests() {
        let plan = create_plan();
        let stored = plan.to_plan();
        assert_eq!(
            names(&stored),
            [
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
            ]
        );
        assert_eq!(
            stored["claim_match_policy"],
            json!({"ref": "refs/heads/main", "repository": "org/repo"})
        );
        assert_eq!(stored["profile"], "github_production");
        assert_eq!(stored["trust_source"]["revision"], 3);
        assert_eq!(stored["trust_source"]["proof_bounds"], "{\"max_ttl\": 1.5}");
        assert_eq!(stored["trust_source"]["kind"], "oidc_discovery");
        assert_eq!(stored["trust_source"]["review_timeout_ms"], Value::Null);
        assert_eq!(names(stored["trust_source"].as_object().unwrap()).len(), 21);
        assert_eq!(
            stored["workload_principal"],
            json!({
                "id": "wp_1", "tenant_id": "ten_a", "kind": "workload", "name": "deployer",
                "status": "enabled", "created_at": 1_790_000_000_123_456_i64, "revision": 2,
            })
        );
        canonical_plan(&stored).unwrap();
        assert_eq!(CreateBindingPlan::from_plan(&stored), Some(plan.clone()));
        assert_eq!(plan.to_new("ten_a"), new_binding());
    }

    #[test]
    fn a_create_plan_of_another_shape_is_refused() {
        let stored = create_plan().to_plan();
        let edits: Vec<PlanEdit> = vec![
            Box::new(|plan| {
                plan.remove("name");
            }),
            Box::new(|plan| {
                plan.insert("extra".into(), json!(1));
            }),
            Box::new(|plan| {
                plan.insert("binding_id".into(), json!(""));
            }),
            Box::new(|plan| {
                plan.insert("binding_id".into(), json!("b".repeat(256)));
            }),
            Box::new(|plan| {
                plan.insert("profile".into(), json!("nope"));
            }),
            Box::new(|plan| {
                plan.insert("status".into(), json!("on"));
            }),
            Box::new(|plan| {
                plan.insert("claim_match_policy".into(), json!({"ref": 1}));
            }),
            Box::new(|plan| {
                plan.insert("claim_match_policy".into(), json!("{}"));
            }),
            Box::new(|plan| {
                plan.insert("name".into(), json!(null));
            }),
            // A stored object of another ID than its member names.
            Box::new(|plan| {
                plan.insert("trust_source_id".into(), json!("tsrc_2"));
            }),
            Box::new(|plan| {
                plan.insert("workload_principal_id".into(), json!("wp_2"));
            }),
            // A stored object not exactly as rendered.
            Box::new(|plan| {
                plan["trust_source"]
                    .as_object_mut()
                    .unwrap()
                    .insert("proof_bounds".into(), json!({}));
            }),
            Box::new(|plan| {
                plan["trust_source"]
                    .as_object_mut()
                    .unwrap()
                    .remove("algorithms");
            }),
            Box::new(|plan| {
                plan["trust_source"]
                    .as_object_mut()
                    .unwrap()
                    .insert("revision".into(), json!(0));
            }),
            Box::new(|plan| {
                plan["trust_source"]
                    .as_object_mut()
                    .unwrap()
                    .insert("review_timeout_ms".into(), json!(i64::from(i32::MAX) + 1));
            }),
            Box::new(|plan| {
                plan["workload_principal"]
                    .as_object_mut()
                    .unwrap()
                    .insert("created_at".into(), json!("now"));
            }),
            Box::new(|plan| {
                plan.insert("workload_principal".into(), json!(null));
            }),
        ];
        assert_refused(&stored, edits, CreateBindingPlan::from_plan);
    }

    /// A stored trust source reads back only as rendered, every optional
    /// member set or `null`.
    #[test]
    fn a_trust_source_reads_back_only_as_rendered() {
        let mut full = source();
        full.source.kind = TrustSourceKind::KubernetesTokenReview;
        full.source.discovery_url = None;
        full.source.cluster_id = Some("cluster-1".into());
        full.source.token_review_endpoint = Some("https://k8s.example/review".into());
        full.source.ca_bundle_ref = Some("ref-ca".into());
        full.source.ca_fingerprint = Some("fp".into());
        full.source.reviewer_credential_ref = Some("ref-reviewer".into());
        full.source.review_timeout_ms = Some(2_000);
        full.source.algorithms = None;
        full.source.stale_revocation_acknowledged = Some(true);
        for stored in [source(), full] {
            let object = trust_source_object(&stored);
            assert_eq!(read_trust_source(&object), Some(stored));
        }
    }

    /// An update plan holds its eight members: `changed` sorted byte-wise
    /// and `prior` the stored values of exactly those members.
    #[test]
    fn an_update_plan_has_its_members_and_digests() {
        let stored = stored_binding();
        let changes = PrincipalBindingChanges {
            name: "deploy-any".into(),
            profile: stored.profile,
            claim_match_policy: claims(&[("repository", "org/repo")]),
            status: Status::Enabled,
        };
        let plan = UpdateBindingPlan::new("crd_1", &stored, &changes);
        let object = plan.to_plan();
        assert_eq!(
            Value::Object(object.clone()),
            json!({
                "requester_credential_id": "crd_1",
                "binding_id": "bnd_1",
                "claim_match_policy": {"repository": "org/repo"},
                "name": "deploy-any",
                "profile": "github_production",
                "status": "enabled",
                "changed": ["claim_match_policy", "name", "status"],
                "prior": {
                    "claim_match_policy": {"ref": "refs/heads/main", "repository": "org/repo"},
                    "name": "deploy-main",
                    "status": "disabled",
                },
            })
        );
        canonical_plan(&object).unwrap();
        assert_eq!(UpdateBindingPlan::from_plan(&object), Some(plan.clone()));
        assert_eq!(plan.to_changes(), changes);
        // An enable of an enabled binding changes nothing, and is a plan.
        let enabled = PrincipalBinding {
            status: Status::Enabled,
            ..stored_binding()
        };
        let same = PrincipalBindingChanges {
            name: enabled.name.clone(),
            profile: enabled.profile,
            claim_match_policy: enabled.claim_match_policy.clone(),
            status: Status::Enabled,
        };
        let plan = UpdateBindingPlan::new("crd_1", &enabled, &same).to_plan();
        assert_eq!(plan["changed"], json!([]));
        assert_eq!(plan["prior"], json!({}));
        assert!(UpdateBindingPlan::from_plan(&plan).is_some());
    }

    #[test]
    fn an_update_plan_of_another_shape_is_refused() {
        let stored = stored_binding();
        let changes = PrincipalBindingChanges {
            name: "deploy-any".into(),
            profile: stored.profile,
            claim_match_policy: stored.claim_match_policy.clone(),
            status: Status::Enabled,
        };
        let object = UpdateBindingPlan::new("crd_1", &stored, &changes).to_plan();
        assert_eq!(object["changed"], json!(["name", "status"]));
        let edits: Vec<PlanEdit> = vec![
            Box::new(|plan| {
                plan.remove("prior");
            }),
            Box::new(|plan| {
                plan.insert("extra".into(), json!(1));
            }),
            Box::new(|plan| {
                plan.insert("changed".into(), json!(["status", "name"]));
            }),
            Box::new(|plan| {
                plan.insert("changed".into(), json!(["name", "name", "status"]));
            }),
            Box::new(|plan| {
                plan.insert("changed".into(), json!(["name", "revision"]));
            }),
            // `prior` without a changed member, with another, or of another
            // type.
            Box::new(|plan| {
                plan.insert("prior".into(), json!({"name": "deploy-main"}));
            }),
            Box::new(|plan| {
                plan.insert(
                    "prior".into(),
                    json!({
                        "name": "deploy-main", "status": "disabled",
                        "profile": "generic_production",
                    }),
                );
            }),
            Box::new(|plan| {
                plan.insert(
                    "prior".into(),
                    json!({"name": "deploy-main", "status": "off"}),
                );
            }),
            Box::new(|plan| {
                plan.insert("claim_match_policy".into(), json!({"ref": null}));
            }),
            Box::new(|plan| {
                plan.insert("binding_id".into(), json!(7));
            }),
        ];
        assert_refused(&object, edits, UpdateBindingPlan::from_plan);
    }

    /// A delete plan holds the stored binding, with its revision.
    #[test]
    fn a_delete_plan_has_its_members_and_digests() {
        let plan = DeleteBindingPlan::new("crd_1", &stored_binding());
        let object = plan.to_plan();
        assert_eq!(
            Value::Object(object.clone()),
            json!({
                "requester_credential_id": "crd_1",
                "binding_id": "bnd_1",
                "binding": {
                    "id": "bnd_1", "tenant_id": "ten_a", "name": "deploy-main",
                    "trust_source_id": "tsrc_1", "profile": "github_production",
                    "claim_match_policy": {"ref": "refs/heads/main", "repository": "org/repo"},
                    "workload_principal_id": "wp_1", "status": "disabled", "revision": 4,
                },
            })
        );
        canonical_plan(&object).unwrap();
        assert_eq!(DeleteBindingPlan::from_plan(&object), Some(plan));
        let edits: Vec<PlanEdit> = vec![
            Box::new(|plan| {
                plan.insert("binding_id".into(), json!("bnd_2"));
            }),
            Box::new(|plan| {
                plan.remove("binding");
            }),
            Box::new(|plan| {
                plan.insert("extra".into(), json!(1));
            }),
            Box::new(|plan| {
                plan["binding"]
                    .as_object_mut()
                    .unwrap()
                    .insert("claim_match_policy".into(), json!({"ref": 1}));
            }),
            Box::new(|plan| {
                plan["binding"].as_object_mut().unwrap().remove("revision");
            }),
        ];
        assert_refused(&object, edits, DeleteBindingPlan::from_plan);
    }

    /// Every binding plan names its binding by the member the reference
    /// check reads in a `service_grant_binding_add`'s plan, never by the
    /// one it reads in a `service_grant_create`'s.
    #[test]
    fn every_plan_names_its_binding_by_the_binding_id_member() {
        let stored = stored_binding();
        let changes = PrincipalBindingChanges {
            name: stored.name.clone(),
            profile: stored.profile,
            claim_match_policy: stored.claim_match_policy.clone(),
            status: Status::Enabled,
        };
        for plan in [
            create_plan().to_plan(),
            UpdateBindingPlan::new("crd_1", &stored, &changes).to_plan(),
            DeleteBindingPlan::new("crd_1", &stored).to_plan(),
        ] {
            assert_eq!(plan[PLAN_BINDING_ID], "bnd_1");
            assert!(!plan.contains_key(super::super::grant_plan::PLAN_ALLOWED_BINDING_IDS));
        }
        let object = object(json!({}));
        assert!(CreateBindingPlan::from_plan(&object).is_none());
    }
}
