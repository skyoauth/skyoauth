//! The plans of the five grant kinds (`docs/proposals/workload-admin-routes.md`,
//! "Plans"): what a pending `service_grant_create`, `service_grant_update`,
//! `service_grant_delete`, `service_grant_binding_add` or
//! `service_grant_audience_add` stores, written by [`crate::admin`]'s gated
//! grant writes from typed input and the stored rows, and read back by the
//! approve. Each plan holds exactly its members, with their JSON types; a
//! stored plan of any other shape is [`super::ApprovalError::PlanIntegrity`]
//! at the approve.
//!
//! The approver sees what it approves in the plan alone: an instance
//! `security_admin` cannot read a grant, a binding or a tenant's principal
//! (the lead, 2026-12-19, with OQ-WR-1). So a plan carries the stored
//! objects its write depends on, each with its revision: a create the
//! stored bindings of `allowed_binding_ids`, the resource servers of
//! `resource_server_ids` and the service principal `target_service_id`
//! names (`null` for a direct grant); an update the stored values of the
//! members it changes (`prior`, beside `changed`); a delete the stored
//! grant; a list addition the stored grant and the stored object it adds
//! (a binding addition the binding, an audience addition the assignment of
//! the resource server to the tenant). A stored object is the object as
//! its read renders it (members named as the registry's fields, times as
//! integer microseconds since the Unix epoch, enumerations by their stored
//! names), but for its free-form JSON: a grant's `resource_constraints`,
//! in the new members, in `prior` and in a stored grant, and the
//! `constraint_versions` of a resource server and of an assignment are
//! stored as their JSON text (a JSON string, `serde_json`'s compact form,
//! members sorted byte-wise), as a source plan stores `proof_bounds`
//! ([`super::source_plan`]): the canonical digest accepts no number but an
//! `i64`, and such JSON may hold any number. A binding's
//! `claim_match_policy`, a map of strings, stays an object; `valid_until`
//! is integer microseconds or `null`.
//!
//! The expected revision is the envelope's (`expected_revision`: 0 for a
//! create, the grant's for an update, a delete or a list addition), not a
//! member: a list addition's stored grant carries it as its `revision`. The
//! tenant is the operation's, not a member either; the stored objects of a
//! tenant name it. Whether the stored objects still are what the plan
//! carries is the approve's check: another revision is a moved object (409
//! `not_approvable`), the plan's revision with other content
//! [`super::ApprovalError::PlanIntegrity`] (a revision has one content, so
//! only a plan written outside the service can differ).
//!
//! [`PLAN_ALLOWED_BINDING_IDS`] and [`PLAN_BINDING_ID`] are the members
//! through which an open operation references a binding: the binding
//! delete's reference check (`crate::admin::workload`,
//! `lock_unreferenced_binding`) reads them by these constants, so a rename
//! here renames the check's member too.

use std::time::SystemTime;

use serde_json::Value;

use super::PLAN_REQUESTER_CREDENTIAL_ID;
use super::digest::{from_microseconds, microseconds_since_epoch};
// The ID rule of the operator plans: non-empty, at most the `0005` bound.
use super::operator_plan::id;
use crate::persistence::registry::{
    ActivationState, AudienceTenantAssignment, EARLIEST_MICROSECONDS, GrantMode, JsonObject,
    LATEST_MICROSECONDS, NewServiceGrant, Principal, PrincipalBinding, ResourceServer,
    ServiceGrant, ServiceGrantChanges, Status, floor_to_microsecond,
};

/// The member of a `service_grant_create` plan that lists the bindings the
/// grant allows, an array of binding IDs.
pub(crate) const PLAN_ALLOWED_BINDING_IDS: &str = "allowed_binding_ids";

/// The member of a `service_grant_binding_add` plan ([`BindingAddPlan`])
/// that names the binding it adds. The plans of the three binding kinds
/// ([`super::binding_plan`]) name the binding they write by it too; the
/// reference check reads it only in a `service_grant_binding_add`'s plan,
/// by kind, so a binding's own pending update or delete is no reference.
pub(crate) const PLAN_BINDING_ID: &str = "binding_id";

const GRANT_ID: &str = "grant_id";
const ID: &str = "id";
const TENANT_ID: &str = "tenant_id";
const NAME: &str = "name";
const ACTOR_PRINCIPAL_ID: &str = "actor_principal_id";
const TARGET_SERVICE_ID: &str = "target_service_id";
const MODE: &str = "mode";
const SCOPES: &str = "scopes";
const DEFAULT_SCOPES: &str = "default_scopes";
const RESOURCE_CONSTRAINTS: &str = "resource_constraints";
const MAX_TTL: &str = "max_ttl";
const VALID_UNTIL: &str = "valid_until";
const STATUS: &str = "status";
const ACTIVATION_STATE: &str = "activation_state";
const RESOURCE_SERVER_IDS: &str = "resource_server_ids";
const REVISION: &str = "revision";
const BINDINGS: &str = "bindings";
const RESOURCE_SERVERS: &str = "resource_servers";
const SERVICE_PRINCIPAL: &str = "service_principal";
const CHANGED: &str = "changed";
const PRIOR: &str = "prior";
const GRANT: &str = "grant";
const TRUST_SOURCE_ID: &str = "trust_source_id";
const PROFILE: &str = "profile";
const CLAIM_MATCH_POLICY: &str = "claim_match_policy";
const WORKLOAD_PRINCIPAL_ID: &str = "workload_principal_id";
const AUDIENCE: &str = "audience";
const ALLOWED_PROFILES: &str = "allowed_profiles";
const CONSTRAINT_VERSIONS: &str = "constraint_versions";
const KIND: &str = "kind";
const CREATED_AT: &str = "created_at";
const BINDING: &str = "binding";
const RESOURCE_SERVER_ID: &str = "resource_server_id";
const ASSIGNMENT: &str = "assignment";
const ALLOWED_SCOPES: &str = "allowed_scopes";

/// The eight mutable members of a grant ([`ServiceGrantChanges`]), sorted
/// byte-wise: the names an update plan's `changed` may hold.
pub(crate) const CHANGE_MEMBERS: [&str; 8] = [
    ACTIVATION_STATE,
    DEFAULT_SCOPES,
    MAX_TTL,
    NAME,
    RESOURCE_CONSTRAINTS,
    SCOPES,
    STATUS,
    VALID_UNTIL,
];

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

/// `time` as whole microseconds since the Unix epoch, floored, when the
/// registry can store it (the `0007` range); `None` otherwise.
fn micros(time: SystemTime) -> Option<i64> {
    microseconds_since_epoch(time)
        .filter(|micros| (EARLIEST_MICROSECONDS..=LATEST_MICROSECONDS).contains(micros))
}

/// An integer of the `0007` range, or `None`.
fn read_micros(value: &Value) -> Option<i64> {
    value
        .as_i64()
        .filter(|micros| (EARLIEST_MICROSECONDS..=LATEST_MICROSECONDS).contains(micros))
}

/// An integer of the `0007` range or `null`, or `None` (another value)
/// wrapped in the outer `Option`.
fn read_optional_micros(value: &Value) -> Option<Option<i64>> {
    match value {
        Value::Null => Some(None),
        value => Some(Some(read_micros(value)?)),
    }
}

/// The compact JSON text of an object (see the module docs).
fn object_text(object: &JsonObject) -> String {
    Value::Object(object.clone()).to_string()
}

/// The object a text holds, or `None`.
fn read_object_text(value: &Value) -> Option<JsonObject> {
    serde_json::from_str(value.as_str()?).ok()
}

/// Whether `object`, written as a plan writes it ([`object_text`]), reads
/// back through the reader the approve uses ([`read_object_text`]). False
/// for an object nested to `serde_json`'s recursion limit (128 levels,
/// the object itself the first) or deeper: a library caller can build one,
/// but no plan could hold it, and no strict reader could read it back once
/// stored. The admin routes parse a body with that same limit.
pub(crate) fn readable_in_plan(object: &JsonObject) -> bool {
    read_object_text(&Value::String(object_text(object))).is_some()
}

/// A revision: an integer of at least 1.
fn read_revision(value: &Value) -> Option<i64> {
    value.as_i64().filter(|revision| *revision >= 1)
}

/// The JSON object `value` is, or `None`.
fn read_object(value: &Value) -> Option<&JsonObject> {
    value.as_object()
}

/// The stored binding as a plan carries it (see the module docs).
pub(crate) fn binding_object(binding: &PrincipalBinding) -> JsonObject {
    let policy = binding
        .claim_match_policy
        .iter()
        .map(|(claim, value)| (claim.clone(), Value::String(value.clone())))
        .collect();
    JsonObject::from_iter([
        (ID.into(), Value::String(binding.id.clone())),
        (TENANT_ID.into(), Value::String(binding.tenant_id.clone())),
        (NAME.into(), Value::String(binding.name.clone())),
        (
            TRUST_SOURCE_ID.into(),
            Value::String(binding.trust_source_id.clone()),
        ),
        (
            PROFILE.into(),
            Value::String(binding.profile.as_str().into()),
        ),
        (CLAIM_MATCH_POLICY.into(), Value::Object(policy)),
        (
            WORKLOAD_PRINCIPAL_ID.into(),
            Value::String(binding.workload_principal_id.clone()),
        ),
        (STATUS.into(), Value::String(binding.status.as_str().into())),
        (REVISION.into(), Value::from(binding.revision)),
    ])
}

/// A stored binding of a plan, or `None` when `object` is not exactly
/// what [`binding_object`] renders. A binding delete's plan
/// ([`super::binding_plan`]) reads its binding with it too.
pub(crate) fn read_binding(object: &JsonObject) -> Option<PrincipalBinding> {
    let text = |name: &str| object.get(name)?.as_str().map(str::to_owned);
    let claim_match_policy = read_object(object.get(CLAIM_MATCH_POLICY)?)?
        .iter()
        .map(|(claim, value)| Some((claim.clone(), value.as_str()?.to_owned())))
        .collect::<Option<_>>()?;
    let binding = PrincipalBinding {
        id: text(ID)?,
        tenant_id: text(TENANT_ID)?,
        name: text(NAME)?,
        trust_source_id: text(TRUST_SOURCE_ID)?,
        profile: text(PROFILE)?.parse().ok()?,
        claim_match_policy,
        workload_principal_id: text(WORKLOAD_PRINCIPAL_ID)?,
        status: text(STATUS)?.parse().ok()?,
        revision: read_revision(object.get(REVISION)?)?,
    };
    (binding_object(&binding) == *object).then_some(binding)
}

/// The stored resource server as a plan carries it, `constraint_versions`
/// as its JSON text (see the module docs).
pub(crate) fn resource_server_object(server: &ResourceServer) -> JsonObject {
    let profiles = server
        .allowed_profiles
        .iter()
        .map(|profile| Value::String(profile.as_str().into()))
        .collect();
    JsonObject::from_iter([
        (ID.into(), Value::String(server.id.clone())),
        (AUDIENCE.into(), Value::String(server.audience.clone())),
        (NAME.into(), Value::String(server.name.clone())),
        (ALLOWED_PROFILES.into(), Value::Array(profiles)),
        (SCOPES.into(), texts(&server.scopes)),
        (
            CONSTRAINT_VERSIONS.into(),
            Value::String(Value::Array(server.constraint_versions.clone()).to_string()),
        ),
        (STATUS.into(), Value::String(server.status.as_str().into())),
        (REVISION.into(), Value::from(server.revision)),
    ])
}

/// A stored resource server of a plan, or `None` when `object` is not
/// exactly what [`resource_server_object`] renders.
fn read_resource_server(object: &JsonObject) -> Option<ResourceServer> {
    let text = |name: &str| object.get(name)?.as_str().map(str::to_owned);
    let allowed_profiles = read_texts(object.get(ALLOWED_PROFILES)?)?
        .iter()
        .map(|profile| profile.parse().ok())
        .collect::<Option<_>>()?;
    let constraint_versions =
        serde_json::from_str(object.get(CONSTRAINT_VERSIONS)?.as_str()?).ok()?;
    let server = ResourceServer {
        id: text(ID)?,
        audience: text(AUDIENCE)?,
        name: text(NAME)?,
        allowed_profiles,
        scopes: read_texts(object.get(SCOPES)?)?,
        constraint_versions,
        status: text(STATUS)?.parse().ok()?,
        revision: read_revision(object.get(REVISION)?)?,
    };
    (resource_server_object(&server) == *object).then_some(server)
}

/// The stored audience tenant assignment as a plan carries it,
/// `constraint_versions` as its JSON text, as [`resource_server_object`]
/// writes a resource server's.
pub(crate) fn assignment_object(assignment: &AudienceTenantAssignment) -> JsonObject {
    let profiles = assignment
        .allowed_profiles
        .iter()
        .map(|profile| Value::String(profile.as_str().into()))
        .collect();
    JsonObject::from_iter([
        (ID.into(), Value::String(assignment.id.clone())),
        (
            RESOURCE_SERVER_ID.into(),
            Value::String(assignment.resource_server_id.clone()),
        ),
        (
            TENANT_ID.into(),
            Value::String(assignment.tenant_id.clone()),
        ),
        (ALLOWED_PROFILES.into(), Value::Array(profiles)),
        (ALLOWED_SCOPES.into(), texts(&assignment.allowed_scopes)),
        (
            CONSTRAINT_VERSIONS.into(),
            Value::String(Value::Array(assignment.constraint_versions.clone()).to_string()),
        ),
        (
            STATUS.into(),
            Value::String(assignment.status.as_str().into()),
        ),
        (REVISION.into(), Value::from(assignment.revision)),
    ])
}

/// A stored assignment of a plan, or `None` when `object` is not exactly
/// what [`assignment_object`] renders.
fn read_assignment(object: &JsonObject) -> Option<AudienceTenantAssignment> {
    let text = |name: &str| object.get(name)?.as_str().map(str::to_owned);
    let allowed_profiles = read_texts(object.get(ALLOWED_PROFILES)?)?
        .iter()
        .map(|profile| profile.parse().ok())
        .collect::<Option<_>>()?;
    let constraint_versions =
        serde_json::from_str(object.get(CONSTRAINT_VERSIONS)?.as_str()?).ok()?;
    let assignment = AudienceTenantAssignment {
        id: text(ID)?,
        resource_server_id: text(RESOURCE_SERVER_ID)?,
        tenant_id: text(TENANT_ID)?,
        allowed_profiles,
        allowed_scopes: read_texts(object.get(ALLOWED_SCOPES)?)?,
        constraint_versions,
        status: text(STATUS)?.parse().ok()?,
        revision: read_revision(object.get(REVISION)?)?,
    };
    (assignment_object(&assignment) == *object).then_some(assignment)
}

/// The stored principal as a plan carries it, or `None` when its
/// `created_at` is outside the `0007` range (a row the registry reads never
/// is).
pub(crate) fn principal_object(principal: &Principal) -> Option<JsonObject> {
    Some(JsonObject::from_iter([
        (ID.into(), Value::String(principal.id.clone())),
        (TENANT_ID.into(), Value::String(principal.tenant_id.clone())),
        (KIND.into(), Value::String(principal.kind.as_str().into())),
        (NAME.into(), Value::String(principal.name.clone())),
        (
            STATUS.into(),
            Value::String(principal.status.as_str().into()),
        ),
        (
            CREATED_AT.into(),
            Value::from(micros(principal.created_at)?),
        ),
        (REVISION.into(), Value::from(principal.revision)),
    ]))
}

/// A stored principal of a plan, or `None` when `object` is not exactly
/// what [`principal_object`] renders. A binding create's plan
/// ([`super::binding_plan`]) reads its workload principal with it too.
pub(crate) fn read_principal(object: &JsonObject) -> Option<Principal> {
    let text = |name: &str| object.get(name)?.as_str().map(str::to_owned);
    let principal = Principal {
        id: text(ID)?,
        tenant_id: text(TENANT_ID)?,
        kind: text(KIND)?.parse().ok()?,
        name: text(NAME)?,
        status: text(STATUS)?.parse().ok()?,
        created_at: from_microseconds(read_micros(object.get(CREATED_AT)?)?)?,
        revision: read_revision(object.get(REVISION)?)?,
    };
    (principal_object(&principal).as_ref() == Some(object)).then_some(principal)
}

/// The stored grant as a plan carries it, `resource_constraints` as its
/// JSON text, or `None` when its `valid_until` is outside the `0007` range
/// (a row the registry reads never is).
pub(crate) fn grant_object(grant: &ServiceGrant) -> Option<JsonObject> {
    let mut object = JsonObject::from_iter([
        (ID.into(), Value::String(grant.id.clone())),
        (TENANT_ID.into(), Value::String(grant.tenant_id.clone())),
        (
            ACTOR_PRINCIPAL_ID.into(),
            Value::String(grant.actor_principal_id.clone()),
        ),
        (
            TARGET_SERVICE_ID.into(),
            optional_text(grant.target_service_id.as_ref()),
        ),
        (MODE.into(), Value::String(grant.mode.as_str().into())),
        (
            PLAN_ALLOWED_BINDING_IDS.into(),
            texts(&grant.allowed_binding_ids),
        ),
        (
            RESOURCE_SERVER_IDS.into(),
            texts(&grant.resource_server_ids),
        ),
        (REVISION.into(), Value::from(grant.revision)),
    ]);
    Mutable::of_grant(grant)?.insert_into(&mut object);
    Some(object)
}

/// A stored grant of a plan, or `None` when `object` is not exactly what
/// [`grant_object`] renders.
fn read_grant(object: &JsonObject) -> Option<ServiceGrant> {
    let text = |name: &str| object.get(name)?.as_str().map(str::to_owned);
    let mutable = Mutable::from_object(object)?;
    let grant = ServiceGrant {
        id: text(ID)?,
        tenant_id: text(TENANT_ID)?,
        name: mutable.name.clone(),
        actor_principal_id: text(ACTOR_PRINCIPAL_ID)?,
        target_service_id: read_optional_text(object.get(TARGET_SERVICE_ID)?)?,
        mode: text(MODE)?.parse().ok()?,
        scopes: mutable.scopes.clone(),
        default_scopes: mutable.default_scopes.clone(),
        resource_constraints: serde_json::from_str(&mutable.resource_constraints).ok()?,
        max_ttl: mutable.max_ttl,
        valid_until: match mutable.valid_until {
            None => None,
            Some(micros) => Some(from_microseconds(micros)?),
        },
        status: mutable.status,
        activation_state: mutable.activation_state,
        allowed_binding_ids: read_texts(object.get(PLAN_ALLOWED_BINDING_IDS)?)?,
        resource_server_ids: read_texts(object.get(RESOURCE_SERVER_IDS)?)?,
        revision: read_revision(object.get(REVISION)?)?,
    };
    (grant_object(&grant).as_ref() == Some(object)).then_some(grant)
}

/// The eight mutable members of a grant, as a plan holds them:
/// `resource_constraints` as its JSON text, `valid_until` as microseconds.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Mutable {
    name: String,
    scopes: Vec<String>,
    default_scopes: Option<Vec<String>>,
    /// The compact JSON text of an object (see the module docs).
    resource_constraints: String,
    max_ttl: i32,
    valid_until: Option<i64>,
    status: Status,
    activation_state: ActivationState,
}

impl Mutable {
    /// The members of `changes`, or `None` when its `valid_until` is
    /// outside the `0007` range.
    fn of_changes(changes: &ServiceGrantChanges) -> Option<Self> {
        Some(Self {
            name: changes.name.clone(),
            scopes: changes.scopes.clone(),
            default_scopes: changes.default_scopes.clone(),
            resource_constraints: object_text(&changes.resource_constraints),
            max_ttl: changes.max_ttl,
            valid_until: match changes.valid_until {
                None => None,
                Some(time) => Some(micros(time)?),
            },
            status: changes.status,
            activation_state: changes.activation_state,
        })
    }

    /// The stored members of `grant`, as [`Self::of_changes`].
    fn of_grant(grant: &ServiceGrant) -> Option<Self> {
        Self::of_changes(&ServiceGrantChanges {
            name: grant.name.clone(),
            scopes: grant.scopes.clone(),
            default_scopes: grant.default_scopes.clone(),
            resource_constraints: grant.resource_constraints.clone(),
            max_ttl: grant.max_ttl,
            valid_until: grant.valid_until,
            status: grant.status,
            activation_state: grant.activation_state,
        })
    }

    /// The members, each under its name, in [`CHANGE_MEMBERS`]' order.
    fn members(&self) -> [(&'static str, Value); 8] {
        [
            (
                ACTIVATION_STATE,
                Value::String(self.activation_state.as_str().into()),
            ),
            (
                DEFAULT_SCOPES,
                self.default_scopes.as_deref().map_or(Value::Null, texts),
            ),
            (MAX_TTL, Value::from(self.max_ttl)),
            (NAME, Value::String(self.name.clone())),
            (
                RESOURCE_CONSTRAINTS,
                Value::String(self.resource_constraints.clone()),
            ),
            (SCOPES, texts(&self.scopes)),
            (STATUS, Value::String(self.status.as_str().into())),
            (
                VALID_UNTIL,
                self.valid_until.map_or(Value::Null, Value::from),
            ),
        ]
    }

    fn insert_into(&self, object: &mut JsonObject) {
        for (name, value) in self.members() {
            object.insert(name.into(), value);
        }
    }

    /// The eight members of `object`, with their types, or `None`:
    /// `max_ttl` in the `i32` range, `resource_constraints` the compact JSON
    /// text of an object exactly as [`object_text`] writes it (keys sorted,
    /// no whitespace, numbers as written back), as [`read_binding`] and
    /// [`read_grant`] require their objects to be rendered, `valid_until` in
    /// the `0007` range.
    fn from_object(object: &JsonObject) -> Option<Self> {
        let text = |name: &str| object.get(name)?.as_str().map(str::to_owned);
        let default_scopes = match object.get(DEFAULT_SCOPES)? {
            Value::Null => None,
            value => Some(read_texts(value)?),
        };
        let resource_constraints = object.get(RESOURCE_CONSTRAINTS)?;
        let parsed = read_object_text(resource_constraints)?;
        let resource_constraints = resource_constraints.as_str()?;
        if object_text(&parsed) != resource_constraints {
            return None;
        }
        Some(Self {
            name: text(NAME)?,
            scopes: read_texts(object.get(SCOPES)?)?,
            default_scopes,
            resource_constraints: resource_constraints.to_owned(),
            max_ttl: i32::try_from(object.get(MAX_TTL)?.as_i64()?).ok()?,
            valid_until: read_optional_micros(object.get(VALID_UNTIL)?)?,
            status: text(STATUS)?.parse().ok()?,
            activation_state: text(ACTIVATION_STATE)?.parse().ok()?,
        })
    }

    /// The changes to write; `None` only for members whose
    /// `resource_constraints` is not an object or whose `valid_until`
    /// `SystemTime` cannot hold, which [`Self::from_object`] never returns.
    fn to_changes(&self) -> Option<ServiceGrantChanges> {
        Some(ServiceGrantChanges {
            name: self.name.clone(),
            scopes: self.scopes.clone(),
            default_scopes: self.default_scopes.clone(),
            resource_constraints: serde_json::from_str(&self.resource_constraints).ok()?,
            max_ttl: self.max_ttl,
            valid_until: match self.valid_until {
                None => None,
                Some(micros) => Some(from_microseconds(micros)?),
            },
            status: self.status,
            activation_state: self.activation_state,
        })
    }
}

/// The IDs of `ids` without repeats, sorted byte-wise: the IDs of the
/// stored objects a create plan carries for a list member.
fn distinct_sorted(ids: &[String]) -> Vec<String> {
    let mut ids = ids.to_vec();
    ids.sort_unstable_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    ids.dedup();
    ids
}

/// The stored objects a create plan carries, read at the request: the
/// bindings of `allowed_binding_ids` and the resource servers of
/// `resource_server_ids`, each once, and the service principal of
/// `target_service_id`, if any.
pub(crate) struct CreateReferences<'a> {
    pub(crate) bindings: &'a [PrincipalBinding],
    pub(crate) resource_servers: &'a [ResourceServer],
    pub(crate) service_principal: Option<&'a Principal>,
}

/// The plan of a `service_grant_create`: the requester's credential, the
/// grant's generated ID, the thirteen members of the new grant but its
/// tenant (the operation's), and the stored objects of
/// [`CreateReferences`], eighteen members in all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CreateGrantPlan {
    pub(crate) requester_credential_id: String,
    pub(crate) grant_id: String,
    mutable: Mutable,
    pub(crate) actor_principal_id: String,
    pub(crate) target_service_id: Option<String>,
    pub(crate) mode: GrantMode,
    pub(crate) allowed_binding_ids: Vec<String>,
    pub(crate) resource_server_ids: Vec<String>,
    /// [`binding_object`] of each stored binding, by ID byte-wise.
    pub(crate) bindings: Vec<JsonObject>,
    /// [`resource_server_object`] of each resource server, by ID byte-wise.
    pub(crate) resource_servers: Vec<JsonObject>,
    /// [`principal_object`] of the service principal, `None` for a direct
    /// grant.
    pub(crate) service_principal: Option<JsonObject>,
}

impl CreateGrantPlan {
    /// The plan of a create of `new` by the credential
    /// `requester_credential_id`, carrying `stored`; `None` when a time is
    /// outside the `0007` range (the input's `valid_until`; a stored row's
    /// never is).
    pub(crate) fn new(
        requester_credential_id: &str,
        new: &NewServiceGrant,
        stored: &CreateReferences<'_>,
    ) -> Option<Self> {
        let mutable = Mutable::of_changes(&ServiceGrantChanges {
            name: new.name.clone(),
            scopes: new.scopes.clone(),
            default_scopes: new.default_scopes.clone(),
            resource_constraints: new.resource_constraints.clone(),
            max_ttl: new.max_ttl,
            valid_until: new.valid_until,
            status: new.status,
            activation_state: new.activation_state,
        })?;
        let mut bindings: Vec<JsonObject> = stored.bindings.iter().map(binding_object).collect();
        bindings.sort_unstable_by(|a, b| object_id(a).cmp(object_id(b)));
        let mut resource_servers: Vec<JsonObject> = stored
            .resource_servers
            .iter()
            .map(resource_server_object)
            .collect();
        resource_servers.sort_unstable_by(|a, b| object_id(a).cmp(object_id(b)));
        let service_principal = match stored.service_principal {
            None => None,
            Some(principal) => Some(principal_object(principal)?),
        };
        Some(Self {
            requester_credential_id: requester_credential_id.into(),
            grant_id: new.id.clone(),
            mutable,
            actor_principal_id: new.actor_principal_id.clone(),
            target_service_id: new.target_service_id.clone(),
            mode: new.mode,
            allowed_binding_ids: new.allowed_binding_ids.clone(),
            resource_server_ids: new.resource_server_ids.clone(),
            bindings,
            resource_servers,
            service_principal,
        })
    }

    pub(crate) fn to_plan(&self) -> JsonObject {
        let objects = |objects: &[JsonObject]| {
            Value::Array(objects.iter().cloned().map(Value::Object).collect())
        };
        let mut plan = JsonObject::from_iter([
            (
                PLAN_REQUESTER_CREDENTIAL_ID.into(),
                Value::String(self.requester_credential_id.clone()),
            ),
            (GRANT_ID.into(), Value::String(self.grant_id.clone())),
            (
                ACTOR_PRINCIPAL_ID.into(),
                Value::String(self.actor_principal_id.clone()),
            ),
            (
                TARGET_SERVICE_ID.into(),
                optional_text(self.target_service_id.as_ref()),
            ),
            (MODE.into(), Value::String(self.mode.as_str().into())),
            (
                PLAN_ALLOWED_BINDING_IDS.into(),
                texts(&self.allowed_binding_ids),
            ),
            (RESOURCE_SERVER_IDS.into(), texts(&self.resource_server_ids)),
            (BINDINGS.into(), objects(&self.bindings)),
            (RESOURCE_SERVERS.into(), objects(&self.resource_servers)),
            (
                SERVICE_PRINCIPAL.into(),
                self.service_principal
                    .clone()
                    .map_or(Value::Null, Value::Object),
            ),
        ]);
        self.mutable.insert_into(&mut plan);
        plan
    }

    /// The plan of a stored create, or `None` when it is not exactly the
    /// eighteen members with their types, or when its stored objects are
    /// not exactly one rendered object per ID it names, by ID byte-wise: a
    /// binding per distinct `allowed_binding_ids` member, a resource server
    /// per distinct `resource_server_ids` member, and a service principal
    /// exactly when `target_service_id` is set, with that ID.
    pub(crate) fn from_plan(plan: &JsonObject) -> Option<Self> {
        if plan.len() != 18 {
            return None;
        }
        let text = |name: &str| plan.get(name)?.as_str().map(str::to_owned);
        let allowed_binding_ids = read_texts(plan.get(PLAN_ALLOWED_BINDING_IDS)?)?;
        let resource_server_ids = read_texts(plan.get(RESOURCE_SERVER_IDS)?)?;
        let target_service_id = read_optional_text(plan.get(TARGET_SERVICE_ID)?)?;
        let bindings = read_objects(plan.get(BINDINGS)?, |object| {
            read_binding(object).map(|binding| binding.id)
        })?;
        let resource_servers = read_objects(plan.get(RESOURCE_SERVERS)?, |object| {
            read_resource_server(object).map(|server| server.id)
        })?;
        let service_principal = match plan.get(SERVICE_PRINCIPAL)? {
            Value::Null => None,
            Value::Object(object) => Some((read_principal(object)?.id, object.clone())),
            _ => return None,
        };
        let ids = |objects: &[(String, JsonObject)]| {
            objects.iter().map(|(id, _)| id.clone()).collect::<Vec<_>>()
        };
        if ids(&bindings) != distinct_sorted(&allowed_binding_ids)
            || ids(&resource_servers) != distinct_sorted(&resource_server_ids)
            || service_principal.as_ref().map(|(id, _)| id) != target_service_id.as_ref()
        {
            return None;
        }
        let objects = |objects: Vec<(String, JsonObject)>| {
            objects.into_iter().map(|(_, object)| object).collect()
        };
        Some(Self {
            requester_credential_id: text(PLAN_REQUESTER_CREDENTIAL_ID)?,
            grant_id: id(plan, GRANT_ID)?,
            mutable: Mutable::from_object(plan)?,
            actor_principal_id: text(ACTOR_PRINCIPAL_ID)?,
            target_service_id,
            mode: text(MODE)?.parse().ok()?,
            allowed_binding_ids,
            resource_server_ids,
            bindings: objects(bindings),
            resource_servers: objects(resource_servers),
            service_principal: service_principal.map(|(_, object)| object),
        })
    }

    /// The grant to create in `tenant_id`; `None` only for a plan
    /// [`Self::from_plan`] never returns.
    pub(crate) fn to_new(&self, tenant_id: &str) -> Option<NewServiceGrant> {
        let changes = self.mutable.to_changes()?;
        Some(NewServiceGrant {
            id: self.grant_id.clone(),
            tenant_id: tenant_id.into(),
            name: changes.name,
            actor_principal_id: self.actor_principal_id.clone(),
            target_service_id: self.target_service_id.clone(),
            mode: self.mode,
            scopes: changes.scopes,
            default_scopes: changes.default_scopes,
            resource_constraints: changes.resource_constraints,
            max_ttl: changes.max_ttl,
            valid_until: changes.valid_until,
            status: changes.status,
            activation_state: changes.activation_state,
            allowed_binding_ids: self.allowed_binding_ids.clone(),
            resource_server_ids: self.resource_server_ids.clone(),
        })
    }
}

/// The `id` member of a rendered object (every one has it).
fn object_id(object: &JsonObject) -> &[u8] {
    object
        .get(ID)
        .and_then(Value::as_str)
        .unwrap_or("")
        .as_bytes()
}

/// An array of rendered objects, each read by `read` to its ID, strictly
/// ascending by ID byte-wise; `None` otherwise.
fn read_objects(
    value: &Value,
    read: impl Fn(&JsonObject) -> Option<String>,
) -> Option<Vec<(String, JsonObject)>> {
    let objects = value
        .as_array()?
        .iter()
        .map(|item| {
            let object = read_object(item)?;
            Some((read(object)?, object.clone()))
        })
        .collect::<Option<Vec<_>>>()?;
    objects
        .windows(2)
        .all(|pair| pair[0].0.as_bytes() < pair[1].0.as_bytes())
        .then_some(objects)
}

/// The members of `changes` whose value differs from `stored`'s, sorted
/// byte-wise: an update plan's `changed`. The `jsonb` members are not
/// compared here: `json_equal` holds the database's `jsonb` equality of the
/// stored `scopes`, `default_scopes` and `resource_constraints` with the
/// changes' (`crate::admin::workload`'s classification, which ignores key
/// order and compares numbers by value); the others are compared in Rust,
/// `valid_until` floored to a whole microsecond as the registry stores it.
pub(crate) fn changed_members(
    stored: &ServiceGrant,
    changes: &ServiceGrantChanges,
    json_equal: GrantJsonEqual,
) -> Vec<&'static str> {
    let floor = |time: Option<SystemTime>| time.map(floor_to_microsecond);
    let differs = [
        (
            ACTIVATION_STATE,
            stored.activation_state != changes.activation_state,
        ),
        (DEFAULT_SCOPES, !json_equal.default_scopes),
        (MAX_TTL, stored.max_ttl != changes.max_ttl),
        (NAME, stored.name != changes.name),
        (RESOURCE_CONSTRAINTS, !json_equal.resource_constraints),
        (SCOPES, !json_equal.scopes),
        (STATUS, stored.status != changes.status),
        (
            VALID_UNTIL,
            floor(stored.valid_until) != floor(changes.valid_until),
        ),
    ];
    differs
        .into_iter()
        .filter_map(|(name, differs)| differs.then_some(name))
        .collect()
}

/// Whether the stored `jsonb` members of a grant equal an update's, under
/// `jsonb` equality (see [`changed_members`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct GrantJsonEqual {
    pub(crate) scopes: bool,
    pub(crate) default_scopes: bool,
    pub(crate) resource_constraints: bool,
}

/// The plan of a `service_grant_update`: the requester's credential, the
/// grant's ID, its eight new mutable members, `changed` and `prior` (the
/// stored values of the members `changed` names, as the new ones are
/// encoded), twelve members in all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UpdateGrantPlan {
    pub(crate) requester_credential_id: String,
    pub(crate) grant_id: String,
    mutable: Mutable,
    /// The members that differed from the stored row at the request,
    /// sorted byte-wise, without repeats.
    pub(crate) changed: Vec<String>,
    /// The stored value of each member of `changed`, and no other.
    pub(crate) prior: JsonObject,
}

/// The stored values of the members `changed` names: the `prior` of an
/// update plan, or `None` when the stored `valid_until` is outside the
/// `0007` range (a row the registry reads never is).
pub(crate) fn prior_members(stored: &ServiceGrant, changed: &[&str]) -> Option<JsonObject> {
    Some(
        Mutable::of_grant(stored)?
            .members()
            .into_iter()
            .filter(|(name, _)| changed.contains(name))
            .map(|(name, value)| (name.to_owned(), value))
            .collect(),
    )
}

impl UpdateGrantPlan {
    /// The plan of an update of the grant `stored` to `changes` by the
    /// credential `requester_credential_id`, where `json_equal` is as for
    /// [`changed_members`]; `None` when a `valid_until` is outside the
    /// `0007` range (the changes'; a stored row's never is).
    pub(crate) fn new(
        requester_credential_id: &str,
        stored: &ServiceGrant,
        changes: &ServiceGrantChanges,
        json_equal: GrantJsonEqual,
    ) -> Option<Self> {
        let changed = changed_members(stored, changes, json_equal);
        Some(Self {
            requester_credential_id: requester_credential_id.into(),
            grant_id: stored.id.clone(),
            mutable: Mutable::of_changes(changes)?,
            prior: prior_members(stored, &changed)?,
            changed: changed.into_iter().map(str::to_owned).collect(),
        })
    }

    pub(crate) fn to_plan(&self) -> JsonObject {
        let mut plan = JsonObject::from_iter([
            (
                PLAN_REQUESTER_CREDENTIAL_ID.into(),
                Value::String(self.requester_credential_id.clone()),
            ),
            (GRANT_ID.into(), Value::String(self.grant_id.clone())),
            (CHANGED.into(), texts(&self.changed)),
            (PRIOR.into(), Value::Object(self.prior.clone())),
        ]);
        self.mutable.insert_into(&mut plan);
        plan
    }

    /// The plan of a stored update, or `None` when it is not exactly the
    /// twelve members with their types: `changed` names of
    /// [`CHANGE_MEMBERS`], sorted byte-wise without repeats, and `prior`
    /// exactly those members, each with its type.
    pub(crate) fn from_plan(plan: &JsonObject) -> Option<Self> {
        if plan.len() != 12 {
            return None;
        }
        let text = |name: &str| plan.get(name)?.as_str().map(str::to_owned);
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
        let mutable = Mutable::from_object(plan)?;
        let prior = read_object(plan.get(PRIOR)?)?.clone();
        // `prior` holds exactly the changed members, each of its type: the
        // new members with the prior ones in their place read as members.
        let mut members = JsonObject::from_iter(
            mutable
                .members()
                .map(|(name, value)| (name.to_owned(), value)),
        );
        for (name, value) in &prior {
            if !changed.contains(name) {
                return None;
            }
            members.insert(name.clone(), value.clone());
        }
        if prior.len() != changed.len() {
            return None;
        }
        Mutable::from_object(&members)?;
        Some(Self {
            requester_credential_id: text(PLAN_REQUESTER_CREDENTIAL_ID)?,
            grant_id: id(plan, GRANT_ID)?,
            mutable,
            changed,
            prior,
        })
    }

    /// The changes to write; `None` only for a plan [`Self::from_plan`]
    /// never returns.
    pub(crate) fn to_changes(&self) -> Option<ServiceGrantChanges> {
        self.mutable.to_changes()
    }
}

/// The plan of a `service_grant_delete`: the requester's credential, the
/// grant's ID and the stored grant ([`grant_object`]), three members.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DeleteGrantPlan {
    pub(crate) requester_credential_id: String,
    pub(crate) grant_id: String,
    pub(crate) grant: JsonObject,
}

impl DeleteGrantPlan {
    /// The plan of a delete of the grant `stored` by the credential
    /// `requester_credential_id`; `None` when its `valid_until` is outside
    /// the `0007` range (a row the registry reads never is).
    pub(crate) fn new(requester_credential_id: &str, stored: &ServiceGrant) -> Option<Self> {
        Some(Self {
            requester_credential_id: requester_credential_id.into(),
            grant_id: stored.id.clone(),
            grant: grant_object(stored)?,
        })
    }

    pub(crate) fn to_plan(&self) -> JsonObject {
        JsonObject::from_iter([
            (
                PLAN_REQUESTER_CREDENTIAL_ID.into(),
                Value::String(self.requester_credential_id.clone()),
            ),
            (GRANT_ID.into(), Value::String(self.grant_id.clone())),
            (GRANT.into(), Value::Object(self.grant.clone())),
        ])
    }

    /// The plan of a stored delete, or `None` when it is not exactly the
    /// three members with their types, the grant a rendered grant whose ID
    /// is `grant_id`.
    pub(crate) fn from_plan(plan: &JsonObject) -> Option<Self> {
        if plan.len() != 3 {
            return None;
        }
        let grant_id = id(plan, GRANT_ID)?;
        let grant = read_object(plan.get(GRANT)?)?;
        if read_grant(grant)?.id != grant_id {
            return None;
        }
        Some(Self {
            requester_credential_id: plan.get(PLAN_REQUESTER_CREDENTIAL_ID)?.as_str()?.into(),
            grant_id,
            grant: grant.clone(),
        })
    }
}

/// The plan of a `service_grant_binding_add`: the requester's credential,
/// the grant's ID, the binding's ID ([`PLAN_BINDING_ID`]), the stored grant
/// ([`grant_object`], at the operation's `expected_revision`) and the
/// stored binding ([`binding_object`], with its revision), five members.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BindingAddPlan {
    pub(crate) requester_credential_id: String,
    pub(crate) grant_id: String,
    pub(crate) binding_id: String,
    pub(crate) grant: JsonObject,
    pub(crate) binding: JsonObject,
}

impl BindingAddPlan {
    /// The plan of the addition of the stored `binding` to the stored grant
    /// `grant` by the credential `requester_credential_id`; `None` when the
    /// grant's `valid_until` is outside the `0007` range (a row the
    /// registry reads never is).
    pub(crate) fn new(
        requester_credential_id: &str,
        grant: &ServiceGrant,
        binding: &PrincipalBinding,
    ) -> Option<Self> {
        Some(Self {
            requester_credential_id: requester_credential_id.into(),
            grant_id: grant.id.clone(),
            binding_id: binding.id.clone(),
            grant: grant_object(grant)?,
            binding: binding_object(binding),
        })
    }

    pub(crate) fn to_plan(&self) -> JsonObject {
        JsonObject::from_iter([
            (
                PLAN_REQUESTER_CREDENTIAL_ID.into(),
                Value::String(self.requester_credential_id.clone()),
            ),
            (GRANT_ID.into(), Value::String(self.grant_id.clone())),
            (
                PLAN_BINDING_ID.into(),
                Value::String(self.binding_id.clone()),
            ),
            (GRANT.into(), Value::Object(self.grant.clone())),
            (BINDING.into(), Value::Object(self.binding.clone())),
        ])
    }

    /// The plan of a stored binding addition, or `None` when it is not
    /// exactly the five members with their types: the grant a rendered
    /// grant whose ID is `grant_id`, the binding a rendered binding whose ID
    /// is `binding_id`.
    pub(crate) fn from_plan(plan: &JsonObject) -> Option<Self> {
        if plan.len() != 5 {
            return None;
        }
        let grant_id = id(plan, GRANT_ID)?;
        let binding_id = id(plan, PLAN_BINDING_ID)?;
        let grant = read_object(plan.get(GRANT)?)?;
        let binding = read_object(plan.get(BINDING)?)?;
        if read_grant(grant)?.id != grant_id || read_binding(binding)?.id != binding_id {
            return None;
        }
        Some(Self {
            requester_credential_id: plan.get(PLAN_REQUESTER_CREDENTIAL_ID)?.as_str()?.into(),
            grant_id,
            binding_id,
            grant: grant.clone(),
            binding: binding.clone(),
        })
    }
}

/// The plan of a `service_grant_audience_add`: the requester's credential,
/// the grant's ID, the resource server's ID, the stored grant
/// ([`grant_object`], at the operation's `expected_revision`) and the
/// stored assignment of that resource server to the grant's tenant
/// ([`assignment_object`], with its revision), five members.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AudienceAddPlan {
    pub(crate) requester_credential_id: String,
    pub(crate) grant_id: String,
    pub(crate) resource_server_id: String,
    pub(crate) grant: JsonObject,
    pub(crate) assignment: JsonObject,
}

impl AudienceAddPlan {
    /// The plan of the addition of the audience of the stored `assignment`
    /// to the stored grant `grant` by the credential
    /// `requester_credential_id`; `None` when the grant's `valid_until` is
    /// outside the `0007` range (a row the registry reads never is).
    pub(crate) fn new(
        requester_credential_id: &str,
        grant: &ServiceGrant,
        assignment: &AudienceTenantAssignment,
    ) -> Option<Self> {
        Some(Self {
            requester_credential_id: requester_credential_id.into(),
            grant_id: grant.id.clone(),
            resource_server_id: assignment.resource_server_id.clone(),
            grant: grant_object(grant)?,
            assignment: assignment_object(assignment),
        })
    }

    pub(crate) fn to_plan(&self) -> JsonObject {
        JsonObject::from_iter([
            (
                PLAN_REQUESTER_CREDENTIAL_ID.into(),
                Value::String(self.requester_credential_id.clone()),
            ),
            (GRANT_ID.into(), Value::String(self.grant_id.clone())),
            (
                RESOURCE_SERVER_ID.into(),
                Value::String(self.resource_server_id.clone()),
            ),
            (GRANT.into(), Value::Object(self.grant.clone())),
            (ASSIGNMENT.into(), Value::Object(self.assignment.clone())),
        ])
    }

    /// The plan of a stored audience addition, or `None` when it is not
    /// exactly the five members with their types: the grant a rendered
    /// grant whose ID is `grant_id`, the assignment a rendered assignment
    /// of `resource_server_id` to the grant's tenant.
    pub(crate) fn from_plan(plan: &JsonObject) -> Option<Self> {
        if plan.len() != 5 {
            return None;
        }
        let grant_id = id(plan, GRANT_ID)?;
        let resource_server_id = id(plan, RESOURCE_SERVER_ID)?;
        let grant = read_object(plan.get(GRANT)?)?;
        let assignment = read_object(plan.get(ASSIGNMENT)?)?;
        let stored_grant = read_grant(grant)?;
        let stored_assignment = read_assignment(assignment)?;
        if stored_grant.id != grant_id
            || stored_assignment.resource_server_id != resource_server_id
            || stored_assignment.tenant_id != stored_grant.tenant_id
        {
            return None;
        }
        Some(Self {
            requester_credential_id: plan.get(PLAN_REQUESTER_CREDENTIAL_ID)?.as_str()?.into(),
            grant_id,
            resource_server_id,
            grant: grant.clone(),
            assignment: assignment.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::time::{Duration, UNIX_EPOCH};

    use serde_json::json;

    use super::*;
    use crate::operation::canonical_plan;
    use crate::persistence::registry::{BindingProfile, PrincipalKind, Profile};

    /// A change to a stored plan that its parse must refuse.
    type PlanEdit = Box<dyn Fn(&mut JsonObject)>;

    fn object(value: Value) -> JsonObject {
        match value {
            Value::Object(members) => members,
            other => panic!("not an object: {other}"),
        }
    }

    fn strings(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    /// A time with sub-microsecond digits, which a plan floors.
    fn at(micros: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_micros(1_790_000_000_000_000 + micros) + Duration::from_nanos(7)
    }

    /// Free-form JSON holding fractions, which the canonical digest refuses
    /// as numbers.
    fn constraints() -> JsonObject {
        object(json!({"z": {"ratio": 1.5}, "a": [1, 2.25, "x"]}))
    }

    fn binding(id: &str) -> PrincipalBinding {
        PrincipalBinding {
            id: id.into(),
            tenant_id: "ten_a".into(),
            name: format!("binding-{id}"),
            trust_source_id: "src_1".into(),
            profile: BindingProfile::GithubProduction,
            claim_match_policy: BTreeMap::from([
                ("repository".into(), "org/repo".into()),
                ("ref".into(), "refs/heads/main".into()),
            ]),
            workload_principal_id: "wld_1".into(),
            status: Status::Enabled,
            revision: 2,
        }
    }

    fn server(id: &str) -> ResourceServer {
        ResourceServer {
            id: id.into(),
            audience: format!("https://{id}.example"),
            name: format!("server-{id}"),
            allowed_profiles: vec![Profile::Wif],
            scopes: strings(&["read", "write"]),
            constraint_versions: vec![json!({"version": 1, "weight": 0.5})],
            status: Status::Enabled,
            revision: 3,
        }
    }

    fn service_principal() -> Principal {
        Principal {
            id: "svc_1".into(),
            tenant_id: "ten_a".into(),
            kind: PrincipalKind::Service,
            name: "service-1".into(),
            status: Status::Enabled,
            created_at: at(1),
            revision: 4,
        }
    }

    fn new_grant() -> NewServiceGrant {
        NewServiceGrant {
            id: "grt_1".into(),
            tenant_id: "ten_a".into(),
            name: "grant-1".into(),
            actor_principal_id: "wld_1".into(),
            target_service_id: Some("svc_1".into()),
            mode: GrantMode::Delegation,
            scopes: strings(&["read"]),
            default_scopes: Some(strings(&["read"])),
            resource_constraints: constraints(),
            max_ttl: 120,
            valid_until: Some(at(9)),
            status: Status::Enabled,
            activation_state: ActivationState::NotRequired,
            // Out of order, with a repeat: the stored objects are the
            // distinct IDs, sorted.
            allowed_binding_ids: strings(&["bnd_2", "bnd_1", "bnd_2"]),
            resource_server_ids: strings(&["rs_2", "rs_1"]),
        }
    }

    fn create_plan() -> CreateGrantPlan {
        let bindings = [binding("bnd_2"), binding("bnd_1")];
        let servers = [server("rs_2"), server("rs_1")];
        let principal = service_principal();
        let stored = CreateReferences {
            bindings: &bindings,
            resource_servers: &servers,
            service_principal: Some(&principal),
        };
        CreateGrantPlan::new("crd_1", &new_grant(), &stored).unwrap()
    }

    fn stored_grant() -> ServiceGrant {
        ServiceGrant {
            id: "grt_1".into(),
            tenant_id: "ten_a".into(),
            name: "grant-1".into(),
            actor_principal_id: "wld_1".into(),
            target_service_id: None,
            mode: GrantMode::Direct,
            scopes: strings(&["read"]),
            default_scopes: None,
            resource_constraints: constraints(),
            max_ttl: 120,
            valid_until: Some(floor_to_microsecond(at(9))),
            status: Status::Disabled,
            activation_state: ActivationState::NotRequired,
            allowed_binding_ids: strings(&["bnd_1"]),
            resource_server_ids: strings(&["rs_1"]),
            revision: 5,
        }
    }

    fn changes_of(grant: &ServiceGrant) -> ServiceGrantChanges {
        ServiceGrantChanges {
            name: grant.name.clone(),
            scopes: grant.scopes.clone(),
            default_scopes: grant.default_scopes.clone(),
            resource_constraints: grant.resource_constraints.clone(),
            max_ttl: grant.max_ttl,
            valid_until: grant.valid_until,
            status: grant.status,
            activation_state: grant.activation_state,
        }
    }

    const ALL_EQUAL: GrantJsonEqual = GrantJsonEqual {
        scopes: true,
        default_scopes: true,
        resource_constraints: true,
    };

    fn names(object: &JsonObject) -> Vec<&str> {
        object.keys().map(String::as_str).collect()
    }

    /// The members through which an open operation references a binding
    /// are the plan's: the binding delete's check reads them by these
    /// constants.
    #[test]
    fn the_referencing_members_are_named_once() {
        assert_eq!(PLAN_ALLOWED_BINDING_IDS, "allowed_binding_ids");
        assert_eq!(PLAN_BINDING_ID, "binding_id");
        let plan = create_plan().to_plan();
        assert_eq!(
            plan[PLAN_ALLOWED_BINDING_IDS],
            json!(["bnd_2", "bnd_1", "bnd_2"])
        );
    }

    /// A create plan is its eighteen members, the stored objects sorted by
    /// ID and each once, `resource_constraints` and a resource server's
    /// `constraint_versions` as their compact JSON text, so a plan holding
    /// fractions digests where the raw JSON would not; times are integer
    /// microseconds, floored; it reads back to itself.
    #[test]
    fn a_create_plan_has_its_members_and_digests() {
        let plan = create_plan();
        let stored = plan.to_plan();
        assert_eq!(
            names(&stored),
            [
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
            ]
        );
        assert_eq!(
            stored["resource_constraints"],
            json!(r#"{"a":[1,2.25,"x"],"z":{"ratio":1.5}}"#)
        );
        assert_eq!(stored["valid_until"], json!(1_790_000_000_000_009_i64));
        let ids = |member: &str| -> Vec<Value> {
            stored[member]
                .as_array()
                .unwrap()
                .iter()
                .map(|object| object["id"].clone())
                .collect()
        };
        assert_eq!(ids("bindings"), [json!("bnd_1"), json!("bnd_2")]);
        assert_eq!(ids("resource_servers"), [json!("rs_1"), json!("rs_2")]);
        let first = &stored["bindings"][0];
        assert_eq!(
            first["claim_match_policy"],
            json!({"ref": "refs/heads/main", "repository": "org/repo"})
        );
        assert_eq!(first["revision"], json!(2));
        assert_eq!(
            stored["resource_servers"][0]["constraint_versions"],
            json!(r#"[{"version":1,"weight":0.5}]"#)
        );
        assert_eq!(
            stored["service_principal"],
            json!({
                "id": "svc_1",
                "tenant_id": "ten_a",
                "kind": "service",
                "name": "service-1",
                "status": "enabled",
                "created_at": 1_790_000_000_000_001_i64,
                "revision": 4,
            })
        );
        canonical_plan(&stored).unwrap();
        // The raw constraints would not digest: the reason they are text.
        canonical_plan(&constraints()).unwrap_err();
        assert_eq!(CreateGrantPlan::from_plan(&stored), Some(plan.clone()));
        let new = plan.to_new("ten_a").unwrap();
        assert_eq!(
            new,
            NewServiceGrant {
                valid_until: Some(floor_to_microsecond(at(9))),
                ..new_grant()
            }
        );
    }

    /// A direct grant's plan carries no service principal (`null`).
    #[test]
    fn a_direct_create_plan_carries_no_service_principal() {
        let new = NewServiceGrant {
            target_service_id: None,
            mode: GrantMode::Direct,
            valid_until: None,
            ..new_grant()
        };
        let bindings = [binding("bnd_1"), binding("bnd_2")];
        let servers = [server("rs_1"), server("rs_2")];
        let stored = CreateReferences {
            bindings: &bindings,
            resource_servers: &servers,
            service_principal: None,
        };
        let plan = CreateGrantPlan::new("crd_1", &new, &stored).unwrap();
        let text = plan.to_plan();
        assert_eq!(
            (&text["service_principal"], &text["valid_until"]),
            (&Value::Null, &Value::Null)
        );
        assert_eq!(CreateGrantPlan::from_plan(&text), Some(plan));
    }

    /// A stored create plan of any other shape is refused.
    #[test]
    fn a_create_plan_of_another_shape_is_refused() {
        let good = create_plan().to_plan();
        let edits: Vec<PlanEdit> = vec![
            Box::new(|plan| {
                plan.remove("bindings");
            }),
            Box::new(|plan| {
                plan.insert("extra".into(), json!(1));
            }),
            // The raw JSON in place of its text.
            Box::new(|plan| {
                plan.insert("resource_constraints".into(), Value::Object(constraints()));
            }),
            // Text that is not an object.
            Box::new(|plan| {
                plan.insert("resource_constraints".into(), json!("[1]"));
            }),
            Box::new(|plan| {
                plan.insert("valid_until".into(), json!(1.5));
            }),
            Box::new(|plan| {
                plan.insert("max_ttl".into(), json!(i64::from(i32::MAX) + 1));
            }),
            // The stored objects out of order, or one missing.
            Box::new(|plan| {
                plan["bindings"].as_array_mut().unwrap().reverse();
            }),
            Box::new(|plan| {
                plan["resource_servers"].as_array_mut().unwrap().pop();
            }),
            // A stored object that is not exactly a rendered one.
            Box::new(|plan| {
                plan["bindings"][0]["revision"] = json!("2");
            }),
            Box::new(|plan| {
                plan["bindings"][0]["claim_match_policy"]["ref"] = json!(1);
            }),
            Box::new(|plan| {
                plan["resource_servers"][0]["constraint_versions"] = json!([]);
            }),
            Box::new(|plan| {
                plan["service_principal"]["extra"] = json!(1);
            }),
            // A service principal for no target, or another one.
            Box::new(|plan| {
                plan.insert("target_service_id".into(), Value::Null);
            }),
            Box::new(|plan| {
                plan.insert("target_service_id".into(), json!("svc_2"));
            }),
            Box::new(|plan| {
                plan.insert("service_principal".into(), json!([]));
            }),
            Box::new(|plan| {
                plan.insert("grant_id".into(), json!(""));
            }),
            Box::new(|plan| {
                plan.insert("mode".into(), json!("sideways"));
            }),
        ];
        for (n, edit) in edits.iter().enumerate() {
            let mut plan = good.clone();
            edit(&mut plan);
            assert_eq!(CreateGrantPlan::from_plan(&plan), None, "edit {n}");
        }
    }

    /// An object nested 127 levels (itself the first) reads back from a
    /// plan; one nested 128 levels, `serde_json`'s recursion limit, does
    /// not, and a plan holding it would not parse.
    #[test]
    fn a_plan_reads_back_constraints_nested_up_to_127_levels() {
        let nested = |levels: usize| {
            let mut value = Value::Object(JsonObject::new());
            for _ in 1..levels {
                value = json!({ "a": value });
            }
            object(value)
        };
        assert!(readable_in_plan(&nested(1)));
        assert!(readable_in_plan(&nested(127)));
        assert!(!readable_in_plan(&nested(128)));
        let mut plan = create_plan().to_plan();
        plan.insert(
            "resource_constraints".into(),
            Value::String(object_text(&nested(127))),
        );
        assert!(CreateGrantPlan::from_plan(&plan).is_some());
        plan.insert(
            "resource_constraints".into(),
            Value::String(object_text(&nested(128))),
        );
        assert_eq!(CreateGrantPlan::from_plan(&plan), None);
    }

    /// A create plan carries exactly one stored object per distinct ID its
    /// lists name: the IDs in another order or repeated read back, but a
    /// named ID with no stored object, or a stored object no ID names, is
    /// refused, for the bindings and the resource servers alike.
    #[test]
    fn a_create_plans_stored_objects_are_its_distinct_ids() {
        let good = create_plan().to_plan();
        for (member, ids) in [
            ("allowed_binding_ids", json!(["bnd_1", "bnd_2"])),
            (
                "allowed_binding_ids",
                json!(["bnd_2", "bnd_2", "bnd_1", "bnd_1"]),
            ),
            ("resource_server_ids", json!(["rs_1", "rs_2", "rs_1"])),
        ] {
            let mut plan = good.clone();
            plan.insert(member.into(), ids.clone());
            let read = CreateGrantPlan::from_plan(&plan);
            assert!(read.is_some(), "{member} {ids}");
        }
        for (member, ids) in [
            ("allowed_binding_ids", json!(["bnd_1"])),
            ("allowed_binding_ids", json!(["bnd_1", "bnd_2", "bnd_3"])),
            ("allowed_binding_ids", json!(["bnd_1", "bnd_3"])),
            ("resource_server_ids", json!(["rs_2"])),
            ("resource_server_ids", json!(["rs_1", "rs_2", "rs_0"])),
        ] {
            let mut plan = good.clone();
            plan.insert(member.into(), ids.clone());
            assert_eq!(CreateGrantPlan::from_plan(&plan), None, "{member} {ids}");
        }
        // A stored object twice.
        let mut plan = good.clone();
        let first = plan["bindings"][0].clone();
        plan["bindings"].as_array_mut().unwrap().insert(0, first);
        assert_eq!(CreateGrantPlan::from_plan(&plan), None);
    }

    /// A stored object reads back only when it is exactly what its renderer
    /// writes: one that parses into the type but carries another member, or
    /// a `constraint_versions` text written another way, is refused.
    #[test]
    fn a_stored_object_reads_back_only_as_rendered() {
        let rendered = binding_object(&binding("bnd_1"));
        assert_eq!(read_binding(&rendered), Some(binding("bnd_1")));
        let mut extra = rendered.clone();
        extra.insert("extra".into(), json!(1));
        assert_eq!(read_binding(&extra), None);
        let rendered = resource_server_object(&server("rs_1"));
        assert_eq!(read_resource_server(&rendered), Some(server("rs_1")));
        let mut extra = rendered.clone();
        extra.insert("extra".into(), json!(1));
        assert_eq!(read_resource_server(&extra), None);
        let mut spaced = rendered.clone();
        spaced.insert(
            "constraint_versions".into(),
            json!(r#"[{"weight": 0.5, "version": 1}]"#),
        );
        assert_eq!(read_resource_server(&spaced), None);
        let mut principal = principal_object(&service_principal()).unwrap();
        assert!(read_principal(&principal).is_some());
        principal.insert("extra".into(), json!(1));
        assert_eq!(read_principal(&principal), None);
    }

    /// `resource_constraints` reads back only as the compact text a plan
    /// writes ([`object_text`]): a text that parses to the same object but
    /// is written another way (keys out of order, whitespace, a number in
    /// another notation) is refused in a create's members, an update's new
    /// members and its `prior`, and a delete's grant.
    #[test]
    fn resource_constraints_read_back_only_as_the_plan_writes_them() {
        let canonical = r#"{"a":[1,2.25,"x"],"z":{"ratio":1.5}}"#;
        let others = [
            r#"{"z":{"ratio":1.5},"a":[1,2.25,"x"]}"#,
            r#"{"a": [1, 2.25, "x"], "z": {"ratio": 1.5}}"#,
            r#"{"a":[1,2.25,"x"],"z":{"ratio":15e-1}}"#,
            r#"{"a":[1,225e-2,"x"],"z":{"ratio":1.5}}"#,
        ];
        for other in others {
            let parsed: JsonObject = serde_json::from_str(other).unwrap();
            assert_eq!(object_text(&parsed), canonical, "{other}");
        }
        let create = create_plan().to_plan();
        assert_eq!(create["resource_constraints"], json!(canonical));
        let stored = stored_grant();
        let changes = ServiceGrantChanges {
            resource_constraints: object(json!({"ratio": 2.5})),
            ..changes_of(&stored)
        };
        let equal = GrantJsonEqual {
            resource_constraints: false,
            ..ALL_EQUAL
        };
        let update = UpdateGrantPlan::new("crd_1", &stored, &changes, equal)
            .unwrap()
            .to_plan();
        assert_eq!(update["prior"]["resource_constraints"], json!(canonical));
        let delete = DeleteGrantPlan::new("crd_1", &stored).unwrap().to_plan();
        assert!(CreateGrantPlan::from_plan(&create).is_some());
        assert!(UpdateGrantPlan::from_plan(&update).is_some());
        assert!(DeleteGrantPlan::from_plan(&delete).is_some());
        for other in others {
            let mut plan = create.clone();
            plan.insert("resource_constraints".into(), json!(other));
            assert_eq!(CreateGrantPlan::from_plan(&plan), None, "create {other}");
            let mut plan = update.clone();
            plan["prior"]["resource_constraints"] = json!(other);
            assert_eq!(UpdateGrantPlan::from_plan(&plan), None, "prior {other}");
            let mut plan = delete.clone();
            plan["grant"]["resource_constraints"] = json!(other);
            assert_eq!(DeleteGrantPlan::from_plan(&plan), None, "delete {other}");
        }
        let mut plan = update.clone();
        plan.insert("resource_constraints".into(), json!(r#"{ "ratio": 2.5 }"#));
        assert_eq!(UpdateGrantPlan::from_plan(&plan), None, "new members");
    }

    /// An update plan holds the twelve members: the new mutable members,
    /// `changed` (sorted byte-wise) and `prior`, the stored values of the
    /// changed members only, encoded as the new ones.
    #[test]
    fn an_update_plan_holds_changed_and_prior() {
        let stored = stored_grant();
        let changes = ServiceGrantChanges {
            name: "renamed".into(),
            resource_constraints: object(json!({"ratio": 2.5})),
            status: Status::Enabled,
            ..changes_of(&stored)
        };
        let equal = GrantJsonEqual {
            resource_constraints: false,
            ..ALL_EQUAL
        };
        let plan = UpdateGrantPlan::new("crd_1", &stored, &changes, equal).unwrap();
        let text = plan.to_plan();
        assert_eq!(
            names(&text),
            [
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
            ]
        );
        assert_eq!(
            text["changed"],
            json!(["name", "resource_constraints", "status"])
        );
        assert_eq!(
            text["prior"],
            json!({
                "name": "grant-1",
                "resource_constraints": r#"{"a":[1,2.25,"x"],"z":{"ratio":1.5}}"#,
                "status": "disabled",
            })
        );
        assert_eq!(text["resource_constraints"], json!(r#"{"ratio":2.5}"#));
        canonical_plan(&text).unwrap();
        assert_eq!(UpdateGrantPlan::from_plan(&text), Some(plan.clone()));
        assert_eq!(plan.to_changes(), Some(changes));
    }

    /// `changed` compares `valid_until` floored, as stored, and takes the
    /// `jsonb` members' equality from the database; an update that changes
    /// nothing has an empty `changed` and `prior`.
    #[test]
    fn changed_members_compare_as_stored() {
        let stored = stored_grant();
        let same = ServiceGrantChanges {
            valid_until: Some(at(9)),
            ..changes_of(&stored)
        };
        assert!(changed_members(&stored, &same, ALL_EQUAL).is_empty());
        let plan = UpdateGrantPlan::new("crd_1", &stored, &same, ALL_EQUAL).unwrap();
        assert_eq!((plan.changed.len(), plan.prior.len()), (0, 0));
        let later = ServiceGrantChanges {
            valid_until: Some(at(10)),
            ..changes_of(&stored)
        };
        assert_eq!(changed_members(&stored, &later, ALL_EQUAL), ["valid_until"]);
        let none = GrantJsonEqual {
            scopes: false,
            default_scopes: false,
            resource_constraints: false,
        };
        assert_eq!(
            changed_members(&stored, &changes_of(&stored), none),
            ["default_scopes", "resource_constraints", "scopes"]
        );
        let mut sorted = CHANGE_MEMBERS;
        sorted.sort_unstable_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
        assert_eq!(sorted, CHANGE_MEMBERS);
    }

    /// A stored update plan of any other shape is refused.
    #[test]
    fn an_update_plan_of_another_shape_is_refused() {
        let stored = stored_grant();
        let changes = ServiceGrantChanges {
            name: "renamed".into(),
            max_ttl: 60,
            ..changes_of(&stored)
        };
        let good = UpdateGrantPlan::new("crd_1", &stored, &changes, ALL_EQUAL)
            .unwrap()
            .to_plan();
        assert_eq!(good["changed"], json!(["max_ttl", "name"]));
        let edits: Vec<PlanEdit> = vec![
            Box::new(|plan| {
                plan.remove("prior");
            }),
            Box::new(|plan| {
                plan.insert("changed".into(), json!(["name", "max_ttl"]));
            }),
            Box::new(|plan| {
                plan.insert("changed".into(), json!(["max_ttl", "max_ttl", "name"]));
            }),
            Box::new(|plan| {
                plan.insert("changed".into(), json!(["max_ttl", "mode", "name"]));
            }),
            Box::new(|plan| {
                plan["prior"]["status"] = json!("enabled");
            }),
            Box::new(|plan| {
                plan["prior"].as_object_mut().unwrap().remove("name");
            }),
            Box::new(|plan| {
                plan["prior"]["max_ttl"] = json!("120");
            }),
            Box::new(|plan| {
                plan["prior"]["name"] = json!(null);
            }),
            Box::new(|plan| {
                plan.insert("valid_until".into(), json!(i64::MAX));
            }),
            Box::new(|plan| {
                plan.insert("prior".into(), json!([]));
            }),
        ];
        for (n, edit) in edits.iter().enumerate() {
            let mut plan = good.clone();
            edit(&mut plan);
            assert_eq!(UpdateGrantPlan::from_plan(&plan), None, "edit {n}");
        }
    }

    /// A delete plan holds the grant's ID and the stored grant, every
    /// column and both lists, `resource_constraints` as text.
    #[test]
    fn a_delete_plan_holds_the_stored_grant() {
        let stored = stored_grant();
        let plan = DeleteGrantPlan::new("crd_1", &stored).unwrap();
        let text = plan.to_plan();
        assert_eq!(
            names(&text),
            ["grant", "grant_id", "requester_credential_id"]
        );
        let grant = text["grant"].as_object().unwrap();
        assert_eq!(
            names(grant),
            [
                "activation_state",
                "actor_principal_id",
                "allowed_binding_ids",
                "default_scopes",
                "id",
                "max_ttl",
                "mode",
                "name",
                "resource_constraints",
                "resource_server_ids",
                "revision",
                "scopes",
                "status",
                "target_service_id",
                "tenant_id",
                "valid_until",
            ]
        );
        assert_eq!(
            grant["resource_constraints"],
            json!(r#"{"a":[1,2.25,"x"],"z":{"ratio":1.5}}"#)
        );
        assert_eq!(grant["revision"], json!(5));
        canonical_plan(&text).unwrap();
        assert_eq!(DeleteGrantPlan::from_plan(&text), Some(plan));
        let edits: Vec<PlanEdit> = vec![
            Box::new(|plan| {
                plan.insert("grant_id".into(), json!("grt_2"));
            }),
            Box::new(|plan| {
                plan["grant"]["extra"] = json!(1);
            }),
            Box::new(|plan| {
                plan["grant"]["resource_constraints"] = json!({});
            }),
            Box::new(|plan| {
                plan["grant"]["revision"] = json!(0);
            }),
            Box::new(|plan| {
                plan.insert("extra".into(), json!(1));
            }),
        ];
        for (n, edit) in edits.iter().enumerate() {
            let mut plan = text.clone();
            edit(&mut plan);
            assert_eq!(DeleteGrantPlan::from_plan(&plan), None, "edit {n}");
        }
    }

    fn assignment(resource_server_id: &str) -> AudienceTenantAssignment {
        AudienceTenantAssignment {
            id: format!("ata_{resource_server_id}"),
            resource_server_id: resource_server_id.into(),
            tenant_id: "ten_a".into(),
            allowed_profiles: vec![Profile::Wif],
            allowed_scopes: strings(&["read"]),
            constraint_versions: vec![json!({"weight": 0.5, "version": 1})],
            status: Status::Enabled,
            revision: 6,
        }
    }

    /// A binding addition's plan holds its five members: the grant's and
    /// the binding's IDs, the stored grant (both lists, its revision,
    /// `resource_constraints` as text) and the stored binding with its
    /// revision. It digests, though the constraints hold fractions, and
    /// reads back to itself.
    #[test]
    fn a_binding_add_plan_holds_the_grant_and_the_binding() {
        let plan = BindingAddPlan::new("crd_1", &stored_grant(), &binding("bnd_2")).unwrap();
        let text = plan.to_plan();
        assert_eq!(
            names(&text),
            [
                "binding",
                "binding_id",
                "grant",
                "grant_id",
                "requester_credential_id",
            ]
        );
        assert_eq!(
            (&text["grant_id"], &text[PLAN_BINDING_ID]),
            (&json!("grt_1"), &json!("bnd_2"))
        );
        assert_eq!(
            Value::Object(grant_object(&stored_grant()).unwrap()),
            text["grant"]
        );
        assert_eq!(text["grant"]["allowed_binding_ids"], json!(["bnd_1"]));
        assert_eq!(text["grant"]["revision"], json!(5));
        assert_eq!(
            text["grant"]["resource_constraints"],
            json!(r#"{"a":[1,2.25,"x"],"z":{"ratio":1.5}}"#)
        );
        assert_eq!(
            text["binding"],
            Value::Object(binding_object(&binding("bnd_2")))
        );
        assert_eq!(text["binding"]["revision"], json!(2));
        canonical_plan(&text).unwrap();
        assert_eq!(BindingAddPlan::from_plan(&text), Some(plan));
    }

    /// A stored binding addition plan of any other shape is refused: a
    /// member missing or extra, an ID that is not the stored object's, a
    /// stored object not exactly as rendered.
    #[test]
    fn a_binding_add_plan_of_another_shape_is_refused() {
        let good = BindingAddPlan::new("crd_1", &stored_grant(), &binding("bnd_2"))
            .unwrap()
            .to_plan();
        let edits: Vec<PlanEdit> = vec![
            Box::new(|plan| {
                plan.remove("binding");
            }),
            Box::new(|plan| {
                plan.insert("extra".into(), json!(1));
            }),
            Box::new(|plan| {
                plan.insert("binding_id".into(), json!("bnd_1"));
            }),
            Box::new(|plan| {
                plan.insert("binding_id".into(), json!(""));
            }),
            Box::new(|plan| {
                plan.insert("grant_id".into(), json!("grt_2"));
            }),
            Box::new(|plan| {
                plan.insert("requester_credential_id".into(), json!(1));
            }),
            Box::new(|plan| {
                plan["binding"]["revision"] = json!("2");
            }),
            Box::new(|plan| {
                plan["binding"]["extra"] = json!(1);
            }),
            Box::new(|plan| {
                plan["grant"]["resource_constraints"] = json!({});
            }),
            Box::new(|plan| {
                plan["grant"]
                    .as_object_mut()
                    .unwrap()
                    .remove("resource_server_ids");
            }),
            Box::new(|plan| {
                plan.insert("grant".into(), json!([]));
            }),
        ];
        for (n, edit) in edits.iter().enumerate() {
            let mut plan = good.clone();
            edit(&mut plan);
            assert_eq!(BindingAddPlan::from_plan(&plan), None, "edit {n}");
        }
    }

    /// An audience addition's plan holds its five members: the grant's and
    /// the resource server's IDs, the stored grant and the stored
    /// assignment with its revision, its `constraint_versions` as compact
    /// text (members sorted byte-wise), so a fraction there digests. It
    /// reads back to itself.
    #[test]
    fn an_audience_add_plan_holds_the_grant_and_the_assignment() {
        let plan = AudienceAddPlan::new("crd_1", &stored_grant(), &assignment("rs_2")).unwrap();
        let text = plan.to_plan();
        assert_eq!(
            names(&text),
            [
                "assignment",
                "grant",
                "grant_id",
                "requester_credential_id",
                "resource_server_id",
            ]
        );
        assert_eq!(
            (&text["grant_id"], &text["resource_server_id"]),
            (&json!("grt_1"), &json!("rs_2"))
        );
        assert_eq!(
            Value::Object(grant_object(&stored_grant()).unwrap()),
            text["grant"]
        );
        assert_eq!(
            text["assignment"],
            json!({
                "id": "ata_rs_2",
                "resource_server_id": "rs_2",
                "tenant_id": "ten_a",
                "allowed_profiles": ["wif"],
                "allowed_scopes": ["read"],
                "constraint_versions": r#"[{"version":1,"weight":0.5}]"#,
                "status": "enabled",
                "revision": 6,
            })
        );
        canonical_plan(&text).unwrap();
        assert_eq!(AudienceAddPlan::from_plan(&text), Some(plan));
    }

    /// A stored audience addition plan of any other shape is refused, an
    /// assignment of another resource server or another tenant included,
    /// and an assignment reads back only as rendered.
    #[test]
    fn an_audience_add_plan_of_another_shape_is_refused() {
        let good = AudienceAddPlan::new("crd_1", &stored_grant(), &assignment("rs_2"))
            .unwrap()
            .to_plan();
        let edits: Vec<PlanEdit> = vec![
            Box::new(|plan| {
                plan.remove("assignment");
            }),
            Box::new(|plan| {
                plan.insert("extra".into(), json!(1));
            }),
            Box::new(|plan| {
                plan.insert("resource_server_id".into(), json!("rs_1"));
            }),
            Box::new(|plan| {
                plan.insert("grant_id".into(), json!("grt_2"));
            }),
            Box::new(|plan| {
                plan["assignment"]["tenant_id"] = json!("ten_b");
            }),
            Box::new(|plan| {
                plan["assignment"]["revision"] = json!(0);
            }),
            Box::new(|plan| {
                plan["assignment"]["status"] = json!("paused");
            }),
            Box::new(|plan| {
                plan["assignment"]["constraint_versions"] = json!([]);
            }),
            // The same versions written another way.
            Box::new(|plan| {
                plan["assignment"]["constraint_versions"] =
                    json!(r#"[{"weight": 0.5, "version": 1}]"#);
            }),
            Box::new(|plan| {
                plan["grant"]["extra"] = json!(1);
            }),
        ];
        for (n, edit) in edits.iter().enumerate() {
            let mut plan = good.clone();
            edit(&mut plan);
            assert_eq!(AudienceAddPlan::from_plan(&plan), None, "edit {n}");
        }
        let rendered = assignment_object(&assignment("rs_2"));
        assert_eq!(read_assignment(&rendered), Some(assignment("rs_2")));
        let mut extra = rendered;
        extra.insert("extra".into(), json!(1));
        assert_eq!(read_assignment(&extra), None);
    }
}
