//! The wire bodies of the objects a write applies (S4-1; the later write
//! slices reuse them): a keyset version, a trust source, the instance
//! security policy and, since S5d, an operator identity, its credential and
//! a role binding, an egress allowlist entry, since S3c-3a, a service
//! grant and a trust keyset (the parent of its versions, which its own
//! routes, `keyset_parents`, answer too), as an approval
//! returns them ([`AppliedObject`]) and as a direct write does, and, since
//! S10a-1 to S10a-5 and S10a-7, a resource server, an audience tenant assignment, a resource action, a checker, a
//! tenant, a workload or service principal and a service identity, which no
//! approval returns (their writes are never gated); a keyset's versions
//! read lists each version as the same [`KeysetVersionObject`], and each
//! single-object read answers its row as the same type its writes answer.
//! The registry models derive no `Serialize`, so each body is built here,
//! member by member, from the row the library returned
//! (see the module docs of [`crate::admin_http`], "Objects").
//!
//! No body holds a secret or a private key member: a source names its CA
//! bundle and reviewer credential by reference only (as its row does), a
//! keyset version is given by its fingerprint and not its key set, the
//! policy gives the audit sink's configuration by its stored digest only
//! (the deployment's SHA-256 over a domain prefix,
//! `skyoauth.audit-sink.v1` and one 0x00 byte, then the canonical JSON of
//! the sink's endpoint, its effective `server_name` and its CA and client
//! certificate digests, never a key or a file path; see
//! `crate::audit_sink`), an operator credential is
//! given by its public identity (`spki-sha256:`, the digest of the public
//! key) and its trust anchor reference, never by the key's bytes, and a
//! checker by its public mTLS identity, the same digest.

use std::{collections::BTreeMap, time::SystemTime};

use serde::Serialize;

use crate::jwk::base64url;
use crate::operation::{Applied, microseconds_since_epoch};
use crate::persistence::registry::{
    AdminCredential, AdminCredentialSummary, AdminIdentity, AdminRoleBinding,
    AudienceTenantAssignment, EgressAllowlistEntry, InstanceSecurityPolicy, IssuerKeyVersion,
    JsonObject, Principal, PrincipalBinding, Profile, RegistryError, Rendered, ResourceAction,
    ResourceServer, ResourceServerChecker, ServiceGrant, ServiceIdentity, Tenant, TrustKeyset,
    TrustKeysetVersion, TrustKeysetVersionSummary, TrustSource,
};
use crate::trust::DisabledSource;

/// A stored time as whole microseconds since the Unix epoch (as
/// `OperationBody.expires_at`), or [`RegistryError::UnreadableTimestamp`]
/// when an `i64` cannot hold it: a 500, decided before the write commits.
fn microseconds(
    time: SystemTime,
    table: &'static str,
    column: &'static str,
    id: &str,
) -> Result<i64, RegistryError> {
    microseconds_since_epoch(time).ok_or_else(|| RegistryError::UnreadableTimestamp {
        table,
        column,
        id: id.to_owned(),
    })
}

/// A trust keyset version. Its keys are not repeated: the fingerprint names
/// them, and the operation's plan or the upload holds them.
#[derive(Debug, Serialize)]
pub(super) struct KeysetVersionObject {
    id: String,
    tenant_id: String,
    keyset_id: String,
    fingerprint: String,
    /// Whole microseconds since the Unix epoch.
    effective_at: i64,
    /// Whole microseconds since the Unix epoch, `null` for no expiry.
    expires_at: Option<i64>,
    status: &'static str,
    provenance: JsonObject,
    revision: i64,
}

impl KeysetVersionObject {
    /// The version's ID, a page's cursor.
    pub(super) fn id(&self) -> &str {
        &self.id
    }
}

/// A write's answer: the version as the versions read lists it (its key
/// set dropped).
impl TryFrom<TrustKeysetVersion> for KeysetVersionObject {
    type Error = RegistryError;

    fn try_from(version: TrustKeysetVersion) -> Result<Self, RegistryError> {
        Self::try_from(TrustKeysetVersionSummary::from(version))
    }
}

/// The versions read's element, and through the conversion above every
/// write's answer: one type for both, so the shapes cannot drift.
impl TryFrom<TrustKeysetVersionSummary> for KeysetVersionObject {
    type Error = RegistryError;

    fn try_from(version: TrustKeysetVersionSummary) -> Result<Self, RegistryError> {
        const TABLE: &str = "trust_keyset_version";
        let effective_at = microseconds(version.effective_at, TABLE, "effective_at", &version.id)?;
        let expires_at = version
            .expires_at
            .map(|at| microseconds(at, TABLE, "expires_at", &version.id))
            .transpose()?;
        Ok(Self {
            id: version.id,
            tenant_id: version.tenant_id,
            keyset_id: version.keyset_id,
            fingerprint: version.fingerprint,
            effective_at,
            expires_at,
            status: version.status.as_str(),
            provenance: version.provenance,
            revision: version.revision,
        })
    }
}

/// A trust source: every column of its row, the kind-specific ones `null`
/// where its kind leaves them unset.
#[derive(Debug, Serialize)]
pub(super) struct SourceObject {
    id: String,
    tenant_id: String,
    name: String,
    kind: &'static str,
    exact_issuer: String,
    discovery_url: Option<String>,
    jwks_keyset_id: Option<String>,
    cluster_id: Option<String>,
    token_review_endpoint: Option<String>,
    /// A reference within the tenant's secret namespace, never the bundle.
    ca_bundle_ref: Option<String>,
    ca_fingerprint: Option<String>,
    /// A reference within the tenant's secret namespace, never the
    /// credential.
    reviewer_credential_ref: Option<String>,
    review_timeout_ms: Option<i32>,
    audiences: Vec<String>,
    algorithms: Option<Vec<String>>,
    /// Always set but where the short disable's answer or a read (the
    /// single `GET`, an element of the list) holds stored bounds that
    /// cannot be rendered (`null`; [`DisabledSource`]): a source never
    /// stores `null` there.
    proof_bounds: Option<JsonObject>,
    assertion_profile: &'static str,
    stale_revocation_acknowledged: Option<bool>,
    replay_mode: &'static str,
    status: &'static str,
    revision: i64,
}

impl From<TrustSource> for SourceObject {
    fn from(source: TrustSource) -> Self {
        Self {
            id: source.id,
            tenant_id: source.tenant_id,
            name: source.name,
            kind: source.kind.as_str(),
            exact_issuer: source.exact_issuer,
            discovery_url: source.discovery_url,
            jwks_keyset_id: source.jwks_keyset_id,
            cluster_id: source.cluster_id,
            token_review_endpoint: source.token_review_endpoint,
            ca_bundle_ref: source.ca_bundle_ref,
            ca_fingerprint: source.ca_fingerprint,
            reviewer_credential_ref: source.reviewer_credential_ref,
            review_timeout_ms: source.review_timeout_ms,
            audiences: source.audiences,
            algorithms: source.algorithms,
            proof_bounds: Some(source.proof_bounds),
            assertion_profile: source.assertion_profile.as_str(),
            stale_revocation_acknowledged: source.stale_revocation_acknowledged,
            replay_mode: source.replay_mode.as_str(),
            status: source.status.as_str(),
            revision: source.revision,
        }
    }
}

/// The short disable's answer, and a read's: the source as written or read,
/// its `proof_bounds` `null` when the stored value cannot be rendered (the
/// write stands; a list keeps the page's other sources).
impl From<DisabledSource> for SourceObject {
    fn from(disabled: DisabledSource) -> Self {
        let mut object = Self::from(disabled.source);
        if !disabled.proof_bounds_rendered {
            object.proof_bounds = None;
        }
        object
    }
}

impl SourceObject {
    /// The source's ID, a page's cursor.
    pub(super) fn id(&self) -> &str {
        &self.id
    }
}

/// The instance security policy: its ID, the one member writable online
/// (`widening_second_approver`), the deployment's read-only mirrors
/// (`single_actor_mode`, the audit sink's configuration digest and
/// validation time) and the revision. One type for the policy's `GET`, the
/// toggle's 200 and the approve of a toggle, so the three cannot drift.
#[derive(Debug, Serialize)]
pub(super) struct PolicyObject {
    instance_id: String,
    widening_second_approver: bool,
    single_actor_mode: bool,
    /// The stored digest's bytes in lowercase hex, `null` while unset:
    /// always present.
    audit_sink_config_digest: Option<String>,
    /// Whole microseconds since the Unix epoch (as every other object's
    /// time), `null` while unset: always present.
    audit_sink_validated_at: Option<i64>,
    revision: i64,
}

/// The policy's body. A validation time an `i64` of microseconds cannot
/// hold is [`RegistryError::UnreadableTimestamp`]: a 500, as for every
/// object's time.
impl TryFrom<InstanceSecurityPolicy> for PolicyObject {
    type Error = RegistryError;

    fn try_from(policy: InstanceSecurityPolicy) -> Result<Self, RegistryError> {
        let audit_sink_validated_at = policy
            .audit_sink_validated_at
            .map(|at| {
                microseconds(
                    at,
                    "instance_security_policy",
                    "audit_sink_validated_at",
                    &policy.instance_id,
                )
            })
            .transpose()?;
        Ok(Self {
            audit_sink_config_digest: policy
                .audit_sink_config_digest
                .as_deref()
                .map(crate::hex::lowercase),
            audit_sink_validated_at,
            instance_id: policy.instance_id,
            widening_second_approver: policy.widening_second_approver,
            single_actor_mode: policy.single_actor_mode,
            revision: policy.revision,
        })
    }
}

/// An operator identity: its ID, its status and its creation time. It has
/// no revision (OQ-IR-16): its one change, a disable, compares its status.
#[derive(Debug, Serialize)]
pub(super) struct OperatorObject {
    id: String,
    status: &'static str,
    /// Whole microseconds since the Unix epoch.
    created_at: i64,
}

impl TryFrom<AdminIdentity> for OperatorObject {
    type Error = RegistryError;

    fn try_from(identity: AdminIdentity) -> Result<Self, RegistryError> {
        let created_at = microseconds(
            identity.created_at,
            "admin_identity",
            "created_at",
            &identity.id,
        )?;
        Ok(Self {
            id: identity.id,
            status: identity.status.as_str(),
            created_at,
        })
    }
}

/// An operator credential: its IDs, the public identity the server derived
/// from the key (`spki-sha256:<hex>`, never the key's bytes), the trust
/// anchor reference, its status (`disabled` once revoked) and its
/// revocation time. It has no revision (OQ-IR-16).
#[derive(Debug, Serialize)]
pub(super) struct CredentialObject {
    id: String,
    admin_id: String,
    public_identity: String,
    /// A reference, resolved nowhere (its format only).
    trust_anchor_ref: String,
    status: &'static str,
    /// Whole microseconds since the Unix epoch, `null` while unrevoked.
    revoked_at: Option<i64>,
}

impl TryFrom<AdminCredential> for CredentialObject {
    type Error = RegistryError;

    fn try_from(credential: AdminCredential) -> Result<Self, RegistryError> {
        let revoked_at = credential
            .revoked_at
            .map(|at| microseconds(at, "admin_credential", "revoked_at", &credential.id))
            .transpose()?;
        Ok(Self {
            id: credential.id,
            admin_id: credential.admin_id,
            public_identity: credential.public_identity,
            trust_anchor_ref: credential.trust_anchor_ref,
            status: credential.status.as_str(),
            revoked_at,
        })
    }
}

/// A credential as a list returns it: its IDs, status and revocation time,
/// without the public identity and the trust anchor reference (the lead,
/// 2026-12-04: list reads expose IDs, status, roles and scope only).
#[derive(Debug, Serialize)]
pub(super) struct CredentialSummaryObject {
    id: String,
    admin_id: String,
    status: &'static str,
    /// Whole microseconds since the Unix epoch, `null` while unrevoked.
    revoked_at: Option<i64>,
}

impl TryFrom<AdminCredentialSummary> for CredentialSummaryObject {
    type Error = RegistryError;

    fn try_from(credential: AdminCredentialSummary) -> Result<Self, RegistryError> {
        let revoked_at = credential
            .revoked_at
            .map(|at| microseconds(at, "admin_credential", "revoked_at", &credential.id))
            .transpose()?;
        Ok(Self {
            id: credential.id,
            admin_id: credential.admin_id,
            status: credential.status.as_str(),
            revoked_at,
        })
    }
}

/// An enrollment: the new operator and its first credential, the two rows
/// one write creates.
#[derive(Debug, Serialize)]
pub(super) struct EnrolledObject {
    operator: OperatorObject,
    credential: CredentialObject,
}

impl OperatorObject {
    /// The operator's ID.
    pub(super) fn id(&self) -> &str {
        &self.id
    }
}

impl CredentialObject {
    /// The credential's ID.
    pub(super) fn id(&self) -> &str {
        &self.id
    }
}

impl RoleBindingObject {
    /// The binding's ID.
    pub(super) fn id(&self) -> &str {
        &self.id
    }
}

impl EgressEntryObject {
    /// The entry's ID.
    pub(super) fn id(&self) -> &str {
        &self.id
    }
}

impl EnrolledObject {
    /// The new operator's ID and its credential's.
    pub(super) fn ids(&self) -> (&str, &str) {
        (self.operator.id(), self.credential.id())
    }

    pub(super) fn new(
        identity: AdminIdentity,
        credential: AdminCredential,
    ) -> Result<Self, RegistryError> {
        Ok(Self {
            operator: identity.try_into()?,
            credential: credential.try_into()?,
        })
    }
}

/// An operator role binding: its operator, role, scope (`tenant_id`, `null`
/// for the instance), status and revision.
#[derive(Debug, Serialize)]
pub(super) struct RoleBindingObject {
    id: String,
    admin_id: String,
    role: &'static str,
    tenant_id: Option<String>,
    status: &'static str,
    revision: i64,
}

impl From<AdminRoleBinding> for RoleBindingObject {
    fn from(binding: AdminRoleBinding) -> Self {
        Self {
            id: binding.id,
            admin_id: binding.admin_id,
            role: binding.role.as_str(),
            tenant_id: binding.tenant_id,
            status: binding.status.as_str(),
            revision: binding.revision,
        }
    }
}

/// A public access-token signer's key (API-153): its `id` (the `kid`), the
/// public key as the enrollment sent it, the name of the file that holds its
/// private half, its times as whole microseconds since the Unix epoch, its
/// states and its `revision`.
#[derive(Debug, Serialize)]
pub(super) struct IssuerKeyObject {
    id: String,
    algorithm: String,
    public_key_der: String,
    signing_key_reference: String,
    published_at: i64,
    activate_after: i64,
    valid_until: Option<i64>,
    signing_state: &'static str,
    status: &'static str,
    revision: i64,
}

impl IssuerKeyObject {
    /// The key's ID, a page's cursor.
    pub(super) fn id(&self) -> &str {
        &self.id
    }
}

impl TryFrom<IssuerKeyVersion> for IssuerKeyObject {
    type Error = RegistryError;

    fn try_from(key: IssuerKeyVersion) -> Result<Self, RegistryError> {
        const TABLE: &str = "issuer_key_version";
        let published_at = microseconds(key.published_at, TABLE, "published_at", &key.kid)?;
        let activate_after = microseconds(key.activate_after, TABLE, "activate_after", &key.kid)?;
        let valid_until = key
            .valid_until
            .map(|end| microseconds(end, TABLE, "valid_until", &key.kid))
            .transpose()?;
        Ok(Self {
            public_key_der: base64url::encode(&key.public_key),
            id: key.kid,
            algorithm: key.algorithm,
            signing_key_reference: key.signing_key_reference,
            published_at,
            activate_after,
            valid_until,
            signing_state: key.signing_state.as_str(),
            status: key.status.as_str(),
            revision: key.revision,
        })
    }
}

/// An egress allowlist entry (IR-152): the instance view's members, its
/// `purpose`, its `exact_destination`, its `status` and its `revision`,
/// with no tenant (an entry is instance-global).
#[derive(Debug, Serialize)]
pub(super) struct EgressEntryObject {
    id: String,
    purpose: &'static str,
    exact_destination: String,
    status: &'static str,
    revision: i64,
}

impl From<EgressAllowlistEntry> for EgressEntryObject {
    fn from(entry: EgressAllowlistEntry) -> Self {
        Self {
            id: entry.id,
            purpose: entry.purpose.as_str(),
            exact_destination: entry.exact_destination,
            status: entry.status.as_str(),
            revision: entry.revision,
        }
    }
}

/// An egress allowlist entry as the tenant view lists it (IR-152, public-api
/// §7.1, the `/admin/v1/tenants/{tenant}/egress-allowlist` row): the entry
/// a tenant operator chooses from, its `id`, `purpose`, `exact_destination`
/// and `status`, in the instance view's order, without its `revision`
/// (only an instance `security_admin` writes an entry, so only the instance
/// view, [`EgressEntryObject`], answers the revision a write expects).
#[derive(Debug, Serialize)]
pub(super) struct EgressViewObject {
    id: String,
    purpose: &'static str,
    exact_destination: String,
    status: &'static str,
}

impl From<EgressAllowlistEntry> for EgressViewObject {
    fn from(entry: EgressAllowlistEntry) -> Self {
        Self {
            id: entry.id,
            purpose: entry.purpose.as_str(),
            exact_destination: entry.exact_destination,
            status: entry.status.as_str(),
        }
    }
}

/// A resource server (IR-070, IR-071): every column of its row,
/// `allowed_profiles` and `status` by their stored names and
/// `constraint_versions` the stored list, each element any JSON value.
#[derive(Debug, Serialize)]
pub(super) struct ResourceServerObject {
    id: String,
    audience: String,
    name: String,
    allowed_profiles: Vec<&'static str>,
    scopes: Vec<String>,
    /// Always set but where a read (the single `GET`, an element of the
    /// list) or the short disable's answer holds a stored value that cannot
    /// be rendered (`null`; [`Rendered`]): a resource server never stores
    /// `null` there.
    constraint_versions: Option<Vec<serde_json::Value>>,
    status: &'static str,
    revision: i64,
}

impl From<ResourceServer> for ResourceServerObject {
    fn from(server: ResourceServer) -> Self {
        Self {
            id: server.id,
            audience: server.audience,
            name: server.name,
            allowed_profiles: (server.allowed_profiles.into_iter())
                .map(Profile::as_str)
                .collect(),
            scopes: server.scopes,
            constraint_versions: Some(server.constraint_versions),
            status: server.status.as_str(),
            revision: server.revision,
        }
    }
}

/// A read's answer, and the short disable's: the row as read or written,
/// its `constraint_versions` `null` when the stored value cannot be
/// rendered (the placeholder of [`Rendered`] is never answered).
impl From<Rendered<ResourceServer>> for ResourceServerObject {
    fn from(read: Rendered<ResourceServer>) -> Self {
        let mut object = Self::from(read.row);
        if !read.rendered {
            object.constraint_versions = None;
        }
        object
    }
}

impl ResourceServerObject {
    /// The resource server's ID, a page's cursor.
    pub(super) fn id(&self) -> &str {
        &self.id
    }
}

/// An audience tenant assignment (identity-registry section 7.2): every
/// column of its row, `allowed_profiles` and `status` by their stored names
/// and `constraint_versions` the stored list, each element any JSON value.
#[derive(Debug, Serialize)]
pub(super) struct AssignmentObject {
    id: String,
    resource_server_id: String,
    tenant_id: String,
    allowed_profiles: Vec<&'static str>,
    allowed_scopes: Vec<String>,
    /// Always set but where a read (the single `GET`, an element of the
    /// list) or the short disable's answer holds a stored value that cannot
    /// be rendered (`null`; [`Rendered`]): an assignment never stores `null`
    /// there.
    constraint_versions: Option<Vec<serde_json::Value>>,
    status: &'static str,
    revision: i64,
}

impl From<AudienceTenantAssignment> for AssignmentObject {
    fn from(assignment: AudienceTenantAssignment) -> Self {
        Self {
            id: assignment.id,
            resource_server_id: assignment.resource_server_id,
            tenant_id: assignment.tenant_id,
            allowed_profiles: (assignment.allowed_profiles.into_iter())
                .map(Profile::as_str)
                .collect(),
            allowed_scopes: assignment.allowed_scopes,
            constraint_versions: Some(assignment.constraint_versions),
            status: assignment.status.as_str(),
            revision: assignment.revision,
        }
    }
}

/// A read's answer, and the short disable's: the row as read or written,
/// its `constraint_versions` `null` when the stored value cannot be
/// rendered (the placeholder of [`Rendered`] is never answered).
impl From<Rendered<AudienceTenantAssignment>> for AssignmentObject {
    fn from(read: Rendered<AudienceTenantAssignment>) -> Self {
        let mut object = Self::from(read.row);
        if !read.rendered {
            object.constraint_versions = None;
        }
        object
    }
}

impl AssignmentObject {
    /// The assignment's ID, a page's cursor.
    pub(super) fn id(&self) -> &str {
        &self.id
    }
}

/// A resource action (identity-registry section 7.4): every column of its
/// row, `accepted_profiles` and `status` by their stored names. Its lists
/// hold strings only (their domains, `0003`), so every stored row renders;
/// the only member that may be `null` is `max_stream_duration_seconds`.
#[derive(Debug, Serialize)]
pub(super) struct ActionObject {
    id: String,
    resource_server_id: String,
    action_name: String,
    required_scopes: Vec<String>,
    accepted_profiles: Vec<&'static str>,
    required_resource_dimensions: Vec<String>,
    live_check_required: bool,
    stream_capable: bool,
    max_stream_duration_seconds: Option<i32>,
    max_session_lease_seconds: i32,
    status: &'static str,
    revision: i64,
}

impl From<ResourceAction> for ActionObject {
    fn from(action: ResourceAction) -> Self {
        Self {
            id: action.id,
            resource_server_id: action.resource_server_id,
            action_name: action.action_name,
            required_scopes: action.required_scopes,
            accepted_profiles: (action.accepted_profiles.into_iter())
                .map(Profile::as_str)
                .collect(),
            required_resource_dimensions: action.required_resource_dimensions,
            live_check_required: action.live_check_required,
            stream_capable: action.stream_capable,
            max_stream_duration_seconds: action.max_stream_duration_seconds,
            max_session_lease_seconds: action.max_session_lease_seconds,
            status: action.status.as_str(),
            revision: action.revision,
        }
    }
}

impl ActionObject {
    /// The action's ID, a page's cursor.
    pub(super) fn id(&self) -> &str {
        &self.id
    }
}

/// A checker (identity-registry section 7.3, `ResourceServerChecker`):
/// every member of the model in its order, `key_algorithm` and `status` by
/// their stored names, `public_mtls_identity` the `spki-sha256:` identity
/// the server derived from the key (never the key's bytes) and
/// `allowed_tenant_ids` its tenant set, sorted byte-wise. Every column is
/// text within its `CHECK` or a text row of its tenant set (`0003`), so
/// every stored row renders and no member is ever `null`.
#[derive(Debug, Serialize)]
pub(super) struct CheckerObject {
    id: String,
    resource_server_id: String,
    public_mtls_identity: String,
    key_algorithm: &'static str,
    allowed_tenant_ids: Vec<String>,
    status: &'static str,
    revision: i64,
}

impl From<ResourceServerChecker> for CheckerObject {
    fn from(checker: ResourceServerChecker) -> Self {
        Self {
            id: checker.id,
            resource_server_id: checker.resource_server_id,
            public_mtls_identity: checker.public_mtls_identity,
            key_algorithm: checker.key_algorithm.as_str(),
            allowed_tenant_ids: checker.allowed_tenant_ids,
            status: checker.status.as_str(),
            revision: checker.revision,
        }
    }
}

impl CheckerObject {
    /// The checker's ID, a page's cursor.
    pub(super) fn id(&self) -> &str {
        &self.id
    }
}

/// A tenant: every column of its row, then the two read-only mirrors of
/// the instance security policy every answer of a tenant carries
/// (public-api, the `/admin/v1/tenants/{tenant}` row), read from the policy
/// row with the tenant ([`TenantObject::new`]). `secret_namespace` is the
/// stored opaque value, which no write body names.
#[derive(Debug, Serialize)]
pub(super) struct TenantObject {
    id: String,
    name: String,
    secret_namespace: String,
    status: &'static str,
    /// Whole microseconds since the Unix epoch.
    created_at: i64,
    revision: i64,
    single_actor_mode: bool,
    widening_second_approver: bool,
}

impl TenantObject {
    /// The tenant `tenant` with the policy's `(single_actor_mode,
    /// widening_second_approver)`, as
    /// [`get_tenant_policy_mirrors`](crate::persistence::registry::get_tenant_policy_mirrors)
    /// reads them. A creation time an `i64` of microseconds cannot hold is
    /// [`RegistryError::UnreadableTimestamp`]: a 500, as for every object's
    /// time.
    pub(super) fn new(
        tenant: Tenant,
        (single_actor_mode, widening_second_approver): (bool, bool),
    ) -> Result<Self, RegistryError> {
        let created_at = microseconds(tenant.created_at, "tenant", "created_at", &tenant.id)?;
        Ok(Self {
            id: tenant.id,
            name: tenant.name,
            secret_namespace: tenant.secret_namespace,
            status: tenant.status.as_str(),
            created_at,
            revision: tenant.revision,
            single_actor_mode,
            widening_second_approver,
        })
    }

    /// The tenant's ID, a page's cursor.
    pub(super) fn id(&self) -> &str {
        &self.id
    }
}

/// A workload or service principal (identity-registry section 5.1): every
/// column of its row, `kind` and `status` by their stored names and
/// `created_at` in whole microseconds. A human principal is never answered
/// (no route under a tenant's path reads one). Its columns are text within
/// their `CHECK`s and its creation time within the `0007` range check, so a
/// stored principal always renders; with that check dropped, a time an
/// `i64` of microseconds cannot hold is [`RegistryError::UnreadableTimestamp`].
#[derive(Debug, Serialize)]
pub(super) struct PrincipalObject {
    id: String,
    tenant_id: String,
    kind: &'static str,
    name: String,
    status: &'static str,
    /// Whole microseconds since the Unix epoch.
    created_at: i64,
    revision: i64,
}

impl TryFrom<Principal> for PrincipalObject {
    type Error = RegistryError;

    fn try_from(principal: Principal) -> Result<Self, RegistryError> {
        let created_at = microseconds(
            principal.created_at,
            "principal",
            "created_at",
            &principal.id,
        )?;
        Ok(Self {
            id: principal.id,
            tenant_id: principal.tenant_id,
            kind: principal.kind.as_str(),
            name: principal.name,
            status: principal.status.as_str(),
            created_at,
            revision: principal.revision,
        })
    }
}

impl PrincipalObject {
    /// The principal's ID, a page's cursor.
    pub(super) fn id(&self) -> &str {
        &self.id
    }
}

/// A service identity (identity-registry section 5.1, `ServiceIdentity`):
/// every column of its row and its audiences, `status` by its stored name,
/// `max_scopes` the stored list and `max_resource_constraints` the stored
/// object. Its ID is its service principal's.
#[derive(Debug, Serialize)]
pub(super) struct ServiceObject {
    id: String,
    tenant_id: String,
    name: String,
    max_scopes: Vec<String>,
    /// Always set but where a read (the single `GET`, an element of the
    /// list), the short disable's answer or an audience removal's holds a
    /// stored value that cannot be rendered (`null`; [`Rendered`]): an
    /// identity never stores `null` there.
    max_resource_constraints: Option<JsonObject>,
    /// Sorted byte-wise.
    resource_server_ids: Vec<String>,
    status: &'static str,
    revision: i64,
}

impl From<ServiceIdentity> for ServiceObject {
    fn from(identity: ServiceIdentity) -> Self {
        Self {
            id: identity.id,
            tenant_id: identity.tenant_id,
            name: identity.name,
            max_scopes: identity.max_scopes,
            max_resource_constraints: Some(identity.max_resource_constraints),
            resource_server_ids: identity.resource_server_ids,
            status: identity.status.as_str(),
            revision: identity.revision,
        }
    }
}

/// A read's answer, the short disable's and an audience removal's: the row
/// as read or written, its `max_resource_constraints` `null` when the
/// stored value cannot be rendered (the placeholder of [`Rendered`] is never
/// answered).
impl From<Rendered<ServiceIdentity>> for ServiceObject {
    fn from(read: Rendered<ServiceIdentity>) -> Self {
        let mut object = Self::from(read.row);
        if !read.rendered {
            object.max_resource_constraints = None;
        }
        object
    }
}

impl ServiceObject {
    /// The service identity's ID, a page's cursor.
    pub(super) fn id(&self) -> &str {
        &self.id
    }
}

/// The object an approval applied, serialized as the object itself.
#[derive(Debug, Serialize)]
#[serde(untagged)]
pub(super) enum AppliedObject {
    KeysetVersion(KeysetVersionObject),
    Source(Box<SourceObject>),
    InstanceSecurityPolicy(PolicyObject),
    /// An `operator_enroll`'s identity and credential.
    OperatorEnrolled(EnrolledObject),
    /// An `operator_credential_add`'s credential.
    OperatorCredential(CredentialObject),
    /// An `operator_role_binding_create`'s or `_enable`'s binding.
    OperatorRoleBinding(RoleBindingObject),
    /// An `egress_allowlist_entry_create`'s or `_enable`'s entry.
    EgressAllowlistEntry(EgressEntryObject),
    /// A `service_grant_create`'s, `_update`'s, `_binding_add`'s or
    /// `_audience_add`'s grant, or a `service_grant_delete`'s as it was.
    ServiceGrant(Box<ServiceGrantObject>),
    /// A `principal_binding_create`'s or `_update`'s binding, or a
    /// `principal_binding_delete`'s as it was.
    PrincipalBinding(PrincipalBindingObject),
    /// A `trust_keyset_create`'s or `_enable`'s keyset.
    Keyset(KeysetObject),
}

/// A trust keyset, the parent of its versions: every column of its row,
/// as the approve of a keyset kind answers it, `status` by its stored name.
/// The keyset routes (`keyset_parents`) answer their rows as the same type.
#[derive(Debug, Serialize)]
pub(super) struct KeysetObject {
    id: String,
    tenant_id: String,
    name: String,
    status: &'static str,
    revision: i64,
}

impl KeysetObject {
    /// The keyset's ID, a page's cursor.
    pub(super) fn id(&self) -> &str {
        &self.id
    }
}

impl From<TrustKeyset> for KeysetObject {
    fn from(keyset: TrustKeyset) -> Self {
        Self {
            id: keyset.id,
            tenant_id: keyset.tenant_id,
            name: keyset.name,
            status: keyset.status.as_str(),
            revision: keyset.revision,
        }
    }
}

/// A principal binding: every column of its row, as the approve of a
/// binding kind answers it (the binding routes, S10a-8, answer their rows
/// as the same type). `profile` and `status` by their stored names, and
/// `claim_match_policy` the stored object of strings (the `0004` check
/// keeps it one, so every stored binding renders).
#[derive(Debug, Serialize)]
pub(super) struct PrincipalBindingObject {
    id: String,
    tenant_id: String,
    name: String,
    trust_source_id: String,
    profile: &'static str,
    claim_match_policy: BTreeMap<String, String>,
    workload_principal_id: String,
    status: &'static str,
    revision: i64,
}

impl From<PrincipalBinding> for PrincipalBindingObject {
    fn from(binding: PrincipalBinding) -> Self {
        Self {
            id: binding.id,
            tenant_id: binding.tenant_id,
            name: binding.name,
            trust_source_id: binding.trust_source_id,
            profile: binding.profile.as_str(),
            claim_match_policy: binding.claim_match_policy,
            workload_principal_id: binding.workload_principal_id,
            status: binding.status.as_str(),
            revision: binding.revision,
        }
    }
}

impl PrincipalBindingObject {
    /// The binding's ID, a page's cursor.
    pub(super) fn id(&self) -> &str {
        &self.id
    }
}

/// A service grant: every column of its row and its two lists, as the
/// approve of a grant kind answers it (the grant routes, S10a-9, answer
/// their rows as the same type). `mode`, `status` and `activation_state` by
/// their stored names, both lists sorted byte-wise. The approve's row was
/// read strictly, so every member renders; `resource_constraints` is the
/// stored object.
#[derive(Debug, Serialize)]
pub(super) struct ServiceGrantObject {
    id: String,
    tenant_id: String,
    name: String,
    actor_principal_id: String,
    target_service_id: Option<String>,
    mode: &'static str,
    scopes: Vec<String>,
    default_scopes: Option<Vec<String>>,
    /// Always set but where a read (the single `GET`, an element of the
    /// list), the short disable's answer or a list removal's holds a stored
    /// value that cannot be rendered (`null`; [`Rendered`]): a grant never
    /// stores `null` there.
    resource_constraints: Option<JsonObject>,
    /// Seconds.
    max_ttl: i32,
    /// Whole microseconds since the Unix epoch, `null` for no end.
    valid_until: Option<i64>,
    status: &'static str,
    activation_state: &'static str,
    allowed_binding_ids: Vec<String>,
    resource_server_ids: Vec<String>,
    revision: i64,
}

impl TryFrom<ServiceGrant> for ServiceGrantObject {
    type Error = RegistryError;

    fn try_from(grant: ServiceGrant) -> Result<Self, RegistryError> {
        let valid_until = grant
            .valid_until
            .map(|at| microseconds(at, "service_grant", "valid_until", &grant.id))
            .transpose()?;
        Ok(Self {
            id: grant.id,
            tenant_id: grant.tenant_id,
            name: grant.name,
            actor_principal_id: grant.actor_principal_id,
            target_service_id: grant.target_service_id,
            mode: grant.mode.as_str(),
            scopes: grant.scopes,
            default_scopes: grant.default_scopes,
            resource_constraints: Some(grant.resource_constraints),
            max_ttl: grant.max_ttl,
            valid_until,
            status: grant.status.as_str(),
            activation_state: grant.activation_state.as_str(),
            allowed_binding_ids: grant.allowed_binding_ids,
            resource_server_ids: grant.resource_server_ids,
            revision: grant.revision,
        })
    }
}

/// A read's answer, the short disable's and a list removal's: the row as
/// read or written, its `resource_constraints` `null` when the stored value
/// cannot be rendered (the placeholder of [`Rendered`] is never answered).
impl TryFrom<Rendered<ServiceGrant>> for ServiceGrantObject {
    type Error = RegistryError;

    fn try_from(read: Rendered<ServiceGrant>) -> Result<Self, RegistryError> {
        let mut object = Self::try_from(read.row)?;
        if !read.rendered {
            object.resource_constraints = None;
        }
        Ok(object)
    }
}

impl ServiceGrantObject {
    /// The grant's ID, a page's cursor.
    pub(super) fn id(&self) -> &str {
        &self.id
    }
}

impl TryFrom<Applied> for AppliedObject {
    type Error = RegistryError;

    fn try_from(applied: Applied) -> Result<Self, RegistryError> {
        Ok(match applied {
            Applied::KeysetVersion(version) => Self::KeysetVersion(version.try_into()?),
            Applied::Source(source) => Self::Source(Box::new(source.into())),
            Applied::InstanceSecurityPolicy(policy) => {
                Self::InstanceSecurityPolicy(policy.try_into()?)
            }
            Applied::OperatorEnrolled {
                identity,
                credential,
            } => Self::OperatorEnrolled(EnrolledObject::new(identity, credential)?),
            Applied::OperatorCredential(credential) => {
                Self::OperatorCredential(credential.try_into()?)
            }
            Applied::OperatorRoleBinding(binding) => Self::OperatorRoleBinding(binding.into()),
            Applied::EgressAllowlistEntry(entry) => Self::EgressAllowlistEntry(entry.into()),
            Applied::ServiceGrant(grant) => Self::ServiceGrant(Box::new(grant.try_into()?)),
            Applied::PrincipalBinding(binding) => Self::PrincipalBinding(binding.into()),
            Applied::Keyset(keyset) => Self::Keyset(keyset.into()),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use serde_json::{Value, json};

    use super::*;
    use crate::operation::RenderedGrant;
    use crate::persistence::registry::{AssertionProfile, ReplayMode, Status, TrustSourceKind};

    fn object(value: Value) -> JsonObject {
        match value {
            Value::Object(members) => members,
            other => panic!("not an object: {other}"),
        }
    }

    fn version() -> TrustKeysetVersion {
        TrustKeysetVersion {
            id: "tkv_1".into(),
            tenant_id: "ten_a".into(),
            keyset_id: "tks_1".into(),
            public_jwks: object(json!({"keys": [{"kty": "OKP", "x": "public_marker"}]})),
            fingerprint: "fp_1".into(),
            effective_at: UNIX_EPOCH + Duration::from_micros(1_790_000_000_123_456),
            expires_at: None,
            status: Status::Disabled,
            provenance: object(json!({"supplied_by": "operator", "n": 1.5})),
            revision: 3,
        }
    }

    fn body(object: &impl Serialize) -> Value {
        serde_json::to_value(object).unwrap()
    }

    /// A keyset, the parent of its versions: every column, the status by
    /// its stored name.
    #[test]
    fn a_keyset_body() {
        for (status, name) in [(Status::Enabled, "enabled"), (Status::Disabled, "disabled")] {
            let keyset = TrustKeyset {
                id: "tks_1".into(),
                tenant_id: "ten_a".into(),
                name: "partner-keys".into(),
                status,
                revision: 2,
            };
            let applied = AppliedObject::try_from(Applied::Keyset(keyset)).unwrap();
            assert_eq!(
                body(&applied),
                json!({
                    "id": "tks_1", "tenant_id": "ten_a", "name": "partner-keys",
                    "status": name, "revision": 2,
                })
            );
        }
    }

    /// A keyset version: its members, times in microseconds, no key set.
    #[test]
    fn a_keyset_version_body() {
        let applied = AppliedObject::try_from(Applied::KeysetVersion(version())).unwrap();
        assert_eq!(
            body(&applied),
            json!({
                "id": "tkv_1", "tenant_id": "ten_a", "keyset_id": "tks_1",
                "fingerprint": "fp_1", "effective_at": 1_790_000_000_123_456_i64,
                "expires_at": null, "status": "disabled",
                "provenance": {"supplied_by": "operator", "n": 1.5}, "revision": 3,
            })
        );
        let text = serde_json::to_string(&applied).unwrap();
        assert!(!text.contains("public_marker"), "{text}");
        assert!(!text.contains("public_jwks"), "{text}");
        let expiring = TrustKeysetVersion {
            effective_at: UNIX_EPOCH - Duration::from_micros(5),
            expires_at: Some(UNIX_EPOCH + Duration::from_micros(7)),
            status: Status::Enabled,
            ..version()
        };
        let expiring = body(&KeysetVersionObject::try_from(expiring).unwrap());
        assert_eq!(expiring["effective_at"], -5);
        assert_eq!(expiring["expires_at"], 7);
        assert_eq!(expiring["status"], "enabled");
    }

    /// A time an `i64` of microseconds cannot hold is an unreadable
    /// timestamp (500), naming the column, never a value.
    #[test]
    fn an_unrepresentable_time_is_an_unreadable_timestamp() {
        // About 2^64 microseconds after the epoch: past `i64::MAX`.
        let far = UNIX_EPOCH + Duration::from_secs(u64::MAX / 1_000_000);
        for (row, column) in [
            (
                TrustKeysetVersion {
                    effective_at: far,
                    ..version()
                },
                "effective_at",
            ),
            (
                TrustKeysetVersion {
                    expires_at: Some(far),
                    ..version()
                },
                "expires_at",
            ),
        ] {
            let err = AppliedObject::try_from(Applied::KeysetVersion(row)).unwrap_err();
            let RegistryError::UnreadableTimestamp {
                table,
                column: actual,
                id,
            } = &err
            else {
                panic!("{err:?}");
            };
            assert_eq!(
                (*table, *actual, id.as_str()),
                ("trust_keyset_version", column, "tkv_1")
            );
            assert!(!format!("{err:?}").contains("tkv_1"));
        }
    }

    /// A source: every column, the references as references.
    #[test]
    fn a_source_body() {
        let source = TrustSource {
            id: "tsrc_1".into(),
            tenant_id: "ten_a".into(),
            name: "cluster".into(),
            kind: TrustSourceKind::KubernetesTokenReview,
            exact_issuer: "https://kubernetes.default.svc".into(),
            discovery_url: None,
            jwks_keyset_id: None,
            cluster_id: Some("cl_1".into()),
            token_review_endpoint: Some("https://k8s.example/review".into()),
            ca_bundle_ref: Some("ns_a/ca".into()),
            ca_fingerprint: Some("sha256:ab".into()),
            reviewer_credential_ref: Some("ns_a/reviewer".into()),
            review_timeout_ms: Some(2000),
            audiences: vec!["aud".into()],
            algorithms: None,
            proof_bounds: object(json!({"max_age_s": 60})),
            assertion_profile: AssertionProfile::ProjectedServiceAccount,
            stale_revocation_acknowledged: None,
            replay_mode: ReplayMode::Reusable,
            status: Status::Enabled,
            revision: 1,
        };
        let applied = AppliedObject::try_from(Applied::Source(source)).unwrap();
        assert_eq!(
            body(&applied),
            json!({
                "id": "tsrc_1", "tenant_id": "ten_a", "name": "cluster",
                "kind": "kubernetes_token_review",
                "exact_issuer": "https://kubernetes.default.svc",
                "discovery_url": null, "jwks_keyset_id": null, "cluster_id": "cl_1",
                "token_review_endpoint": "https://k8s.example/review",
                "ca_bundle_ref": "ns_a/ca", "ca_fingerprint": "sha256:ab",
                "reviewer_credential_ref": "ns_a/reviewer", "review_timeout_ms": 2000,
                "audiences": ["aud"], "algorithms": null,
                "proof_bounds": {"max_age_s": 60},
                "assertion_profile": "projected_service_account",
                "stale_revocation_acknowledged": null, "replay_mode": "reusable",
                "status": "enabled", "revision": 1,
            })
        );
    }

    fn policy() -> InstanceSecurityPolicy {
        InstanceSecurityPolicy {
            instance_id: "019a9f3c-5b2e-7c41-9d8e-0123456789ab".into(),
            widening_second_approver: true,
            single_actor_mode: false,
            audit_sink_config_digest: Some(
                (0_u8..32)
                    .map(|byte| byte.wrapping_mul(7).wrapping_add(0xa0))
                    .collect(),
            ),
            audit_sink_validated_at: Some(
                UNIX_EPOCH + Duration::from_nanos(1_795_253_400_123_456_789),
            ),
            revision: 4,
        }
    }

    /// The policy: its six members, the sink's digest in lowercase hex and
    /// its validation time in whole microseconds (truncated toward the
    /// past), both `null` while unset, never left out; the same body as the
    /// approve's.
    #[test]
    fn a_policy_body() {
        let digest = "a0a7aeb5bcc3cad1d8dfe6edf4fb020910171e252c333a41484f565d646b7279";
        let object = body(&PolicyObject::try_from(policy()).unwrap());
        assert_eq!(
            object,
            json!({
                "instance_id": "019a9f3c-5b2e-7c41-9d8e-0123456789ab",
                "widening_second_approver": true, "single_actor_mode": false,
                "audit_sink_config_digest": digest,
                "audit_sink_validated_at": 1_795_253_400_123_456_i64,
                "revision": 4,
            })
        );
        assert!(object["audit_sink_validated_at"].is_i64());
        // Before the epoch: negative, still truncated toward the past.
        let early = InstanceSecurityPolicy {
            audit_sink_validated_at: Some(UNIX_EPOCH - Duration::from_nanos(1)),
            ..policy()
        };
        assert_eq!(
            body(&PolicyObject::try_from(early).unwrap())["audit_sink_validated_at"],
            json!(-1)
        );
        let applied = AppliedObject::try_from(Applied::InstanceSecurityPolicy(policy())).unwrap();
        assert_eq!(body(&applied), object);
        let unset = InstanceSecurityPolicy {
            audit_sink_config_digest: None,
            audit_sink_validated_at: None,
            single_actor_mode: true,
            ..policy()
        };
        let text = serde_json::to_string(&PolicyObject::try_from(unset).unwrap()).unwrap();
        assert_eq!(
            text,
            "{\"instance_id\":\"019a9f3c-5b2e-7c41-9d8e-0123456789ab\",\
             \"widening_second_approver\":true,\"single_actor_mode\":true,\
             \"audit_sink_config_digest\":null,\"audit_sink_validated_at\":null,\
             \"revision\":4}"
        );
        // A digest but no validation yet.
        let unvalidated = InstanceSecurityPolicy {
            audit_sink_config_digest: Some(vec![0, 0x0f, 0xf0]),
            audit_sink_validated_at: None,
            ..policy()
        };
        let unvalidated = body(&PolicyObject::try_from(unvalidated).unwrap());
        assert_eq!(unvalidated["audit_sink_config_digest"], "000ff0");
        assert_eq!(unvalidated["audit_sink_validated_at"], Value::Null);
    }

    /// A validation time an `i64` of microseconds cannot hold is an
    /// unreadable timestamp (500), naming the column, for the read, the
    /// toggle and the approve. No stored `timestamptz` reaches it (the
    /// column's own bound is the year 294247); a `SystemTime` can.
    #[test]
    fn an_unwritable_validation_time_is_an_unreadable_timestamp() {
        // 10^13 seconds (about 317,000 years) after the epoch: past the
        // about 292,000 years an `i64` of microseconds holds.
        let far = UNIX_EPOCH + Duration::from_secs(10_000_000_000_000);
        let row = InstanceSecurityPolicy {
            audit_sink_validated_at: Some(far),
            ..policy()
        };
        let err = PolicyObject::try_from(row.clone()).unwrap_err();
        let RegistryError::UnreadableTimestamp { table, column, id } = &err else {
            panic!("{err:?}");
        };
        assert_eq!(
            (*table, *column, id.as_str()),
            (
                "instance_security_policy",
                "audit_sink_validated_at",
                "019a9f3c-5b2e-7c41-9d8e-0123456789ab"
            )
        );
        assert!(matches!(
            AppliedObject::try_from(Applied::InstanceSecurityPolicy(row)),
            Err(RegistryError::UnreadableTimestamp { .. })
        ));
    }

    fn credential() -> AdminCredential {
        AdminCredential {
            id: "crd_1".into(),
            admin_id: "adm_1".into(),
            public_identity: "spki-sha256:00".into(),
            trust_anchor_ref: "deployment/operator-ca".into(),
            status: Status::Enabled,
            revoked_at: None,
        }
    }

    /// The operator objects (S5d): exactly their members, times in
    /// microseconds, the credential by its public identity.
    #[test]
    fn the_operator_bodies() {
        use crate::persistence::registry::{AdminIdentity, AdminRole, AdminRoleBinding};
        let enrolled = Applied::OperatorEnrolled {
            identity: AdminIdentity {
                id: "adm_1".into(),
                status: Status::Enabled,
                created_at: UNIX_EPOCH + Duration::from_micros(1_790_000_000_123_456),
            },
            credential: credential(),
        };
        assert_eq!(
            body(&AppliedObject::try_from(enrolled).unwrap()),
            json!({
                "operator": {
                    "id": "adm_1", "status": "enabled",
                    "created_at": 1_790_000_000_123_456_i64,
                },
                "credential": {
                    "id": "crd_1", "admin_id": "adm_1", "public_identity": "spki-sha256:00",
                    "trust_anchor_ref": "deployment/operator-ca", "status": "enabled",
                    "revoked_at": null,
                },
            })
        );
        let revoked = AdminCredential {
            status: Status::Disabled,
            revoked_at: Some(UNIX_EPOCH + Duration::from_micros(7)),
            ..credential()
        };
        assert_eq!(
            body(&AppliedObject::try_from(Applied::OperatorCredential(revoked)).unwrap()),
            json!({
                "id": "crd_1", "admin_id": "adm_1", "public_identity": "spki-sha256:00",
                "trust_anchor_ref": "deployment/operator-ca", "status": "disabled",
                "revoked_at": 7,
            })
        );
        let binding = AdminRoleBinding {
            id: "arb_1".into(),
            admin_id: "adm_1".into(),
            role: AdminRole::TrustAdmin,
            tenant_id: Some("ten_a".into()),
            status: Status::Disabled,
            revision: 4,
        };
        assert_eq!(
            body(&AppliedObject::try_from(Applied::OperatorRoleBinding(binding)).unwrap()),
            json!({
                "id": "arb_1", "admin_id": "adm_1", "role": "trust_admin",
                "tenant_id": "ten_a", "status": "disabled", "revision": 4,
            })
        );
        let summary = AdminCredentialSummary {
            id: "crd_1".into(),
            admin_id: "adm_1".into(),
            status: Status::Enabled,
            revoked_at: None,
        };
        assert_eq!(
            body(&CredentialSummaryObject::try_from(summary).unwrap()),
            json!({"id": "crd_1", "admin_id": "adm_1", "status": "enabled", "revoked_at": null})
        );
    }

    /// An egress entry approved: exactly the instance view's members and
    /// its revision, `purpose` and `status` by their stored names, no
    /// tenant.
    #[test]
    fn an_egress_entry_body() {
        use crate::persistence::registry::{EgressAllowlistEntry, EgressPurpose};
        let entry = EgressAllowlistEntry {
            id: "egr_1".into(),
            purpose: EgressPurpose::TokenReview,
            exact_destination: "https://k8s.example/apis/authentication.k8s.io/v1/tokenreviews"
                .into(),
            status: Status::Enabled,
            revision: 2,
        };
        assert_eq!(
            body(&AppliedObject::try_from(Applied::EgressAllowlistEntry(entry)).unwrap()),
            json!({
                "id": "egr_1", "purpose": "token_review",
                "exact_destination": "https://k8s.example/apis/authentication.k8s.io/v1/tokenreviews",
                "status": "enabled", "revision": 2,
            })
        );
    }

    /// A grant approved: exactly its columns and both lists, `mode`,
    /// `status` and `activation_state` by their stored names,
    /// `resource_constraints` as the stored object (not the plan's text),
    /// `valid_until` in microseconds or `null`; a time an `i64` cannot hold
    /// is an unreadable timestamp.
    #[test]
    fn a_service_grant_body() {
        use crate::persistence::registry::{ActivationState, GrantMode};
        let grant = ServiceGrant {
            id: "grt_1".into(),
            tenant_id: "ten_a".into(),
            name: "grant-1".into(),
            actor_principal_id: "wld_1".into(),
            target_service_id: Some("svc_1".into()),
            mode: GrantMode::Delegation,
            scopes: vec!["read".into()],
            default_scopes: None,
            resource_constraints: object(json!({"ratio": 1.5, "a": [1]})),
            max_ttl: 300,
            valid_until: Some(UNIX_EPOCH + Duration::from_micros(1_790_000_000_123_456)),
            status: Status::Enabled,
            activation_state: ActivationState::NotRequired,
            allowed_binding_ids: vec!["bnd_1".into(), "bnd_2".into()],
            resource_server_ids: vec!["rs_1".into()],
            revision: 3,
        };
        assert_eq!(
            body(&AppliedObject::try_from(Applied::ServiceGrant(grant.clone())).unwrap()),
            json!({
                "id": "grt_1", "tenant_id": "ten_a", "name": "grant-1",
                "actor_principal_id": "wld_1", "target_service_id": "svc_1",
                "mode": "delegation", "scopes": ["read"], "default_scopes": null,
                "resource_constraints": {"a": [1], "ratio": 1.5}, "max_ttl": 300,
                "valid_until": 1_790_000_000_123_456_i64, "status": "enabled",
                "activation_state": "not_required",
                "allowed_binding_ids": ["bnd_1", "bnd_2"], "resource_server_ids": ["rs_1"],
                "revision": 3,
            })
        );
        let direct = ServiceGrant {
            target_service_id: None,
            mode: GrantMode::Direct,
            valid_until: None,
            default_scopes: Some(vec![]),
            ..grant.clone()
        };
        let direct = body(&AppliedObject::try_from(Applied::ServiceGrant(direct)).unwrap());
        // The size bound's rendering of a grant is this body's length.
        for grant in [
            grant.clone(),
            ServiceGrant {
                target_service_id: None,
                default_scopes: Some(vec!["read".into()]),
                valid_until: None,
                ..grant.clone()
            },
        ] {
            let measured = RenderedGrant {
                id: &grant.id,
                tenant_id: &grant.tenant_id,
                name: &grant.name,
                actor_principal_id: &grant.actor_principal_id,
                target_service_id: grant.target_service_id.as_deref(),
                mode: grant.mode.as_str(),
                scopes: &grant.scopes,
                default_scopes: grant.default_scopes.as_deref(),
                resource_constraints: &grant.resource_constraints,
                max_ttl: grant.max_ttl,
                valid_until: grant
                    .valid_until
                    .map(|at| microseconds(at, "service_grant", "valid_until", "grt_1").unwrap()),
                status: grant.status.as_str(),
                activation_state: grant.activation_state.as_str(),
                allowed_binding_ids: &grant.allowed_binding_ids,
                resource_server_ids: &grant.resource_server_ids,
                revision: grant.revision,
            }
            .encoded_len();
            let answered = AppliedObject::try_from(Applied::ServiceGrant(grant)).unwrap();
            assert_eq!(measured, serde_json::to_vec(&answered).unwrap().len());
        }
        assert_eq!(
            (
                &direct["target_service_id"],
                &direct["mode"],
                &direct["valid_until"],
                &direct["default_scopes"]
            ),
            (&Value::Null, &json!("direct"), &Value::Null, &json!([]))
        );
        let far = ServiceGrant {
            valid_until: Some(UNIX_EPOCH + Duration::from_secs(u64::MAX / 1_000_000)),
            ..grant
        };
        let err = AppliedObject::try_from(Applied::ServiceGrant(far)).unwrap_err();
        let RegistryError::UnreadableTimestamp { table, column, .. } = &err else {
            panic!("{err:?}");
        };
        assert_eq!((*table, *column), ("service_grant", "valid_until"));
    }

    /// A binding approved: exactly its columns, `profile` and `status` by
    /// their stored names, `claim_match_policy` an object of strings.
    #[test]
    fn a_principal_binding_body() {
        use crate::persistence::registry::BindingProfile;
        let binding = PrincipalBinding {
            id: "bnd_1".into(),
            tenant_id: "ten_a".into(),
            name: "deploy-main".into(),
            trust_source_id: "tsrc_1".into(),
            profile: BindingProfile::GithubProduction,
            claim_match_policy: BTreeMap::from([
                ("repository".into(), "org/repo".into()),
                ("ref".into(), "refs/heads/main".into()),
            ]),
            workload_principal_id: "wld_1".into(),
            status: Status::Disabled,
            revision: 2,
        };
        assert_eq!(
            body(&AppliedObject::try_from(Applied::PrincipalBinding(binding)).unwrap()),
            json!({
                "id": "bnd_1", "tenant_id": "ten_a", "name": "deploy-main",
                "trust_source_id": "tsrc_1", "profile": "github_production",
                "claim_match_policy": {"ref": "refs/heads/main", "repository": "org/repo"},
                "workload_principal_id": "wld_1", "status": "disabled", "revision": 2,
            })
        );
    }

    /// An operator object's time an `i64` cannot hold is an unreadable
    /// timestamp (500), as a keyset version's.
    #[test]
    fn an_unrepresentable_operator_time_is_an_unreadable_timestamp() {
        use crate::persistence::registry::AdminIdentity;
        let far = UNIX_EPOCH + Duration::from_secs(u64::MAX / 1_000_000);
        let enrolled = Applied::OperatorEnrolled {
            identity: AdminIdentity {
                id: "adm_1".into(),
                status: Status::Enabled,
                created_at: far,
            },
            credential: credential(),
        };
        let revoked = AdminCredential {
            revoked_at: Some(far),
            ..credential()
        };
        for (applied, expected) in [
            (enrolled, ("admin_identity", "created_at")),
            (
                Applied::OperatorCredential(revoked),
                ("admin_credential", "revoked_at"),
            ),
        ] {
            let err = AppliedObject::try_from(applied).unwrap_err();
            let RegistryError::UnreadableTimestamp { table, column, .. } = &err else {
                panic!("{err:?}");
            };
            assert_eq!((*table, *column), expected);
        }
    }
}
