//! The wire bodies of the objects a write applies (S4-1; the later write
//! slices reuse them): a keyset version, a trust source and the instance
//! security policy, as an approval returns them ([`AppliedObject`]) and as a
//! direct write will; a keyset's versions read lists each version as the
//! same [`KeysetVersionObject`]. The registry models derive no `Serialize`, so each
//! body is built here, member by member, from the row the library returned
//! (see the module docs of [`crate::admin_http`], "Objects").
//!
//! No body holds a secret or a private key member: a source names its CA
//! bundle and reviewer credential by reference only (as its row does), a
//! keyset version is given by its fingerprint and not its key set, and the
//! policy leaves out the audit sink's configuration digest and validation
//! time, which are deployment configuration, not the write's.

use std::time::SystemTime;

use serde::Serialize;

use crate::operation::{Applied, microseconds_since_epoch};
use crate::persistence::registry::{
    InstanceSecurityPolicy, JsonObject, RegistryError, TrustKeysetVersion, TrustSource,
};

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

impl TryFrom<TrustKeysetVersion> for KeysetVersionObject {
    type Error = RegistryError;

    fn try_from(version: TrustKeysetVersion) -> Result<Self, RegistryError> {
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
    proof_bounds: JsonObject,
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
            proof_bounds: source.proof_bounds,
            assertion_profile: source.assertion_profile.as_str(),
            stale_revocation_acknowledged: source.stale_revocation_acknowledged,
            replay_mode: source.replay_mode.as_str(),
            status: source.status.as_str(),
            revision: source.revision,
        }
    }
}

/// The instance security policy: its ID, the one member writable online
/// (`widening_second_approver`), the deployment's `single_actor_mode` and
/// the revision.
#[derive(Debug, Serialize)]
pub(super) struct PolicyObject {
    instance_id: String,
    widening_second_approver: bool,
    single_actor_mode: bool,
    revision: i64,
}

impl From<InstanceSecurityPolicy> for PolicyObject {
    fn from(policy: InstanceSecurityPolicy) -> Self {
        Self {
            instance_id: policy.instance_id,
            widening_second_approver: policy.widening_second_approver,
            single_actor_mode: policy.single_actor_mode,
            revision: policy.revision,
        }
    }
}

/// The object an approval applied, serialized as the object itself.
#[derive(Debug, Serialize)]
#[serde(untagged)]
pub(super) enum AppliedObject {
    KeysetVersion(KeysetVersionObject),
    Source(Box<SourceObject>),
    InstanceSecurityPolicy(PolicyObject),
}

impl TryFrom<Applied> for AppliedObject {
    type Error = RegistryError;

    fn try_from(applied: Applied) -> Result<Self, RegistryError> {
        Ok(match applied {
            Applied::KeysetVersion(version) => Self::KeysetVersion(version.try_into()?),
            Applied::Source(source) => Self::Source(Box::new(source.into())),
            Applied::InstanceSecurityPolicy(policy) => Self::InstanceSecurityPolicy(policy.into()),
            // The operator objects have no wire form before their routes
            // (S5d): an approve route that applied one fails closed, and
            // its transaction rolls back, so the operation stays pending.
            Applied::OperatorEnrolled { .. }
            | Applied::OperatorCredential(_)
            | Applied::OperatorRoleBinding(_) => {
                return Err(RegistryError::Other(sqlx::Error::Encode(
                    "an operator object has no wire form yet".into(),
                )));
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use serde_json::{Value, json};

    use super::*;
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

    /// The policy: no sink member.
    #[test]
    fn a_policy_body() {
        let policy = InstanceSecurityPolicy {
            instance_id: "019a9f3c-5b2e-7c41-9d8e-0123456789ab".into(),
            widening_second_approver: true,
            single_actor_mode: false,
            audit_sink_config_digest: Some(vec![0xab; 32]),
            audit_sink_validated_at: Some(UNIX_EPOCH),
            revision: 4,
        };
        let applied = AppliedObject::try_from(Applied::InstanceSecurityPolicy(policy)).unwrap();
        assert_eq!(
            body(&applied),
            json!({
                "instance_id": "019a9f3c-5b2e-7c41-9d8e-0123456789ab",
                "widening_second_approver": true, "single_actor_mode": false, "revision": 4,
            })
        );
    }

    /// An operator object has no wire form before its routes (S5d): the
    /// conversion fails, which rolls the approve route's write back.
    #[test]
    fn an_operator_object_has_no_wire_form_yet() {
        use crate::persistence::registry::{
            AdminCredential, AdminIdentity, AdminRole, AdminRoleBinding,
        };
        let credential = AdminCredential {
            id: "crd_1".into(),
            admin_id: "adm_1".into(),
            public_identity: "spki-sha256:00".into(),
            trust_anchor_ref: "deployment/operator-ca".into(),
            status: Status::Enabled,
            revoked_at: None,
        };
        let binding = AdminRoleBinding {
            id: "arb_1".into(),
            admin_id: "adm_1".into(),
            role: AdminRole::SecurityAdmin,
            tenant_id: None,
            status: Status::Enabled,
            revision: 1,
        };
        for applied in [
            Applied::OperatorEnrolled {
                identity: AdminIdentity {
                    id: "adm_1".into(),
                    status: Status::Enabled,
                    created_at: UNIX_EPOCH,
                },
                credential: credential.clone(),
            },
            Applied::OperatorCredential(credential),
            Applied::OperatorRoleBinding(binding),
        ] {
            assert!(matches!(
                AppliedObject::try_from(applied),
                Err(RegistryError::Other(_))
            ));
        }
    }
}
