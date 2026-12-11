//! The trust source writes (S4-2): the create of a tenant's trust source
//! and its update (see the module docs of [`crate::admin_http`], "Trust
//! sources").
//!
//! The tenant is the path's, never the body's: the body names no tenant and
//! no source ID (the path names the first, the server generates the
//! second, [`IdKind::TrustSource`]). A write is the request layer
//! ([`AdminWrite`] with the default bound, [`parameter`], [`no_nul`]), then
//! [`run_write`] with [`submit_create_source_with_flagged_event`] or
//! [`submit_update_source_with_flagged_event`], which decide everything
//! else: the authorization (the tenant's `trust_admin`, before any target
//! is read), the class of an update (Q2: disable-only or widening, from
//! the stored row, never the caller), the gate (`acknowledge_widening`, the
//! policy row, the mode), the destination syntax, the algorithm names and
//! the signature algorithm policy, the egress entries and the audit events.
//! A route adds no check of its own: a source is locked by the path's
//! tenant and its ID, so a source of another tenant is the 404 of a
//! missing one, after the authorization.

use std::str::FromStr;

use axum::extract::{Path, State, rejection::PathRejection};
use serde::Deserialize;
use serde::de::{self, Deserializer, Unexpected};
use sqlx::{Postgres, Transaction};

use super::keysets::{WireStatus, status};
use super::objects::SourceObject;
use super::operations::OperationBody;
use super::write::{AdminWrite, Written, no_nul, parameter, required, run_write};
use super::{AdminHttpError, AdminState};
use crate::ids::IdKind;
use crate::operation::{Gated, Submission};
use crate::persistence::registry::{
    AssertionProfile, JsonObject, NewTrustSource, ReplayMode, TrustSource, TrustSourceChanges,
    TrustSourceKind,
};
use crate::trust::{
    SourceWriteError, submit_create_source_with_flagged_event,
    submit_update_source_with_flagged_event,
};

/// The `deserialize_with` of a body's `kind`, `assertion_profile` and
/// `replay_mode`: a JSON string, parsed as the registry parses the stored
/// value (the type's `FromStr`), so the stored names and nothing else. No
/// derived `Deserialize`: serde's enum forms are not a string, and a
/// malformed body (400), as a `status` ([`status`]).
fn stored<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: FromStr,
{
    let text = String::deserialize(deserializer)?;
    T::from_str(&text)
        .map_err(|_| de::Error::invalid_value(Unexpected::Str(&text), &"a stored name"))
}

/// The body of a create: every member of the new source but its ID, its
/// tenant and its `cluster_id`, all required (a nullable one included, sent
/// as `null` where the source's kind leaves it unset), and
/// `acknowledge_widening`, which may be left out (false). The kind decides
/// which of the kind-specific members are set; the database's kind checks
/// refuse the others (400). `cluster_id` is server-generated
/// (OQ-ADR011-1), so it is an unknown member here (400), `null` included,
/// as `id` and `tenant_id` are.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CreateBody {
    name: String,
    #[serde(deserialize_with = "stored")]
    kind: TrustSourceKind,
    exact_issuer: String,
    #[serde(deserialize_with = "required")]
    discovery_url: Option<String>,
    #[serde(deserialize_with = "required")]
    jwks_keyset_id: Option<String>,
    #[serde(deserialize_with = "required")]
    token_review_endpoint: Option<String>,
    #[serde(deserialize_with = "required")]
    ca_bundle_ref: Option<String>,
    #[serde(deserialize_with = "required")]
    ca_fingerprint: Option<String>,
    #[serde(deserialize_with = "required")]
    reviewer_credential_ref: Option<String>,
    #[serde(deserialize_with = "required")]
    review_timeout_ms: Option<i32>,
    audiences: Vec<String>,
    #[serde(deserialize_with = "required")]
    algorithms: Option<Vec<String>>,
    proof_bounds: JsonObject,
    #[serde(deserialize_with = "stored")]
    assertion_profile: AssertionProfile,
    #[serde(deserialize_with = "required")]
    stale_revocation_acknowledged: Option<bool>,
    #[serde(deserialize_with = "stored")]
    replay_mode: ReplayMode,
    #[serde(deserialize_with = "status")]
    status: WireStatus,
    #[serde(default)]
    acknowledge_widening: bool,
}

impl CreateBody {
    /// The new source `id` of `tenant_id` (the path's), with `cluster_id`
    /// (generated) when its kind is `kubernetes_token_review` and none
    /// otherwise, and the acknowledgement.
    fn into_new(self, id: &str, tenant_id: &str, cluster_id: &str) -> (NewTrustSource, bool) {
        let cluster_id =
            (self.kind == TrustSourceKind::KubernetesTokenReview).then(|| cluster_id.to_owned());
        let new = NewTrustSource {
            id: id.to_owned(),
            tenant_id: tenant_id.to_owned(),
            name: self.name,
            kind: self.kind,
            exact_issuer: self.exact_issuer,
            discovery_url: self.discovery_url,
            jwks_keyset_id: self.jwks_keyset_id,
            cluster_id,
            token_review_endpoint: self.token_review_endpoint,
            ca_bundle_ref: self.ca_bundle_ref,
            ca_fingerprint: self.ca_fingerprint,
            reviewer_credential_ref: self.reviewer_credential_ref,
            review_timeout_ms: self.review_timeout_ms,
            audiences: self.audiences,
            algorithms: self.algorithms,
            proof_bounds: self.proof_bounds,
            assertion_profile: self.assertion_profile,
            stale_revocation_acknowledged: self.stale_revocation_acknowledged,
            replay_mode: self.replay_mode,
            status: self.status.into(),
        };
        (new, self.acknowledge_widening)
    }
}

/// The body of an update: the source's fifteen mutable members, all
/// required (a `PATCH` replaces them all; a nullable one is sent as
/// `null`), the source's `expected_revision`, required, and
/// `acknowledge_widening`, which may be left out (false) and which only a
/// widening update needs. `kind`, `jwks_keyset_id` and `cluster_id` are
/// immutable, so they are unknown members here (400), as are the tenant and
/// the ID.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct UpdateBody {
    name: String,
    exact_issuer: String,
    #[serde(deserialize_with = "required")]
    discovery_url: Option<String>,
    #[serde(deserialize_with = "required")]
    token_review_endpoint: Option<String>,
    #[serde(deserialize_with = "required")]
    ca_bundle_ref: Option<String>,
    #[serde(deserialize_with = "required")]
    ca_fingerprint: Option<String>,
    #[serde(deserialize_with = "required")]
    reviewer_credential_ref: Option<String>,
    #[serde(deserialize_with = "required")]
    review_timeout_ms: Option<i32>,
    audiences: Vec<String>,
    #[serde(deserialize_with = "required")]
    algorithms: Option<Vec<String>>,
    proof_bounds: JsonObject,
    #[serde(deserialize_with = "stored")]
    assertion_profile: AssertionProfile,
    #[serde(deserialize_with = "required")]
    stale_revocation_acknowledged: Option<bool>,
    #[serde(deserialize_with = "stored")]
    replay_mode: ReplayMode,
    #[serde(deserialize_with = "status")]
    status: WireStatus,
    expected_revision: i64,
    #[serde(default)]
    acknowledge_widening: bool,
}

impl UpdateBody {
    /// The changes, the expected revision and the acknowledgement.
    fn into_changes(self) -> (TrustSourceChanges, i64, bool) {
        let changes = TrustSourceChanges {
            name: self.name,
            exact_issuer: self.exact_issuer,
            discovery_url: self.discovery_url,
            token_review_endpoint: self.token_review_endpoint,
            ca_bundle_ref: self.ca_bundle_ref,
            ca_fingerprint: self.ca_fingerprint,
            reviewer_credential_ref: self.reviewer_credential_ref,
            review_timeout_ms: self.review_timeout_ms,
            audiences: self.audiences,
            algorithms: self.algorithms,
            proof_bounds: self.proof_bounds,
            assertion_profile: self.assertion_profile,
            stale_revocation_acknowledged: self.stale_revocation_acknowledged,
            replay_mode: self.replay_mode,
            status: self.status.into(),
        };
        (changes, self.expected_revision, self.acknowledge_widening)
    }
}

/// The answer of a gated write: the applied source, as `applied` wraps it
/// (201 for a create, 200 for an update), or the pending operation (202),
/// read back in the write's transaction. The source is the object an
/// approval of its operation answers too ([`SourceObject`]).
async fn written(
    transaction: &mut Transaction<'static, Postgres>,
    tenant_id: &str,
    gated: Gated<TrustSource>,
    applied: fn(SourceObject) -> Written<SourceObject, OperationBody>,
) -> Result<Written<SourceObject, OperationBody>, SourceWriteError> {
    match gated {
        Gated::Applied(source) => Ok(applied(SourceObject::from(source))),
        Gated::Pending(pending) => OperationBody::pending(transaction, Some(tenant_id), &pending)
            .await
            .map(Written::Pending)
            .map_err(SourceWriteError::Registry),
    }
}

/// `POST /admin/v1/tenants/{tenant}/trust-sources`: 201 with the source
/// when the create applied, 202 with the pending operation when it needs a
/// second approver. Every create is widening.
pub(super) async fn create(
    State(state): State<AdminState>,
    path: Result<Path<String>, PathRejection>,
    write: AdminWrite<CreateBody>,
) -> Result<Written<SourceObject, OperationBody>, AdminHttpError> {
    let AdminWrite { peer, body } = write;
    let Path(tenant_id) = parameter(path)?;
    no_nul([tenant_id.as_str()])?;
    // The second ID is the source's `cluster_id`, used only by a
    // `kubernetes_token_review` source (drawn for every create, inferred:
    // an unused ID costs nothing). The last ID is the signature algorithm
    // policy's flagged-use event's, written only when an applied create
    // names a flagged algorithm.
    let kinds = [
        IdKind::TrustSource,
        IdKind::TrustSourceCluster,
        IdKind::AdministrativeOperation,
        IdKind::AuditEvent,
        IdKind::AuditEvent,
    ];
    run_write(&state, &peer, kinds, |transaction, call| {
        Box::pin(async move {
            let [
                source_id,
                cluster_id,
                operation_id,
                event_id,
                flagged_event_id,
            ] = &call.ids;
            let (new, acknowledge_widening) = body.into_new(source_id, &tenant_id, cluster_id);
            let submission = Submission {
                public_identity: call.public_identity,
                acknowledge_widening,
                operation_id,
                event_id,
                now: call.now,
            };
            let gated = submit_create_source_with_flagged_event(
                transaction,
                &submission,
                &new,
                Some(flagged_event_id),
            )
            .await?;
            written(transaction, &tenant_id, gated, Written::Created).await
        })
    })
    .await
}

/// `PATCH /admin/v1/tenants/{tenant}/trust-sources/{source}`: a
/// disable-only update applies at once (200), without the acknowledgement;
/// a widening one applies (200) or waits for a second approver (202), as a
/// create.
pub(super) async fn update(
    State(state): State<AdminState>,
    path: Result<Path<(String, String)>, PathRejection>,
    write: AdminWrite<UpdateBody>,
) -> Result<Written<SourceObject, OperationBody>, AdminHttpError> {
    let AdminWrite { peer, body } = write;
    let Path((tenant_id, source_id)) = parameter(path)?;
    no_nul([tenant_id.as_str(), source_id.as_str()])?;
    // The last ID is the flagged-use event's, as for a create.
    let kinds = [
        IdKind::AdministrativeOperation,
        IdKind::AuditEvent,
        IdKind::AuditEvent,
    ];
    run_write(&state, &peer, kinds, |transaction, call| {
        Box::pin(async move {
            let [operation_id, event_id, flagged_event_id] = &call.ids;
            let (changes, expected_revision, acknowledge_widening) = body.into_changes();
            let submission = Submission {
                public_identity: call.public_identity,
                acknowledge_widening,
                operation_id,
                event_id,
                now: call.now,
            };
            let target = (tenant_id.as_str(), source_id.as_str(), expected_revision);
            let gated = submit_update_source_with_flagged_event(
                transaction,
                &submission,
                target,
                &changes,
                Some(flagged_event_id),
            )
            .await?;
            written(transaction, &tenant_id, gated, Written::Updated).await
        })
    })
    .await
}

#[cfg(test)]
mod tests {
    use axum::{
        body::Body,
        extract::{FromRequest, Request},
        http::header,
    };
    use serde::de::DeserializeOwned;
    use serde_json::{Value, json};

    use super::*;
    use crate::admin_http::AdminPeer;
    use crate::admin_http::write::WRITE_BODY_LIMIT;
    use crate::persistence::registry::Status;

    /// `body` as the request layer reads a write body (with a peer).
    async fn parse<T: DeserializeOwned + Send>(body: &str) -> Result<T, AdminHttpError> {
        let mut request = Request::builder()
            .method("POST")
            .uri("/")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_owned()))
            .unwrap();
        request.extensions_mut().insert(
            AdminPeer::from_peer_spki(&[
                0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00, 0x51, 0xf4,
                0x58, 0x9a, 0x4c, 0xc7, 0x8f, 0xa1, 0xb0, 0xb8, 0xb6, 0x2c, 0x23, 0xeb, 0x53, 0x90,
                0x68, 0x97, 0x4c, 0x29, 0xee, 0x0c, 0x6a, 0x22, 0x94, 0x40, 0x51, 0x8d, 0x91, 0x63,
                0xf0, 0xe4,
            ])
            .unwrap(),
        );
        Ok(
            AdminWrite::<T, WRITE_BODY_LIMIT>::from_request(request, &())
                .await?
                .body,
        )
    }

    /// A valid create body: a `kubernetes_token_review` source, every
    /// member set or `null`, `acknowledge_widening` left out.
    fn create_value() -> Value {
        json!({
            "name": "cluster",
            "kind": "kubernetes_token_review",
            "exact_issuer": "https://kubernetes.default.svc",
            "discovery_url": null,
            "jwks_keyset_id": null,
            "token_review_endpoint": "https://k8s.example/review",
            "ca_bundle_ref": "ca_k3s",
            "ca_fingerprint": "sha256:ca",
            "reviewer_credential_ref": "reviewer_k3s",
            "review_timeout_ms": 5000,
            "audiences": ["aud"],
            "algorithms": null,
            "proof_bounds": {"max_ttl_s": 600},
            "assertion_profile": "projected_service_account",
            "stale_revocation_acknowledged": null,
            "replay_mode": "reusable",
            "status": "enabled",
        })
    }

    /// A valid update body: an `oidc_discovery` source's members and the
    /// expected revision, `acknowledge_widening` left out.
    fn update_value() -> Value {
        json!({
            "name": "issuer",
            "exact_issuer": "https://issuer.example",
            "discovery_url": "https://issuer.example/.well-known/openid-configuration",
            "token_review_endpoint": null,
            "ca_bundle_ref": null,
            "ca_fingerprint": null,
            "reviewer_credential_ref": null,
            "review_timeout_ms": null,
            "audiences": ["https://identity.example.com"],
            "algorithms": ["RS256"],
            "proof_bounds": {"skew": 1.5},
            "assertion_profile": "on_demand_jwt",
            "stale_revocation_acknowledged": null,
            "replay_mode": "single_use",
            "status": "disabled",
            "expected_revision": 3,
        })
    }

    fn with(mut body: Value, name: &str, value: Value) -> String {
        body[name] = value;
        body.to_string()
    }

    fn without(mut body: Value, name: &str) -> String {
        body.as_object_mut().unwrap().remove(name);
        body.to_string()
    }

    #[tokio::test]
    async fn a_create_body_takes_every_member_but_the_tenant_and_the_ids() {
        let body: CreateBody = parse(&create_value().to_string()).await.unwrap();
        let (new, acknowledged) = body.into_new("tsrc_1", "ten_a", "clst_1");
        assert!(!acknowledged);
        assert_eq!(
            new,
            NewTrustSource {
                id: "tsrc_1".into(),
                tenant_id: "ten_a".into(),
                name: "cluster".into(),
                kind: TrustSourceKind::KubernetesTokenReview,
                exact_issuer: "https://kubernetes.default.svc".into(),
                discovery_url: None,
                jwks_keyset_id: None,
                cluster_id: Some("clst_1".into()),
                token_review_endpoint: Some("https://k8s.example/review".into()),
                ca_bundle_ref: Some("ca_k3s".into()),
                ca_fingerprint: Some("sha256:ca".into()),
                reviewer_credential_ref: Some("reviewer_k3s".into()),
                review_timeout_ms: Some(5000),
                audiences: vec!["aud".into()],
                algorithms: None,
                proof_bounds: json!({"max_ttl_s": 600}).as_object().unwrap().clone(),
                assertion_profile: AssertionProfile::ProjectedServiceAccount,
                stale_revocation_acknowledged: None,
                replay_mode: ReplayMode::Reusable,
                status: Status::Enabled,
            }
        );
        let body: CreateBody = parse(&with(
            with(create_value(), "status", json!("disabled"))
                .parse::<Value>()
                .unwrap(),
            "acknowledge_widening",
            json!(true),
        ))
        .await
        .unwrap();
        let (new, acknowledged) = body.into_new("tsrc_2", "ten_b", "clst_2");
        assert!(acknowledged);
        assert_eq!(
            (new.id.as_str(), new.tenant_id.as_str(), new.status),
            ("tsrc_2", "ten_b", Status::Disabled)
        );
        assert_eq!(new.cluster_id.as_deref(), Some("clst_2"));
        // Every other kind has no cluster: the generated ID is not used.
        for (kind, mut body) in [
            ("oidc_discovery", create_value()),
            ("uploaded_jwks", create_value()),
        ] {
            body["kind"] = json!(kind);
            let body: CreateBody = parse(&body.to_string()).await.unwrap();
            let (new, _) = body.into_new("tsrc_3", "ten_a", "clst_3");
            assert_eq!(new.cluster_id, None, "{kind}");
        }
    }

    #[tokio::test]
    async fn an_update_body_takes_the_fifteen_mutable_members_and_the_revision() {
        let body: UpdateBody = parse(&update_value().to_string()).await.unwrap();
        let (changes, expected_revision, acknowledged) = body.into_changes();
        assert_eq!(expected_revision, 3);
        assert!(!acknowledged);
        assert_eq!(
            changes,
            TrustSourceChanges {
                name: "issuer".into(),
                exact_issuer: "https://issuer.example".into(),
                discovery_url: Some(
                    "https://issuer.example/.well-known/openid-configuration".into()
                ),
                token_review_endpoint: None,
                ca_bundle_ref: None,
                ca_fingerprint: None,
                reviewer_credential_ref: None,
                review_timeout_ms: None,
                audiences: vec!["https://identity.example.com".into()],
                algorithms: Some(vec!["RS256".into()]),
                proof_bounds: json!({"skew": 1.5}).as_object().unwrap().clone(),
                assertion_profile: AssertionProfile::OnDemandJwt,
                stale_revocation_acknowledged: None,
                replay_mode: ReplayMode::SingleUse,
                status: Status::Disabled,
            }
        );
        let body: UpdateBody = parse(&with(
            with(update_value(), "acknowledge_widening", json!(true))
                .parse::<Value>()
                .unwrap(),
            "expected_revision",
            json!(-1),
        ))
        .await
        .unwrap();
        let (changes, expected_revision, acknowledged) = body.into_changes();
        assert_eq!((expected_revision, acknowledged), (-1, true));
        assert_eq!(changes.status, Status::Disabled);
    }

    /// Every member is required (a nullable one included), any other member
    /// is refused (the tenant, the ID, the read-only and, on an update, the
    /// immutable ones), and every enum member is one of its stored names as
    /// a JSON string.
    #[tokio::test]
    async fn a_malformed_source_body_is_400() {
        let mut creates = Vec::new();
        for name in create_value().as_object().unwrap().keys() {
            creates.push(without(create_value(), name));
        }
        for (name, value) in [
            ("tenant_id", json!("ten_a")),
            ("id", json!("tsrc_mine")),
            // Server-generated: refused even as `null`.
            ("cluster_id", json!("cl_mine")),
            ("cluster_id", Value::Null),
            ("revision", json!(1)),
            ("expected_revision", json!(0)),
            ("Name", json!("x")),
        ] {
            creates.push(with(create_value(), name, value));
        }
        for (name, value) in [
            ("kind", json!("oidc")),
            ("kind", json!({"oidc_discovery": null})),
            ("kind", Value::Null),
            ("assertion_profile", json!("Reusable_jwt")),
            ("assertion_profile", json!(["reusable_jwt"])),
            ("replay_mode", json!("single-use")),
            ("replay_mode", json!({"reusable": []})),
            ("status", json!("Enabled")),
            ("status", json!({"enabled": null})),
            ("review_timeout_ms", json!(2_147_483_648_i64)),
            ("review_timeout_ms", json!(1.5)),
            ("review_timeout_ms", json!("5000")),
            ("audiences", Value::Null),
            ("audiences", json!("aud")),
            ("algorithms", json!("RS256")),
            ("proof_bounds", json!([])),
            ("proof_bounds", Value::Null),
            ("stale_revocation_acknowledged", json!("true")),
            ("name", Value::Null),
            ("exact_issuer", json!(1)),
            ("acknowledge_widening", Value::Null),
            ("acknowledge_widening", json!("true")),
        ] {
            creates.push(with(create_value(), name, value));
        }
        for body in creates {
            assert_eq!(
                parse::<CreateBody>(&body).await.unwrap_err(),
                AdminHttpError::INVALID_REQUEST,
                "{body}"
            );
        }
        let mut updates = Vec::new();
        for name in update_value().as_object().unwrap().keys() {
            updates.push(without(update_value(), name));
        }
        for (name, value) in [
            ("tenant_id", json!("ten_a")),
            ("id", json!("tsrc_1")),
            ("kind", json!("oidc_discovery")),
            ("jwks_keyset_id", Value::Null),
            ("cluster_id", Value::Null),
            ("revision", json!(3)),
        ] {
            updates.push(with(update_value(), name, value));
        }
        for (name, value) in [
            ("expected_revision", Value::Null),
            ("expected_revision", json!("3")),
            ("expected_revision", json!(3.0)),
            ("status", json!("retired")),
            ("status", json!(false)),
            ("replay_mode", json!("SINGLE_USE")),
            ("discovery_url", json!(["https://issuer.example/"])),
        ] {
            updates.push(with(update_value(), name, value));
        }
        // Not one JSON object.
        updates.push("[]".to_owned());
        updates.push("null".to_owned());
        for body in updates {
            assert_eq!(
                parse::<UpdateBody>(&body).await.unwrap_err(),
                AdminHttpError::INVALID_REQUEST,
                "{body}"
            );
        }
    }
}
