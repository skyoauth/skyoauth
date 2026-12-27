//! The trust source writes (S4-2): the create of a tenant's trust source
//! and its update (see the module docs of [`crate::admin_http`], "Trust
//! sources").
//!
//! The tenant is the path's, never the body's: the body names no tenant and
//! no source ID (the path names the first, the server generates the
//! second, [`IdKind::TrustSource`]). A write is the request layer
//! ([`AdminWrite`] with the default bound, [`parameter`], [`no_nul`]), then
//! [`run_write`] with [`submit_create_source_with_flagged_event`],
//! [`submit_update_source_with_flagged_event`] or, for the short disable
//! ([`DisableBody`]), [`submit_disable_source`], which decide everything
//! else: the authorization (the tenant's `trust_admin`, before any target
//! is read), the class of an update (Q2: disable-only or widening, from
//! the stored row, never the caller), the gate (`acknowledge_widening`, the
//! policy row, the mode), the destination syntax, the algorithm names and
//! the signature algorithm policy, the egress entries and the audit events.
//! The short disable is status-only: it sets `status` and the revision,
//! reads and classifies no other member, and is never gated or refused for
//! the tenant's status; stored `proof_bounds` its answer cannot render
//! answer `null` ([`SourceObject`] from
//! [`DisabledSource`](crate::trust::DisabledSource)), and the disable
//! stands.
//! A route adds no check of its own: a source is locked by the path's
//! tenant and its ID, so a source of another tenant is the 404 of a
//! missing one, after the authorization.
//!
//! The reads (`GET .../trust-sources`, [`list`], and
//! `GET .../trust-sources/{source}`, [`read`]) answer each source as the
//! writes do ([`SourceObject`]), in one `REPEATABLE READ`, `READ ONLY`
//! transaction: the caller's `trust_admin` binding on the path's tenant
//! (401 for a credential that authenticates no one, 403 for a usable one
//! without it, both before any row is read), then the source or the page,
//! so both see one snapshot. A page holds at most `limit` sources and its
//! body, as written, at most [`SOURCES_PAGE_BUDGET`] bytes except a page
//! of one source, listed alone whatever its size; its `next` is set
//! exactly when a source follows.
//! Both read `proof_bounds` as text and answer each source as the short
//! disable does ([`rendered`]): a stored number beyond `f64` range clamped
//! to the largest finite `f64` of its sign, and bounds that cannot be
//! rendered (nesting to `serde_json`'s recursion limit or deeper) `null`,
//! for that source alone, so a page never loses its other sources for one
//! such row, and a page measures each element as rendered.

use std::str::FromStr;

use axum::{
    Json,
    extract::{Path, State, rejection::PathRejection},
};
use serde::de::{self, Deserializer, Unexpected};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, Postgres, Transaction};

use super::dry_run::{Preview, Target};
use super::keysets::{WireStatus, status, trust_admin_read};
use super::objects::SourceObject;
use super::operations::{ListParams, OperationBody, end_read, list_query, store};
use super::page_body::{trim, unwritable};
use super::write::{
    AcknowledgeWidening, AdminWrite, Runner, WRITE_BODY_LIMIT, Written, acknowledgement,
    no_acknowledgement, no_nul, parameter, required,
};
use super::{AdminHttpError, AdminPeer, AdminState};
use crate::ids::IdKind;
use crate::operation::{Gated, Submission};
use crate::persistence::registry::{
    AssertionProfile, JsonObject, NewTrustSource, ReplayMode, TrustSource, TrustSourceChanges,
    TrustSourceKind, TrustSourcePage, TrustSourceText, list_trust_source_page,
    read_trust_source_text,
};
use crate::trust::{
    SourceWriteError, rendered_source, submit_create_source_with_flagged_event,
    submit_disable_source, submit_update_source_with_flagged_event,
};

/// The `deserialize_with` of a body's `kind`, `assertion_profile` and
/// `replay_mode`: a JSON string, parsed as the registry parses the stored
/// value (the type's `FromStr`), so the stored names and nothing else. No
/// derived `Deserialize`: serde's enum forms are not a string, and a
/// malformed body (400), as a `status` ([`status`]). An egress entry
/// create's `purpose` too (`egress`).
pub(super) fn stored<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: FromStr,
{
    let text = String::deserialize(deserializer)?;
    T::from_str(&text)
        .map_err(|_| de::Error::invalid_value(Unexpected::Str(&text), &"a stored name"))
}

/// The `deserialize_with` of a list of stored names (a resource server's
/// `allowed_profiles`, in `resource_servers`): a JSON array of strings,
/// each parsed as [`stored`] parses one.
pub(super) fn stored_list<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: FromStr,
{
    Vec::<String>::deserialize(deserializer)?
        .iter()
        .map(|text| {
            T::from_str(text)
                .map_err(|_| de::Error::invalid_value(Unexpected::Str(text), &"a stored name"))
        })
        .collect()
}

/// The body of a create: every member of the new source but its ID, its
/// tenant and its `cluster_id`, all required (a nullable one included, sent
/// as `null` where the source's kind leaves it unset), and
/// `acknowledge_widening`, which may be left out (false). The kind decides
/// which of the kind-specific members are set; the database's kind checks,
/// which a pending create runs before it is queued, refuse the others
/// (400). `cluster_id` is server-generated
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

/// The short disable of an update (public-api API-157's exception):
/// exactly `{"status":"disabled","expected_revision":n}`, no other member,
/// `acknowledge_widening` included. A `status` other than `"disabled"` is
/// not this body. A resource server's `PATCH` takes it too
/// (`resource_servers`).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DisableBody {
    #[serde(deserialize_with = "disabled")]
    #[expect(dead_code, reason = "read to refuse every other status")]
    status: (),
    pub(super) expected_revision: i64,
}

/// The `deserialize_with` of [`DisableBody`]'s `status`: the string
/// `"disabled"` ([`status`]) and nothing else.
fn disabled<'de, D: Deserializer<'de>>(deserializer: D) -> Result<(), D::Error> {
    match status(deserializer)? {
        WireStatus::Disabled => Ok(()),
        WireStatus::Enabled => Err(de::Error::invalid_value(
            Unexpected::Str("enabled"),
            &r#""disabled""#,
        )),
    }
}

/// The body of `PATCH .../trust-sources/{source}` (and, with its own full
/// replace `R`, of a resource server's `PATCH`): the short disable when
/// the body is exactly that shape, else the full replace, whose every
/// member is then required. So a body with one more member than the short
/// disable, or `"status":"enabled"` and the revision alone, is a full
/// replace with members missing (400).
#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub(super) enum PatchBody<R = UpdateBody> {
    Disable(DisableBody),
    Replace(Box<R>),
}

acknowledgement!(CreateBody, UpdateBody);
no_acknowledgement!(DisableBody);

/// The full replace's acknowledgement; the short disable takes none.
impl<R: AcknowledgeWidening> AcknowledgeWidening for PatchBody<R> {
    fn acknowledge_widening(&mut self) {
        match self {
            Self::Disable(_) => {}
            Self::Replace(body) => body.acknowledge_widening(),
        }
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
pub(super) async fn create<R: Runner>(
    State(state): State<AdminState>,
    path: Result<Path<String>, PathRejection>,
    write: AdminWrite<CreateBody, WRITE_BODY_LIMIT, R>,
) -> Result<R::Answer<SourceObject, OperationBody>, AdminHttpError> {
    let AdminWrite { peer, body, .. } = write;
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
    let tenant = tenant_id.clone();
    let preview = Preview::create(move |source: &SourceObject| {
        vec![Target::Source {
            tenant,
            source: source.id().to_owned(),
        }]
    });
    R::run(&state, &peer, kinds, preview, |transaction, call| {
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
/// create. The short disable ([`DisableBody`]) is a status-only update,
/// disable-only by construction ([`submit_disable_source`]): applied at
/// once (200) once authorized at the expected revision, never pending,
/// its answer's `proof_bounds` `null` when the stored value cannot be
/// rendered.
pub(super) async fn update<R: Runner>(
    State(state): State<AdminState>,
    path: Result<Path<(String, String)>, PathRejection>,
    write: AdminWrite<PatchBody, WRITE_BODY_LIMIT, R>,
) -> Result<R::Answer<SourceObject, OperationBody>, AdminHttpError> {
    let AdminWrite { peer, body, .. } = write;
    let Path((tenant_id, source_id)) = parameter(path)?;
    no_nul([tenant_id.as_str(), source_id.as_str()])?;
    // The last ID is the flagged-use event's, as for a create.
    let kinds = [
        IdKind::AdministrativeOperation,
        IdKind::AuditEvent,
        IdKind::AuditEvent,
    ];
    let expected_revision = match &body {
        PatchBody::Disable(body) => body.expected_revision,
        PatchBody::Replace(body) => body.expected_revision,
    };
    let target = Target::Source {
        tenant: tenant_id.clone(),
        source: source_id.clone(),
    };
    let preview = Preview::update(target, expected_revision);
    R::run(&state, &peer, kinds, preview, |transaction, call| {
        Box::pin(async move {
            let [operation_id, event_id, flagged_event_id] = &call.ids;
            let mut submission = Submission {
                public_identity: call.public_identity,
                acknowledge_widening: false,
                operation_id,
                event_id,
                now: call.now,
            };
            let gated = match body {
                PatchBody::Disable(DisableBody {
                    expected_revision, ..
                }) => {
                    let target = (tenant_id.as_str(), source_id.as_str(), expected_revision);
                    let disabled = submit_disable_source(transaction, &submission, target).await?;
                    return Ok(Written::Updated(SourceObject::from(disabled)));
                }
                PatchBody::Replace(body) => {
                    let (changes, expected_revision, acknowledge_widening) = body.into_changes();
                    submission.acknowledge_widening = acknowledge_widening;
                    let target = (tenant_id.as_str(), source_id.as_str(), expected_revision);
                    submit_update_source_with_flagged_event(
                        transaction,
                        &submission,
                        target,
                        &changes,
                        Some(flagged_event_id),
                    )
                    .await?
                }
            };
            written(transaction, &tenant_id, gated, Written::Updated).await
        })
    })
    .await
}

/// One page of a tenant's trust sources: each the object a write answers,
/// and the cursor of the next page (the last ID) when a source follows the
/// last one listed, else `null`. As the keyset versions read and the
/// operation lists, a full page with nothing behind it has `next`
/// `null`, and a short page is not the last unless `next` is `null` (the
/// page is also cut by [`SOURCES_PAGE_BUDGET`]).
#[derive(Debug, Serialize)]
pub(super) struct SourcesPage {
    sources: Vec<SourceObject>,
    next: Option<String>,
}

/// The page budget of the trust sources read: 1 MiB, the most bytes a page
/// body holds, measured as [`trimmed`] writes it, except a page of one
/// source, listed alone whatever its size. The same number bounds what
/// [`list_trust_source_page`] fetches, by PostgreSQL's estimate of each
/// source. A source's `audiences`, `algorithms` and `proof_bounds` have no
/// bound of their own in the database (only the write's 64 KiB body bounds
/// them), so 500 sources could otherwise make a page of tens of MiB.
pub(super) const SOURCES_PAGE_BUDGET: usize = 1_048_576;

/// The bytes of a page body besides its sources, the commas between them
/// and its `next`: `{"sources":[` (12), `],"next":` (9) and `}` (1).
const PAGE_ENVELOPE: usize = 22;

/// The page of `sources`, the fetched sources by ID, where `more` says
/// whether a source follows the last of them: the leading sources whose
/// page body, `{"sources":[<e1>,...],"next":<n>}` with each element and
/// `<n>` measured as written, is at most `budget` bytes, but always the
/// first, and `next` the last listed ID exactly when a source follows it
/// ([`trim`]).
fn trimmed(
    sources: Vec<SourceObject>,
    more: bool,
    budget: usize,
) -> Result<SourcesPage, serde_json::Error> {
    let (sources, next) = trim(sources, more, (budget, PAGE_ENVELOPE), SourceObject::id)?;
    Ok(SourcesPage { sources, next })
}

/// `GET /admin/v1/tenants/{tenant}/trust-sources`: one page of the
/// tenant's trust sources by ID byte-wise, enabled and disabled alike, each
/// as a write answers it. The page is bounded by `limit` and by
/// [`SOURCES_PAGE_BUDGET`]: [`list_trust_source_page`] fetches the sources
/// that PostgreSQL's estimate fits in it, then [`trimmed`] leaves out the
/// trailing ones the page body as written does not fit; `next` is set
/// exactly when a source follows the page's last.
pub(super) async fn list(
    peer: AdminPeer,
    State(state): State<AdminState>,
    path: Result<Path<String>, PathRejection>,
    query: ListParams,
) -> Result<Json<SourcesPage>, AdminHttpError> {
    let Path(tenant_id) = parameter(path)?;
    no_nul([tenant_id.as_str()])?;
    let query = list_query(query)?;
    let page = query.page();
    let mut transaction = trust_admin_read(&state, &peer, &tenant_id).await?;
    let fetch_budget = i64::try_from(SOURCES_PAGE_BUDGET).unwrap_or(i64::MAX);
    let TrustSourcePage { sources, more } =
        list_trust_source_page(&mut transaction, &tenant_id, page, fetch_budget)
            .await
            .map_err(store)?;
    end_read(transaction).await?;
    let sources = sources.into_iter().map(rendered).collect();
    let page = trimmed(sources, more, SOURCES_PAGE_BUDGET).map_err(unwritable)?;
    Ok(Json(page))
}

/// The object of a source read with its `proof_bounds` as text, as the
/// short disable answers it ([`rendered_source`]): a stored number beyond
/// `f64` range clamped, and bounds that cannot be rendered `null`, for this
/// source alone. A page measures each element as rendered here.
fn rendered(stored: TrustSourceText) -> SourceObject {
    SourceObject::from(rendered_source(stored))
}

/// `GET /admin/v1/tenants/{tenant}/trust-sources/{source}`: the source, as
/// a write answers it (the bare object, as an operation read answers its
/// operation); a source the path's tenant does not hold, another tenant's
/// included, is 404, the bytes of a missing one.
pub(super) async fn read(
    peer: AdminPeer,
    State(state): State<AdminState>,
    path: Result<Path<(String, String)>, PathRejection>,
) -> Result<Json<SourceObject>, AdminHttpError> {
    let Path((tenant_id, source_id)) = parameter(path)?;
    no_nul([tenant_id.as_str(), source_id.as_str()])?;
    let mut transaction = trust_admin_read(&state, &peer, &tenant_id).await?;
    let source = object(&mut transaction, &tenant_id, &source_id).await?;
    end_read(transaction).await?;
    Ok(Json(source))
}

/// The source as [`read`] answers it, read on `connection` (by `read`, and
/// by a dry run).
pub(super) async fn object(
    connection: &mut PgConnection,
    tenant_id: &str,
    source_id: &str,
) -> Result<SourceObject, AdminHttpError> {
    let source = read_trust_source_text(&mut *connection, tenant_id, source_id)
        .await
        .map_err(store)?;
    Ok(rendered(source))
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
    async fn parse<T: DeserializeOwned + AcknowledgeWidening + Send>(
        body: &str,
    ) -> Result<T, AdminHttpError> {
        let mut request = Request::builder()
            .method("POST")
            .uri("/")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_owned()))
            .unwrap();
        request.extensions_mut().insert(
            AdminPeer::from_peer_spki(
                &[
                    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00, 0x51,
                    0xf4, 0x58, 0x9a, 0x4c, 0xc7, 0x8f, 0xa1, 0xb0, 0xb8, 0xb6, 0x2c, 0x23, 0xeb,
                    0x53, 0x90, 0x68, 0x97, 0x4c, 0x29, 0xee, 0x0c, 0x6a, 0x22, 0x94, 0x40, 0x51,
                    0x8d, 0x91, 0x63, 0xf0, 0xe4,
                ],
                [],
            )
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
            // The route's body too: none of these is the short disable.
            assert_eq!(
                parse::<PatchBody>(&body).await.unwrap_err(),
                AdminHttpError::INVALID_REQUEST,
                "{body}"
            );
        }
    }

    /// The `PATCH` body is the short disable only when it is exactly
    /// `{"status":"disabled","expected_revision":n}`; anything else is the
    /// full replace, a disable with every member included.
    #[tokio::test]
    async fn a_patch_body_is_the_short_disable_or_the_full_replace() {
        let short = r#"{"status":"disabled","expected_revision":7}"#;
        let Ok(PatchBody::Disable(body)) = parse::<PatchBody>(short).await else {
            panic!("{short}");
        };
        assert_eq!(body.expected_revision, 7);
        let spaced = "{ \"expected_revision\" : -1 , \"status\" : \"disabled\" }";
        let Ok(PatchBody::Disable(body)) = parse::<PatchBody>(spaced).await else {
            panic!("{spaced}");
        };
        assert_eq!(body.expected_revision, -1);
        // A full body, a disable among them, is the full replace, as
        // `UpdateBody` reads it.
        for body in [
            update_value().to_string(),
            with(update_value(), "status", json!("enabled")),
            with(update_value(), "acknowledge_widening", json!(true)),
        ] {
            let Ok(PatchBody::Replace(patch)) = parse::<PatchBody>(&body).await else {
                panic!("{body}");
            };
            let update: UpdateBody = parse(&body).await.unwrap();
            assert_eq!(patch.into_changes(), update.into_changes(), "{body}");
        }
        // Not the short disable, and not a full body either: 400.
        for body in [
            r#"{"status":"enabled","expected_revision":7}"#,
            r#"{"expected_revision":7}"#,
            r#"{"status":"disabled"}"#,
            r#"{"status":"disabled","expected_revision":7,"name":"issuer"}"#,
            r#"{"status":"disabled","expected_revision":7,"acknowledge_widening":true}"#,
            r#"{"status":"disabled","expected_revision":7,"acknowledge_widening":false}"#,
            r#"{"status":"disabled","expected_revision":7,"revision":7}"#,
            r#"{"status":"disabled","expected_revision":"7"}"#,
            r#"{"status":"disabled","expected_revision":7.0}"#,
            r#"{"status":"disabled","expected_revision":null}"#,
            r#"{"status":null,"expected_revision":7}"#,
            r#"{"status":"DISABLED","expected_revision":7}"#,
            r#"{"status":"disabled","status":"disabled","expected_revision":7}"#,
            r#"{"status":"disabled","expected_revision":7,"expected_revision":7}"#,
            r#"{"status":"disab\u0000led","expected_revision":7}"#,
            r#"[{"status":"disabled","expected_revision":7}]"#,
            "{}",
        ] {
            assert_eq!(
                parse::<PatchBody>(body).await.unwrap_err(),
                AdminHttpError::INVALID_REQUEST,
                "{body}"
            );
        }
    }

    /// The source object of an `uploaded_jwks` source `n` whose ID has a
    /// character JSON escapes and grows with `n`, and whose `proof_bounds`
    /// holds a pad of `pad` bytes and a number beyond `u64`, which is
    /// written with an exponent.
    fn page_source(n: usize, pad: usize) -> SourceObject {
        let proof_bounds = json!({"pad": "x".repeat(pad), "big": 1.8446744073709552e19});
        SourceObject::from(TrustSource {
            id: format!("tsrc_\\{}{n}", "a".repeat(n)),
            tenant_id: "ten_a".into(),
            name: format!("source-{n}"),
            kind: TrustSourceKind::UploadedJwks,
            exact_issuer: "https://issuer.example".into(),
            discovery_url: None,
            jwks_keyset_id: Some("ks_1".into()),
            cluster_id: None,
            token_review_endpoint: None,
            ca_bundle_ref: None,
            ca_fingerprint: None,
            reviewer_credential_ref: None,
            review_timeout_ms: None,
            audiences: vec!["https://identity.example.com".into()],
            algorithms: Some(vec!["ES256".into()]),
            proof_bounds: proof_bounds.as_object().unwrap().clone(),
            assertion_profile: AssertionProfile::ReusableJwt,
            stale_revocation_acknowledged: None,
            replay_mode: ReplayMode::Reusable,
            status: Status::Enabled,
            revision: 1,
        })
    }

    /// A page holds the most leading sources whose body, as the page is
    /// written (the envelope, each element, the commas and `next`), is at
    /// most the budget, and at least the first: for every budget at, one
    /// byte below and one byte above each prefix's written body, the page
    /// is that prefix, written exactly as measured, and its `next` is its
    /// last ID exactly when a source follows it (one left out, or `more`).
    #[test]
    fn a_page_holds_the_sources_its_written_body_fits() {
        let pads = [100, 0, 300, 50, 7];
        let sources = || -> Vec<SourceObject> {
            (pads.iter().enumerate())
                .map(|(n, pad)| page_source(n, *pad))
                .collect()
        };
        assert_pages_fit(&sources);
        // No source: the envelope and `null`.
        let page = trimmed(Vec::new(), false, 0).unwrap();
        assert_eq!(
            serde_json::to_string(&page).unwrap(),
            r#"{"sources":[],"next":null}"#
        );
        assert_eq!(PAGE_ENVELOPE, r#"{"sources":[],"next":}"#.len());
        // The number beyond `u64` is written with an exponent.
        let one = serde_json::to_string(&page_source(0, 0)).unwrap();
        assert!(one.contains(r#""big":1.8446744073709552e+19"#), "{one}");
    }

    /// The source `n` of [`page_source`], read with its `proof_bounds` as
    /// the text `bounds` ([`rendered`]).
    fn rendered_page_source(n: usize, bounds: String) -> SourceObject {
        let source = TrustSource {
            id: page_source(n, 0).id().to_owned(),
            tenant_id: "ten_a".into(),
            name: format!("source-{n}"),
            kind: TrustSourceKind::UploadedJwks,
            exact_issuer: "https://issuer.example".into(),
            discovery_url: None,
            jwks_keyset_id: Some("ks_1".into()),
            cluster_id: None,
            token_review_endpoint: None,
            ca_bundle_ref: None,
            ca_fingerprint: None,
            reviewer_credential_ref: None,
            review_timeout_ms: None,
            audiences: vec!["https://identity.example.com".into()],
            algorithms: Some(vec!["ES256".into()]),
            proof_bounds: JsonObject::new(),
            assertion_profile: AssertionProfile::ReusableJwt,
            stale_revocation_acknowledged: None,
            replay_mode: ReplayMode::Reusable,
            status: Status::Enabled,
            revision: 1,
        };
        rendered(TrustSourceText {
            source,
            proof_bounds: bounds,
        })
    }

    /// A page of sources read with their `proof_bounds` as text measures
    /// each as rendered, as it writes it: a number beyond `f64` range
    /// clamped (a stored text far longer than its element), bounds nested
    /// beyond `serde_json`'s recursion limit `null`, beside sources that
    /// render as stored, and a number beyond `u64` (an element longer than
    /// its stored text). Each element is exactly its rendering, and every
    /// page body fits its budget as written.
    #[test]
    fn a_page_measures_each_source_as_rendered() {
        let huge = "9".repeat(400);
        let deep = format!("{{\"d\": {}1{}}}", "[".repeat(200), "]".repeat(200));
        let bounds = [
            format!("{{\"n\": {huge}, \"m\": [-{huge}], \"s\": \"{huge}\"}}"),
            deep.clone(),
            "{\"max_ttl_s\": 600}".to_owned(),
            format!(
                "{{\"big\": [{}], \"pad\": \"{}\"}}",
                ["18446744073709551617"; 5].join(", "),
                "x".repeat(90)
            ),
            deep,
        ];
        let sources = || -> Vec<SourceObject> {
            (bounds.iter().enumerate())
                .map(|(n, text)| rendered_page_source(n, text.clone()))
                .collect()
        };
        let written: Vec<Value> = sources()
            .iter()
            .map(|source| serde_json::to_value(source).unwrap()["proof_bounds"].clone())
            .collect();
        let max = f64::MAX;
        assert_eq!(
            written,
            [
                json!({"n": max, "m": [-max], "s": huge}),
                Value::Null,
                json!({"max_ttl_s": 600}),
                json!({"big": vec![1.8446744073709552e19; 5], "pad": "x".repeat(90)}),
                Value::Null,
            ]
        );
        let first = serde_json::to_string(&sources()[0]).unwrap();
        assert!(
            first.contains(r#""m":[-1.7976931348623157e+308],"n":1.7976931348623157e+308"#),
            "{first}"
        );
        // Clamped, far shorter than stored; beyond `u64`, longer.
        let len = |value: &Value| serde_json::to_string(value).unwrap().len();
        assert!(len(&written[0]) + 700 < bounds[0].len(), "{first}");
        assert!(len(&written[3]) > bounds[3].len(), "{}", bounds[3]);
        assert_pages_fit(&sources);
    }

    /// For every budget at, one byte below and one byte above each prefix's
    /// written body of `sources()`, the page is that prefix, written exactly
    /// as measured, and its `next` is its last ID exactly when a source
    /// follows it (one left out, or `more`).
    fn assert_pages_fit(sources: &dyn Fn() -> Vec<SourceObject>) {
        let count = sources().len();
        let ids: Vec<String> = sources().iter().map(|s| s.id().to_owned()).collect();
        for more in [false, true] {
            let written = |taken: usize| {
                let next = (more || taken < count).then(|| ids[taken - 1].clone());
                let sources = sources().into_iter().take(taken).collect();
                serde_json::to_vec(&SourcesPage { sources, next })
                    .unwrap()
                    .len()
            };
            let lens: Vec<usize> = (1..=count).map(written).collect();
            let budgets = lens.iter().flat_map(|len| [len - 1, *len, len + 1]);
            for budget in budgets.chain([0, PAGE_ENVELOPE, usize::MAX]) {
                let expected = (1..=count)
                    .filter(|taken| lens[taken - 1] <= budget)
                    .max()
                    .unwrap_or(1);
                let page = trimmed(sources(), more, budget).unwrap();
                let body = serde_json::to_vec(&page).unwrap().len();
                assert_eq!(page.sources.len(), expected, "{more} {budget}");
                assert_eq!(body, lens[expected - 1], "{more} {budget}");
                assert!(expected == 1 || body <= budget, "{more} {budget}");
                let next = (more || expected < count).then(|| ids[expected - 1].clone());
                assert_eq!(page.next, next, "{more} {budget}");
            }
        }
    }
}
