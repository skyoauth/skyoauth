//! The approve, cancel and reject of a pending operation (S4-1), on the
//! instance path and on a tenant's (see the module docs of
//! [`crate::admin_http`], "Approve, cancel and reject").
//!
//! The approve is exactly: the peer, the query, `Content-Type` and path
//! ([`AdminWrite`]), the credential ([`AdminWrite`] checks it before it
//! reads the body, in a bounded read transaction of its own, the anchored
//! check first), the body's bytes, the approval's reads
//! ([`read_approval`]: `prepare_approval`'s reads, in another bounded read
//! transaction, the anchored check and the credential again at their entry,
//! ended before the plan is parsed), the parse
//! ([`ApprovalRead::prepare`], a keyset create's projection on the Stage A
//! pool, with no transaction open), then [`run_write`]:
//! `BEGIN ISOLATION LEVEL READ COMMITTED`, the transaction's `lock_timeout`
//! and `statement_timeout` (the state's bounds, for that transaction
//! only), the anchor and the credential again, four IDs (the approve's
//! operation, its event, the applied write's event and the signature
//! algorithm policy's flagged-use event, written only for a flagged key),
//! [`approve_operation_with_flagged_event`] and nothing else, `COMMIT`.
//! The two read transactions before it take no row lock and run with the
//! same bounds (the S7 note, 2(c)): a wait past either, behind a table
//! lock, is 503 `auth_unavailable` with `Retry-After: 1`. No prepared
//! approval is kept or reused across requests; `approve_operation`
//! rechecks everything under its locks and is the authority (the policy
//! proposal's hook H2).

use axum::{
    Json,
    extract::{Path, State, rejection::PathRejection},
};
use serde::{
    Deserialize, Deserializer, Serialize,
    de::{self, Unexpected},
};

use super::objects::AppliedObject;
use super::operations::{bounded_read, end_read};
use super::write::{AdminWrite, failed, no_acknowledgement, no_nul, parameter, run_write};
use super::{AdminHttpError, AdminPeer, AdminState};
use crate::ids::IdKind;
use crate::jwk::base64url;
use crate::operation::{
    ApprovalEcho, ApprovalError, ApprovalIds, ApprovalRead, ApprovalScope, OUTCOME_CANCELLED,
    OUTCOME_REJECTED, RequestDigest, RevokeIds, approve_operation_with_flagged_event,
    cancel_operation, read_approval_in, reject_operation,
};
use crate::persistence::registry::{RegistryError, authenticate_operator};

/// The body of an approve: the pending operation's `request_digest`
/// (canonical unpadded base64url of its 32 bytes, 43 characters, as the
/// operation reads return it)
/// and `expected_revision`, both required, nothing else.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ApproveBody {
    #[serde(deserialize_with = "digest")]
    request_digest: RequestDigest,
    expected_revision: i64,
}

/// A `request_digest`: canonical unpadded base64url (no padding, no other
/// alphabet, no noncanonical last character) of exactly 32 bytes; anything
/// else is a malformed body (400).
fn digest<'de, D: Deserializer<'de>>(deserializer: D) -> Result<RequestDigest, D::Error> {
    let text = String::deserialize(deserializer)?;
    let bytes = base64url::decode(&text)
        .map_err(|_| de::Error::invalid_value(Unexpected::Str("..."), &"unpadded base64url"))?;
    RequestDigest::try_from(bytes.as_slice())
        .map_err(|_| de::Error::invalid_length(bytes.len(), &"32 bytes"))
}

/// The body of a cancel or a reject: exactly `{}` (the library takes no
/// echo for either).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct EmptyBody {}

no_acknowledgement!(ApproveBody, EmptyBody);

/// An approve's 200: `{"result":"applied","operation_id":"<the approved
/// operation>","object":{...}}`, the object the approval applied.
#[derive(Debug, Serialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub(super) enum ApprovedBody {
    Applied {
        operation_id: String,
        object: AppliedObject,
    },
}

/// The bytes of an approve's 200 for the operation `operation_id` that
/// applied `applied`, serialized as [`approve`] answers them (`None` where
/// the route answers an error), for the core pilot
/// (`crate::operation::pilot`, test builds only), which compares its
/// result with the served one.
#[cfg(test)]
pub(crate) fn approved_body_bytes(
    operation_id: &str,
    applied: crate::operation::Applied,
) -> Option<Vec<u8>> {
    let body = ApprovedBody::Applied {
        operation_id: operation_id.into(),
        object: AppliedObject::try_from(applied).ok()?,
    };
    serde_json::to_vec(&body).ok()
}

/// A cancel's or a reject's 200: `{"id":"<the operation>","outcome":
/// "cancelled"|"rejected"}`.
#[derive(Debug, Serialize)]
pub(super) struct RevokedBody {
    id: String,
    outcome: &'static str,
}

/// The path of an instance operation: its ID.
fn instance_path(
    path: Result<Path<String>, PathRejection>,
) -> Result<(Option<String>, String), AdminHttpError> {
    let Path(operation_id) = parameter(path)?;
    no_nul([operation_id.as_str()])?;
    Ok((None, operation_id))
}

/// The path of a tenant's operation: the tenant's ID and the operation's.
fn tenant_path(
    path: Result<Path<(String, String)>, PathRejection>,
) -> Result<(Option<String>, String), AdminHttpError> {
    let Path((tenant_id, operation_id)) = parameter(path)?;
    no_nul([tenant_id.as_str(), operation_id.as_str()])?;
    Ok((Some(tenant_id), operation_id))
}

fn scope_of(tenant_id: Option<&str>) -> ApprovalScope<'_> {
    match tenant_id {
        None => ApprovalScope::Instance,
        Some(tenant_id) => ApprovalScope::Tenant(tenant_id),
    }
}

/// The approval's reads ([`read_approval_in`], `prepare_approval`'s reads
/// with its errors) in one bounded read transaction ([`bounded_read`]:
/// `REPEATABLE READ`, `READ ONLY`, the state's timeouts set first), ended
/// before this returns, so the caller parses the plan with no transaction
/// open (the S7 note, 2(c)). At their entry, the anchored check
/// ([`AdminPeer::check_anchor`], run by [`bounded_read`]): a peer whose credential's
/// `trust_anchor_ref` is not one of its references is 401
/// `unauthenticated` before the approver's lookup. A wait past either
/// bound, behind a table lock (the reads take no row lock), is 503
/// `auth_unavailable` with `Retry-After: 1`, as is every other 503 here (a
/// pool or connection failure included): nothing was written.
pub(super) async fn read_approval(
    state: &AdminState,
    peer: &AdminPeer,
    scope: ApprovalScope<'_>,
    operation_id: &str,
) -> Result<ApprovalRead, AdminHttpError> {
    read_in_transaction(state, peer, scope, operation_id)
        .await
        .map_err(AdminHttpError::retryable_if_unavailable)
}

/// [`read_approval`], with the errors as every read maps them.
async fn read_in_transaction(
    state: &AdminState,
    peer: &AdminPeer,
    scope: ApprovalScope<'_>,
    operation_id: &str,
) -> Result<ApprovalRead, AdminHttpError> {
    // `prepare_approval`'s entry: the anchor (in `bounded_read`) before the
    // approver's lookup.
    let mut transaction = bounded_read(state, peer).await?;
    // A credential revoked since the extractor's check authenticates no
    // one: 401, before the reads would refuse it as the approver (403).
    match authenticate_operator(&mut *transaction, peer.public_identity()).await {
        Ok(true) => {}
        Ok(false) => return Err(AdminHttpError::UNAUTHENTICATED),
        Err(err) => return Err(failed::<RegistryError>(&err)),
    }
    let read = read_approval_in(
        &mut transaction,
        peer.public_identity(),
        scope,
        operation_id,
        state.clock.now(),
    )
    .await;
    match read {
        Ok(read) => {
            end_read(transaction).await?;
            Ok(read)
        }
        Err(err) => {
            // Rolled back as the transaction drops: it wrote nothing.
            drop(transaction);
            Err(failed(&err))
        }
    }
}

async fn approve(
    state: &AdminState,
    peer: &AdminPeer,
    (tenant_id, operation_id): (Option<String>, String),
    body: ApproveBody,
) -> Result<Json<ApprovedBody>, AdminHttpError> {
    let read = read_approval(state, peer, scope_of(tenant_id.as_deref()), &operation_id).await?;
    // The read transaction has ended: the parse (a keyset create's on the
    // Stage A pool) holds no connection, snapshot or lock.
    let prepared = read
        .prepare(state.allowed)
        .await
        .map_err(|err| failed(&err))?;
    let echo = ApprovalEcho {
        request_digest: body.request_digest,
        expected_revision: body.expected_revision,
    };
    // The last ID is the signature algorithm policy's flagged-use event's,
    // written only when the approved write uses a flagged key.
    let kinds = [
        IdKind::AdministrativeOperation,
        IdKind::AuditEvent,
        IdKind::AuditEvent,
        IdKind::AuditEvent,
    ];
    let object = run_write(state, peer, kinds, |transaction, call| {
        Box::pin(async move {
            let [
                approve_operation_id,
                approve_event_id,
                write_event_id,
                flagged_event_id,
            ] = &call.ids;
            let ids = ApprovalIds {
                approve_operation_id,
                approve_event_id,
                write_event_id,
            };
            let applied = approve_operation_with_flagged_event(
                transaction,
                call.public_identity,
                scope_of(tenant_id.as_deref()),
                &prepared,
                &echo,
                &ids,
                flagged_event_id,
                call.clock,
            )
            .await?;
            AppliedObject::try_from(applied).map_err(ApprovalError::Registry)
        })
    })
    .await?;
    Ok(Json(ApprovedBody::Applied {
        operation_id,
        object,
    }))
}

/// A cancel or a reject.
#[derive(Clone, Copy)]
enum Revocation {
    Cancel,
    Reject,
}

async fn revoke(
    state: &AdminState,
    peer: &AdminPeer,
    (tenant_id, operation_id): (Option<String>, String),
    revocation: Revocation,
) -> Result<Json<RevokedBody>, AdminHttpError> {
    let kinds = [IdKind::AdministrativeOperation, IdKind::AuditEvent];
    let id = operation_id.clone();
    let outcome = run_write(state, peer, kinds, |transaction, call| {
        Box::pin(async move {
            let [revoking_operation_id, event_id] = &call.ids;
            let ids = RevokeIds {
                revoking_operation_id,
                event_id,
            };
            let scope = scope_of(tenant_id.as_deref());
            match revocation {
                Revocation::Cancel => {
                    let public_identity = call.public_identity;
                    cancel_operation(transaction, public_identity, scope, &id, &ids, call.now)
                        .await
                        .map(|()| OUTCOME_CANCELLED)
                }
                Revocation::Reject => {
                    let public_identity = call.public_identity;
                    reject_operation(transaction, public_identity, scope, &id, &ids, call.now)
                        .await
                        .map(|()| OUTCOME_REJECTED)
                }
            }
        })
    })
    .await?;
    Ok(Json(RevokedBody {
        id: operation_id,
        outcome,
    }))
}

/// `POST /admin/v1/operations/{operation}/approve`.
pub(super) async fn approve_instance(
    State(state): State<AdminState>,
    path: Result<Path<String>, PathRejection>,
    write: AdminWrite<ApproveBody>,
) -> Result<Json<ApprovedBody>, AdminHttpError> {
    let AdminWrite { peer, body, .. } = write;
    approve(&state, &peer, instance_path(path)?, body).await
}

/// `POST /admin/v1/tenants/{tenant}/operations/{operation}/approve`.
pub(super) async fn approve_tenant(
    State(state): State<AdminState>,
    path: Result<Path<(String, String)>, PathRejection>,
    write: AdminWrite<ApproveBody>,
) -> Result<Json<ApprovedBody>, AdminHttpError> {
    let AdminWrite { peer, body, .. } = write;
    approve(&state, &peer, tenant_path(path)?, body).await
}

/// `POST /admin/v1/operations/{operation}/cancel`.
pub(super) async fn cancel_instance(
    State(state): State<AdminState>,
    path: Result<Path<String>, PathRejection>,
    write: AdminWrite<EmptyBody>,
) -> Result<Json<RevokedBody>, AdminHttpError> {
    let AdminWrite {
        peer,
        body: EmptyBody {},
        ..
    } = write;
    revoke(&state, &peer, instance_path(path)?, Revocation::Cancel).await
}

/// `POST /admin/v1/tenants/{tenant}/operations/{operation}/cancel`.
pub(super) async fn cancel_tenant(
    State(state): State<AdminState>,
    path: Result<Path<(String, String)>, PathRejection>,
    write: AdminWrite<EmptyBody>,
) -> Result<Json<RevokedBody>, AdminHttpError> {
    let AdminWrite {
        peer,
        body: EmptyBody {},
        ..
    } = write;
    revoke(&state, &peer, tenant_path(path)?, Revocation::Cancel).await
}

/// `POST /admin/v1/operations/{operation}/reject`.
pub(super) async fn reject_instance(
    State(state): State<AdminState>,
    path: Result<Path<String>, PathRejection>,
    write: AdminWrite<EmptyBody>,
) -> Result<Json<RevokedBody>, AdminHttpError> {
    let AdminWrite {
        peer,
        body: EmptyBody {},
        ..
    } = write;
    revoke(&state, &peer, instance_path(path)?, Revocation::Reject).await
}

/// `POST /admin/v1/tenants/{tenant}/operations/{operation}/reject`.
pub(super) async fn reject_tenant(
    State(state): State<AdminState>,
    path: Result<Path<(String, String)>, PathRejection>,
    write: AdminWrite<EmptyBody>,
) -> Result<Json<RevokedBody>, AdminHttpError> {
    let AdminWrite {
        peer,
        body: EmptyBody {},
        ..
    } = write;
    revoke(&state, &peer, tenant_path(path)?, Revocation::Reject).await
}

#[cfg(test)]
mod tests {
    use axum::{
        body::Body,
        extract::{FromRequest, Request},
        http::header,
    };
    use serde::de::DeserializeOwned;
    use serde_json::json;

    use super::*;
    use crate::admin_http::objects::PolicyObject;
    use crate::admin_http::write::AcknowledgeWidening;
    use crate::persistence::registry::InstanceSecurityPolicy;

    /// 32 zero bytes in unpadded base64url.
    const ZERO_DIGEST: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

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
        Ok(AdminWrite::<T>::from_request(request, &()).await?.body)
    }

    fn approve_body(digest: &str, revision: &str) -> String {
        format!(r#"{{"request_digest":"{digest}","expected_revision":{revision}}}"#)
    }

    #[tokio::test]
    async fn an_approve_body_is_a_digest_and_a_revision() {
        let body: ApproveBody = parse(&approve_body(ZERO_DIGEST, "7")).await.unwrap();
        assert_eq!(body.request_digest.as_bytes(), &[0; 32]);
        assert_eq!(body.expected_revision, 7);
        let digest = base64url::encode(&(0..32).collect::<Vec<u8>>());
        let body: ApproveBody = parse(&approve_body(&digest, "-1")).await.unwrap();
        assert_eq!(
            body.request_digest.as_bytes().to_vec(),
            (0..32).collect::<Vec<u8>>()
        );
        assert_eq!(body.expected_revision, -1);
        // Member order is free.
        let reordered = format!(r#"{{"expected_revision":1,"request_digest":"{ZERO_DIGEST}"}}"#);
        assert!(parse::<ApproveBody>(&reordered).await.is_ok());
    }

    #[tokio::test]
    async fn a_malformed_approve_body_is_400() {
        let padded = format!("{ZERO_DIGEST}=");
        let short = &ZERO_DIGEST[..42];
        let long = format!("{ZERO_DIGEST}A");
        let standard = format!("{}+", &ZERO_DIGEST[..42]);
        let slash = format!("{}/", &ZERO_DIGEST[..42]);
        // The last character carries two bits past the 32 bytes: `B` sets
        // one (noncanonical).
        let noncanonical = format!("{}B", &ZERO_DIGEST[..42]);
        let thirty_three = base64url::encode(&[0; 33]);
        let thirty_one = base64url::encode(&[0; 31]);
        let spaced = format!(" {}", &ZERO_DIGEST[..42]);
        let bodies = [
            // Missing, unknown, repeated members.
            format!(r#"{{"request_digest":"{ZERO_DIGEST}"}}"#),
            r#"{"expected_revision":1}"#.to_owned(),
            "{}".to_owned(),
            format!(r#"{{"request_digest":"{ZERO_DIGEST}","expected_revision":1,"x":1}}"#),
            format!(
                r#"{{"request_digest":"{ZERO_DIGEST}","expected_revision":1,"acknowledge_widening":true}}"#
            ),
            format!(r#"{{"request_digest":"{ZERO_DIGEST}","expected_revision":1,"plan":"{{}}"}}"#),
            format!(
                r#"{{"request_digest":"{ZERO_DIGEST}","expected_revision":1,"expected_revision":1}}"#
            ),
            format!(
                r#"{{"request_digest":"{ZERO_DIGEST}","request_digest":"{ZERO_DIGEST}","expected_revision":1}}"#
            ),
            // Wrong types.
            approve_body(ZERO_DIGEST, r#""1""#),
            approve_body(ZERO_DIGEST, "1.0"),
            approve_body(ZERO_DIGEST, "null"),
            approve_body(ZERO_DIGEST, "9223372036854775808"),
            r#"{"request_digest":null,"expected_revision":1}"#.to_owned(),
            r#"{"request_digest":5,"expected_revision":1}"#.to_owned(),
            r#"{"request_digest":["A"],"expected_revision":1}"#.to_owned(),
            format!(r#"["{ZERO_DIGEST}",1]"#),
            // The digest's text and length.
            approve_body("", "1"),
            approve_body(&padded, "1"),
            approve_body(short, "1"),
            approve_body(&long, "1"),
            approve_body(&standard, "1"),
            approve_body(&slash, "1"),
            approve_body(&noncanonical, "1"),
            approve_body(&thirty_three, "1"),
            approve_body(&thirty_one, "1"),
            approve_body(&spaced, "1"),
            approve_body(&ZERO_DIGEST.to_lowercase().replace('a', "!"), "1"),
            approve_body(&format!("{}\\u0000", &ZERO_DIGEST[..42]), "1"),
            approve_body(&base64url::encode(&[0; 64]), "1"),
        ];
        for body in bodies {
            assert_eq!(
                parse::<ApproveBody>(&body).await.unwrap_err(),
                AdminHttpError::INVALID_REQUEST,
                "{body}"
            );
        }
    }

    #[tokio::test]
    async fn a_cancel_or_reject_body_is_exactly_an_empty_object() {
        assert!(parse::<EmptyBody>("{}").await.is_ok());
        assert!(parse::<EmptyBody>(" { } ").await.is_ok());
        for body in [
            "",
            "[]",
            "null",
            "\"\"",
            "{} {}",
            r#"{"reason":"x"}"#,
            r#"{"expected_revision":1}"#,
            r#"{"request_digest":"AAAA","expected_revision":1}"#,
            r#"{"x\u0000":1}"#,
        ] {
            assert_eq!(
                parse::<EmptyBody>(body).await.unwrap_err(),
                AdminHttpError::INVALID_REQUEST,
                "{body}"
            );
        }
    }

    #[test]
    fn the_response_bodies() {
        let approved = ApprovedBody::Applied {
            operation_id: "oper_1".into(),
            object: AppliedObject::InstanceSecurityPolicy(
                PolicyObject::try_from(InstanceSecurityPolicy {
                    instance_id: "default".into(),
                    widening_second_approver: false,
                    single_actor_mode: false,
                    audit_sink_config_digest: None,
                    audit_sink_validated_at: None,
                    revision: 3,
                })
                .unwrap(),
            ),
        };
        assert_eq!(
            serde_json::to_value(&approved).unwrap(),
            json!({"result": "applied", "operation_id": "oper_1", "object": {
                "instance_id": "default", "widening_second_approver": false,
                "single_actor_mode": false, "audit_sink_config_digest": null,
                "audit_sink_validated_at": null, "revision": 3,
            }})
        );
        for outcome in [OUTCOME_CANCELLED, OUTCOME_REJECTED] {
            let revoked = RevokedBody {
                id: "oper_1".into(),
                outcome,
            };
            assert_eq!(
                serde_json::to_value(&revoked).unwrap(),
                json!({"id": "oper_1", "outcome": outcome})
            );
        }
        assert_eq!(OUTCOME_CANCELLED, "cancelled");
        assert_eq!(OUTCOME_REJECTED, "rejected");
    }

    #[test]
    fn a_path_segment_with_a_nul_is_400() {
        assert_eq!(no_nul(["op_1", "ten_a"]), Ok(()));
        assert_eq!(
            no_nul(["op_1", "ten\0a"]),
            Err(AdminHttpError::INVALID_REQUEST)
        );
        assert_eq!(no_nul(["\0"]), Err(AdminHttpError::INVALID_REQUEST));
    }
}
