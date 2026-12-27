//! The instance security policy: the widening toggle (S4-1), `PATCH
//! /admin/v1/instance-security-policy`, which sets
//! `widening_second_approver` through [`submit_widening_toggle`], and the
//! policy's read, `GET` on the same path (S4 write router open tasks (a)
//! and (b)); see the module docs of [`crate::admin_http`], "The instance
//! security policy". Both answer the one [`PolicyObject`].

use axum::{Json, extract::State};
use serde::Deserialize;
use sqlx::PgConnection;

use super::dry_run::{Preview, Target};
use super::objects::PolicyObject;
use super::operations::{OperationBody, end_read, store};
use super::operators::security_admin_read;
use super::write::{AdminWrite, Runner, WRITE_BODY_LIMIT, Written, acknowledgement, failed};
use super::{AdminHttpError, AdminPeer, AdminState};
use crate::ids::IdKind;
use crate::operation::{ApprovalError, Gated, Submission, submit_widening_toggle};
use crate::persistence::registry::{RegistryError, get_instance_security_policy};

/// `GET /admin/v1/instance-security-policy`: the policy, as the toggle and
/// the approve of a toggle answer it (the bare object, as an operation read
/// answers its operation). An instance `security_admin`'s only, as the
/// toggle's, in one `REPEATABLE READ`, `READ ONLY` transaction: the binding
/// (401 for a credential that authenticates no one, 403 for a usable one
/// without it, whatever its tenant roles), then the row. It takes no query
/// (one is ignored) and has no 404: a missing row (before bootstrap) is
/// the toggle's `PolicyUnavailable`, through the same mapping (503 with
/// `Retry-After`).
pub(super) async fn read(
    peer: AdminPeer,
    State(state): State<AdminState>,
) -> Result<Json<PolicyObject>, AdminHttpError> {
    let mut transaction = security_admin_read(&state, &peer).await?;
    let policy = object(&mut transaction).await?;
    end_read(transaction).await?;
    Ok(Json(policy))
}

/// The policy as [`read`] answers it, read on `connection` (by `read`, and
/// by a dry run of the toggle).
pub(super) async fn object(connection: &mut PgConnection) -> Result<PolicyObject, AdminHttpError> {
    let policy = get_instance_security_policy(&mut *connection)
        .await
        .map_err(|err| match err {
            RegistryError::NotFound => failed(&ApprovalError::PolicyUnavailable),
            other => store(other),
        })?;
    PolicyObject::try_from(policy).map_err(store)
}

/// The body of the toggle: the new `widening_second_approver` and the
/// policy's `expected_revision`, both required, and
/// `acknowledge_widening`, which may be left out (false) and is needed
/// only to set the flag to false. Any other member is refused (400), not
/// ignored.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ToggleBody {
    widening_second_approver: bool,
    expected_revision: i64,
    #[serde(default)]
    acknowledge_widening: bool,
}

acknowledgement!(ToggleBody);

/// `PATCH /admin/v1/instance-security-policy`: 200 with the policy when the
/// toggle applied, 202 with the pending operation when it needs a second
/// approver.
pub(super) async fn toggle<R: Runner>(
    State(state): State<AdminState>,
    write: AdminWrite<ToggleBody, WRITE_BODY_LIMIT, R>,
) -> Result<R::Answer<PolicyObject, OperationBody>, AdminHttpError> {
    let AdminWrite { peer, body, .. } = write;
    let kinds = [IdKind::AdministrativeOperation, IdKind::AuditEvent];
    // Only setting `false` needs the acknowledgement, applied or pending.
    let preview = Preview::update(Target::Policy, body.expected_revision)
        .acknowledgement_required(!body.widening_second_approver);
    R::run(&state, &peer, kinds, preview, |transaction, call| {
        Box::pin(async move {
            let [operation_id, event_id] = &call.ids;
            let submission = Submission {
                public_identity: call.public_identity,
                acknowledge_widening: body.acknowledge_widening,
                operation_id,
                event_id,
                now: call.now,
            };
            let gated = submit_widening_toggle(
                transaction,
                &submission,
                body.expected_revision,
                body.widening_second_approver,
            )
            .await?;
            match gated {
                Gated::Applied(policy) => PolicyObject::try_from(policy)
                    .map(Written::Updated)
                    .map_err(ApprovalError::Registry),
                Gated::Pending(pending) => OperationBody::pending(transaction, None, &pending)
                    .await
                    .map(Written::Pending)
                    .map_err(ApprovalError::Registry),
            }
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

    use super::*;
    use crate::admin_http::AdminPeer;

    /// `body` as the request layer reads the toggle's body (with a peer).
    async fn parse(body: &str) -> Result<ToggleBody, AdminHttpError> {
        let mut request = Request::builder()
            .method("PATCH")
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
        Ok(AdminWrite::<ToggleBody>::from_request(request, &())
            .await?
            .body)
    }

    #[tokio::test]
    async fn the_toggle_body_and_its_optional_acknowledgement() {
        let body = parse(r#"{"widening_second_approver":false,"expected_revision":3}"#)
            .await
            .unwrap();
        assert!(!body.widening_second_approver);
        assert_eq!(body.expected_revision, 3);
        assert!(!body.acknowledge_widening);
        let body = parse(
            r#"{"acknowledge_widening":true,"expected_revision":1,"widening_second_approver":false}"#,
        )
        .await
        .unwrap();
        assert!(body.acknowledge_widening);
        let body = parse(
            r#"{"widening_second_approver":true,"expected_revision":1,"acknowledge_widening":false}"#,
        )
        .await
        .unwrap();
        assert!(body.widening_second_approver);
        assert!(!body.acknowledge_widening);
    }

    /// Any member but the three is refused, not ignored: the policy's other
    /// columns, read-only ones included, cannot be set here.
    #[tokio::test]
    async fn a_malformed_toggle_body_is_400() {
        for body in [
            "{}",
            r#"{"widening_second_approver":true}"#,
            r#"{"expected_revision":1}"#,
            r#"{"acknowledge_widening":true,"expected_revision":1}"#,
            r#"{"widening_second_approver":true,"expected_revision":1,"single_actor_mode":true}"#,
            r#"{"widening_second_approver":true,"expected_revision":1,"revision":2}"#,
            r#"{"widening_second_approver":true,"expected_revision":1,"instance_id":"x"}"#,
            r#"{"widening_second_approver":true,"expected_revision":1,"audit_sink_config_digest":null}"#,
            r#"{"widening_second_approver":true,"expected_revision":1,"Widening_second_approver":true}"#,
            r#"{"widening_second_approver":true,"widening_second_approver":false,"expected_revision":1}"#,
            r#"{"widening_second_approver":true,"expected_revision":1,"expected_revision":1}"#,
            r#"{"widening_second_approver":"true","expected_revision":1}"#,
            r#"{"widening_second_approver":1,"expected_revision":1}"#,
            r#"{"widening_second_approver":null,"expected_revision":1}"#,
            r#"{"widening_second_approver":true,"expected_revision":"1"}"#,
            r#"{"widening_second_approver":true,"expected_revision":null}"#,
            r#"{"widening_second_approver":true,"expected_revision":1,"acknowledge_widening":null}"#,
            r#"{"widening_second_approver":true,"expected_revision":1,"acknowledge_widening":"yes"}"#,
            r#"{"widening_second_approver":true,"expected_revision":1,"\u0000":1}"#,
            r#"[true,1]"#,
            r#"[true,1,true]"#,
        ] {
            assert_eq!(
                parse(body).await.unwrap_err(),
                AdminHttpError::INVALID_REQUEST,
                "{body}"
            );
        }
    }
}
