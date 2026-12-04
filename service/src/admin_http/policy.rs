//! The widening toggle (S4-1): `PATCH /admin/v1/instance-security-policy`,
//! which sets `widening_second_approver` through [`submit_widening_toggle`]
//! (see the module docs of [`crate::admin_http`], "The widening toggle").
//! Its read (`GET`) is not served yet.

use serde::Deserialize;

use super::objects::PolicyObject;
use super::operations::OperationBody;
use super::write::{AdminWrite, Written, run_write};
use super::{AdminHttpError, AdminState};
use crate::ids::IdKind;
use crate::operation::{ApprovalError, Gated, Submission, submit_widening_toggle};
use axum::extract::State;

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

/// `PATCH /admin/v1/instance-security-policy`: 200 with the policy when the
/// toggle applied, 202 with the pending operation when it needs a second
/// approver.
pub(super) async fn toggle(
    State(state): State<AdminState>,
    write: AdminWrite<ToggleBody>,
) -> Result<Written<PolicyObject, OperationBody>, AdminHttpError> {
    let AdminWrite { peer, body } = write;
    let kinds = [IdKind::AdministrativeOperation, IdKind::AuditEvent];
    run_write(&state, &peer, kinds, |transaction, call| {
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
                Gated::Applied(policy) => Ok(Written::Updated(PolicyObject::from(policy))),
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
            AdminPeer::from_peer_spki(&[
                0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00, 0x51, 0xf4,
                0x58, 0x9a, 0x4c, 0xc7, 0x8f, 0xa1, 0xb0, 0xb8, 0xb6, 0x2c, 0x23, 0xeb, 0x53, 0x90,
                0x68, 0x97, 0x4c, 0x29, 0xee, 0x0c, 0x6a, 0x22, 0x94, 0x40, 0x51, 0x8d, 0x91, 0x63,
                0xf0, 0xe4,
            ])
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
