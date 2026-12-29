//! The pending-operation fixture the egress tests share
//! (`egress_approval.rs`, `admin_http_egress.rs`): an instance operation
//! inserted pending with a plan no request writes, under its own digest,
//! with its create event, past every request check.
//!
//! The actor and the times are the caller's.

use std::time::{SystemTime, UNIX_EPOCH};

use skyoauth_service::{
    operation::{ApprovalEcho, DigestEnvelope},
    persistence::{
        PgPool,
        registry::{
            AuditActor, JsonObject, NewAdministrativeOperation, NewAuditEvent,
            test_support::{append_audit_event, insert_administrative_operation},
        },
    },
};

/// A pending instance operation to insert: its ID, kind, actor and
/// expected revision, when it was requested (its create event's timestamp)
/// and when it expires.
pub struct RawOperation<'a> {
    pub id: &'a str,
    pub kind: &'a str,
    pub actor_id: &'a str,
    pub expected_revision: i64,
    pub requested_at: SystemTime,
    /// A whole microsecond, as the column stores it: the digest takes it
    /// in microseconds.
    pub expires_at: SystemTime,
}

/// Inserts `operation` pending with `plan` and its own digest, and its
/// `administrative_operation.create` event (`evt_<id>`) by its actor, in one
/// committed transaction; returns the echo an approver of it sends.
pub async fn insert_pending(
    pool: &PgPool,
    operation: &RawOperation<'_>,
    plan: JsonObject,
) -> ApprovalEcho {
    let expires_at_us = operation
        .expires_at
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_micros();
    let digest = DigestEnvelope {
        id: operation.id,
        tenant_id: None,
        actor_id: operation.actor_id,
        kind: operation.kind,
        expected_revision: operation.expected_revision,
        expires_at_us: i64::try_from(expires_at_us).unwrap(),
        plan: &plan,
    }
    .digest()
    .unwrap();
    let new = NewAdministrativeOperation {
        id: operation.id.into(),
        tenant_id: None,
        actor_id: operation.actor_id.into(),
        kind: operation.kind.into(),
        request_digest: digest.as_bytes().to_vec(),
        expected_revision: operation.expected_revision,
        immutable_plan: plan,
        expires_at: Some(operation.expires_at),
        approves_operation_id: None,
        outcome: "pending".into(),
        audit_id: format!("evt_{}", operation.id),
    };
    let mut transaction = pool.begin().await.unwrap();
    append_audit_event(
        &mut transaction,
        &NewAuditEvent {
            id: new.audit_id.clone(),
            tenant_id: None,
            timestamp: operation.requested_at,
            actor: AuditActor::Operator(operation.actor_id.into()),
            action: "administrative_operation.create".into(),
            object_id: operation.id.into(),
            previous_revision: None,
            new_revision: Some(1),
            outcome: "success".into(),
        },
    )
    .await
    .unwrap();
    insert_administrative_operation(&mut transaction, &new)
        .await
        .unwrap();
    transaction.commit().await.unwrap();
    ApprovalEcho {
        request_digest: digest,
        expected_revision: operation.expected_revision,
    }
}
