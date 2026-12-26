//! What M1a-4 ([`super::m1a_4`]) cannot show through the CLI, at library
//! level, so it runs on every platform: an approve is invisible to another
//! connection until its transaction commits. Not part of the transcript.

use std::time::SystemTime;

use skyoauth_scenarios::pg::TestDb;
use skyoauth_service::ids::{IdKind, test_support::SequentialIds};
use skyoauth_service::jwk::DEFAULT_ALLOWED_ALGORITHMS;
use skyoauth_service::operation::{
    ApprovalEcho, ApprovalIds, ApprovalScope, Clock, Gated, Submission, approve_operation,
    prepare_approval, submit_widening_toggle,
};
use skyoauth_service::persistence::registry::{
    self, AdminRole, BootstrapRequest, bootstrap_instance,
};

use super::helpers::{TRUST_ANCHOR, new_id, operator};
use super::m1a_9::test_recovery_public_key;
use crate::security::ledger::ledger;
use crate::security::wire_fixture::{at, key};

/// The seeds of the operators' keys ([`key`]) of the library-level test.
const FIRST: u8 = 0x41;
const SECOND: u8 = 0x42;
/// The instance's ID of that test, a UUIDv7 (IR-057).
const INSTANCE_ID: &str = "019a9f3c-5b2e-7c41-9d8e-000000000004";

/// The approve's clock (D28), set by the journey.
struct ApproveClock(SystemTime);

impl Clock for ApproveClock {
    fn now(&self) -> SystemTime {
        self.0
    }
}

/// Until the approve's transaction commits, another connection reads the
/// old policy and every table row for row as before it; after it, the new
/// policy. Called at library level: the listener holds its own transaction.
#[tokio::test]
async fn an_open_toggle_approval_is_invisible_to_another_connection() {
    let db = TestDb::create().await;
    let pool = db.pool().await;
    let ids = SequentialIds::new();
    let (first_key, second_key) = (key(FIRST), key(SECOND));
    let (admin, credential, binding, event) = (
        new_id(&ids, IdKind::AdminIdentity),
        new_id(&ids, IdKind::AdminCredential),
        new_id(&ids, IdKind::AdminRoleBinding),
        new_id(&ids, IdKind::AuditEvent),
    );
    let mut transaction = pool.begin().await.unwrap();
    bootstrap_instance(
        &mut transaction,
        &BootstrapRequest {
            instance_id: INSTANCE_ID,
            admin_id: &admin,
            credential_id: &credential,
            public_identity: &first_key,
            trust_anchor_ref: TRUST_ANCHOR,
            binding_id: &binding,
            recovery_public_key: &test_recovery_public_key(),
            audit_event_id: &event,
            now: at(0),
        },
    )
    .await
    .unwrap();
    transaction.commit().await.unwrap();
    operator(&pool, &ids, SECOND, AdminRole::SecurityAdmin, None).await;

    let operation_id = new_id(&ids, IdKind::AdministrativeOperation);
    let event_id = new_id(&ids, IdKind::AuditEvent);
    let mut transaction = pool.begin().await.unwrap();
    let outcome = submit_widening_toggle(
        &mut transaction,
        &Submission {
            public_identity: &first_key,
            acknowledge_widening: false,
            operation_id: &operation_id,
            event_id: &event_id,
            now: at(10),
        },
        1,
        true,
    )
    .await
    .unwrap();
    transaction.commit().await.unwrap();
    let Gated::Pending(request) = outcome else {
        panic!("the toggle is not pending: {outcome:?}");
    };

    let prepared = prepare_approval(
        &pool,
        &second_key,
        ApprovalScope::Instance,
        &request.id,
        DEFAULT_ALLOWED_ALGORITHMS,
        at(30),
    )
    .await
    .unwrap();
    let before = ledger(&pool).await;
    let (approve_operation_id, approve_event_id, write_event_id) = (
        new_id(&ids, IdKind::AdministrativeOperation),
        new_id(&ids, IdKind::AuditEvent),
        new_id(&ids, IdKind::AuditEvent),
    );
    let mut transaction = pool.begin().await.unwrap();
    approve_operation(
        &mut transaction,
        &second_key,
        ApprovalScope::Instance,
        &prepared,
        &ApprovalEcho {
            request_digest: request.request_digest,
            expected_revision: request.expected_revision,
        },
        &ApprovalIds {
            approve_operation_id: &approve_operation_id,
            approve_event_id: &approve_event_id,
            write_event_id: &write_event_id,
        },
        &ApproveClock(at(30)),
    )
    .await
    .unwrap();
    let outside = registry::get_instance_security_policy(&pool).await.unwrap();
    assert!(!outside.widening_second_approver && outside.revision == 1);
    assert!(
        ledger(&pool).await == before,
        "the approve is visible before its commit"
    );
    transaction.commit().await.unwrap();
    let committed = registry::get_instance_security_policy(&pool).await.unwrap();
    assert!(committed.widening_second_approver && committed.revision == 2);
    db.drop([pool]).await;
}
