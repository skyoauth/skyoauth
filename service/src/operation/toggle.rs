//! The toggle of `widening_second_approver`, the first gated kind (proposal
//! section 3, "The toggle"; D16, D18, D19), and the pending insert every
//! gated request shares (section 3, request step 8). See the module docs of
//! [`crate::operation`].

use std::io;

use serde::Serialize;
use serde_json::Value;
use sqlx::{Postgres, Transaction};

use super::{
    ApprovalError, DigestEnvelope, Gated, OUTCOME_PENDING, OUTCOME_SUCCESS,
    OUTCOME_SUCCESS_SINGLE_ACTOR, OperationKind, PENDING_OPERATION_TTL,
    PLAN_REQUESTER_CREDENTIAL_ID, PLAN_WIDENING_SECOND_APPROVER, PendingOperation, Requester,
    Submission, UnstampedEvent, canonical_plan, digest::microseconds_since_epoch,
};
use crate::jwk::base64url;
use crate::persistence::registry::{
    AdminRole, AuditActor, InstanceSecurityPolicy, InvariantKind, JsonObject,
    NewAdministrativeOperation, NewAuditEvent, OperatorRequest, OperatorScope, RegistryError,
    append_audit_event, authorize_operator_locked, floor_to_microsecond,
    insert_administrative_operation, lock_instance_security_policy, set_widening_second_approver,
};
use crate::trust::write::{in_savepoint, require_acknowledged, require_read_committed};

/// The event of a policy write (identity-registry IR-059).
const POLICY_UPDATE_ACTION: &str = "instance_security_policy.update";

/// The event that records a new operation, appended before it.
pub(super) const CREATE_ACTION: &str = "administrative_operation.create";

/// The toggle's plan: exactly these two members (section 2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct TogglePlan {
    pub(super) requester_credential_id: String,
    pub(super) widening_second_approver: bool,
}

impl TogglePlan {
    pub(super) fn to_plan(&self) -> JsonObject {
        JsonObject::from_iter([
            (
                PLAN_REQUESTER_CREDENTIAL_ID.to_owned(),
                Value::String(self.requester_credential_id.clone()),
            ),
            (
                PLAN_WIDENING_SECOND_APPROVER.to_owned(),
                Value::Bool(self.widening_second_approver),
            ),
        ])
    }

    /// The plan of a stored toggle, or `None` when it is not exactly the
    /// two members with their types.
    pub(super) fn from_plan(plan: &JsonObject) -> Option<Self> {
        if plan.len() != 2 {
            return None;
        }
        Some(Self {
            requester_credential_id: plan.get(PLAN_REQUESTER_CREDENTIAL_ID)?.as_str()?.to_owned(),
            widening_second_approver: plan.get(PLAN_WIDENING_SECOND_APPROVER)?.as_bool()?,
        })
    }
}

/// The policy row `FOR NO KEY UPDATE`, never `FOR SHARE` (D19), at
/// `expected_revision`: a missing row is
/// [`ApprovalError::PolicyUnavailable`] (D18), another revision
/// [`ApprovalError::StaleRevision`].
pub(super) async fn lock_policy_at(
    transaction: &mut Transaction<'_, Postgres>,
    expected_revision: i64,
) -> Result<InstanceSecurityPolicy, ApprovalError> {
    let policy = match lock_instance_security_policy(transaction).await {
        Ok(policy) => policy,
        Err(RegistryError::NotFound) => return Err(ApprovalError::PolicyUnavailable),
        Err(err) => return Err(err.into()),
    };
    if policy.revision != expected_revision {
        return Err(ApprovalError::StaleRevision);
    }
    Ok(policy)
}

/// The toggle's post-authorization step (D26): the compare-and-set of the
/// policy row its caller holds from [`lock_policy_at`], by `requester`.
/// Returns the row and its `instance_security_policy.update` event,
/// unstamped; appends nothing.
pub(crate) async fn apply_policy_toggle(
    transaction: &mut Transaction<'_, Postgres>,
    requester: &Requester,
    locked: &InstanceSecurityPolicy,
    widening_second_approver: bool,
) -> Result<(InstanceSecurityPolicy, UnstampedEvent), ApprovalError> {
    let row = set_widening_second_approver(
        transaction,
        &locked.instance_id,
        locked.revision,
        widening_second_approver,
    )
    .await
    .map_err(|err| match err {
        RegistryError::StaleRevision => ApprovalError::StaleRevision,
        RegistryError::NotFound => ApprovalError::PolicyUnavailable,
        other => other.into(),
    })?;
    let event = UnstampedEvent {
        tenant_id: None,
        actor: AuditActor::Operator(requester.admin_id.clone()),
        action: POLICY_UPDATE_ACTION,
        // IR-057: an instance-scope event names the instance.
        object_id: row.instance_id.clone(),
        previous_revision: Some(locked.revision),
        new_revision: Some(row.revision),
    };
    Ok((row, event))
}

/// The most bytes of an operation as its reader receives it: the operator
/// client's caps on an object, a page and a write answer
/// (`operator/src/remote/http.rs`, 1 MiB each).
pub const MAX_OPERATION_BYTES: usize = 1_048_576;

/// What an answer may add to an operation as the size bound measures it
/// at the request, at most: the 202's
/// `{"result":"pending","operation":` and `}` (33 bytes); a page of that
/// one operation, which the page budget lists alone whatever its size,
/// `{"operations":[`, `],"next":` and `}` (25) with `next` its ID (at most
/// the `0005` bound of 255 bytes, each escaped to at most 6, and its
/// quotes: 1,532); an outcome that grows from `pending` to `cancelled`
/// (2); and a revision that grows from 1 to any `i64` (18). That is at
/// most 1,577 bytes (a page's 1,557 and the growth's 20; the 202's 33 and
/// a page's 1,557 never add up: they are two answers), so 2,048 covers it
/// with room (inferred). An approve's 200 is not the operation but the
/// object it applied, which its plan holds.
pub const OPERATION_ANSWER_MARGIN: usize = 2_048;

/// An operation as the operation reads render it (`admin_http`'s operation
/// body: the digest envelope with the stored digest as unpadded base64url,
/// the plan's canonical text as a JSON string, the outcome and the
/// revision), measured by [`check_operation_size`]: the members, their
/// names and types are the read's, so its encoded length is the read's
/// (an `admin_http` test compares the two).
#[derive(Debug, Serialize)]
pub(crate) struct RenderedOperation<'a> {
    pub(crate) id: &'a str,
    pub(crate) tenant_id: Option<&'a str>,
    pub(crate) actor_id: &'a str,
    pub(crate) kind: &'a str,
    pub(crate) request_digest: String,
    pub(crate) expected_revision: i64,
    pub(crate) expires_at: i64,
    pub(crate) plan: &'a str,
    pub(crate) outcome: &'a str,
    pub(crate) revision: i64,
}

impl RenderedOperation<'_> {
    /// The bytes of the operation's compact JSON, as `serde_json` writes
    /// it, counted without building it.
    pub(crate) fn encoded_len(&self) -> usize {
        json_len(self)
    }
}

/// The grant the approve of a queued `service_grant_create` or
/// `service_grant_update` will answer, as that answer renders it
/// (`admin_http`'s grant body): its members, names and types, so its encoded
/// length is that object's (an `admin_http` test compares the two). An
/// update's plan omits the grant's two lists, which the answer holds, so the
/// operation's size bound says nothing about the answer's.
#[derive(Debug, Serialize)]
pub(crate) struct RenderedGrant<'a> {
    pub(crate) id: &'a str,
    pub(crate) tenant_id: &'a str,
    pub(crate) name: &'a str,
    pub(crate) actor_principal_id: &'a str,
    pub(crate) target_service_id: Option<&'a str>,
    pub(crate) mode: &'a str,
    pub(crate) scopes: &'a [String],
    pub(crate) default_scopes: Option<&'a [String]>,
    pub(crate) resource_constraints: &'a JsonObject,
    pub(crate) max_ttl: i32,
    pub(crate) valid_until: Option<i64>,
    pub(crate) status: &'a str,
    pub(crate) activation_state: &'a str,
    pub(crate) allowed_binding_ids: &'a [String],
    pub(crate) resource_server_ids: &'a [String],
    pub(crate) revision: i64,
}

impl RenderedGrant<'_> {
    /// The bytes of the grant's compact JSON.
    pub(crate) fn encoded_len(&self) -> usize {
        json_len(self)
    }
}

/// The bytes of `value`'s compact JSON, counted without building it.
fn json_len(value: &impl Serialize) -> usize {
    let mut counter = ByteCounter(0);
    match serde_json::to_writer(&mut counter, value) {
        Ok(()) => counter.0,
        // The counter never fails and every measured type serializes, so
        // this is unreachable; refused as too large, never let through.
        Err(_) => usize::MAX,
    }
}

/// A writer that only counts the bytes written to it.
struct ByteCounter(usize);

impl io::Write for ByteCounter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0 = self.0.saturating_add(bytes.len());
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The size bound of every pending operation (`docs/proposals/workload-admin-routes.md`,
/// "Plans"; tasks, "Workload routes: per-PR checklist", item (1)): the
/// operation as the reads render it, the escaping of its plan's canonical
/// text inside a JSON string included, must leave
/// [`OPERATION_ANSWER_MARGIN`] of [`MAX_OPERATION_BYTES`], so that its 202,
/// its reads and a page that lists it reach the client under its caps.
/// Over it, the registry's check refusal (`Invariant { kind: Check,
/// constraint: None }`, 400 `invalid_request`, as a plan the approve could
/// not read back): [`insert_pending`] checks it before it writes anything.
pub(crate) fn check_operation_size(operation: &RenderedOperation<'_>) -> Result<(), RegistryError> {
    check_answer_size(operation.encoded_len())
}

/// The same bound on the grant the approve of a queued grant create or
/// update will answer, the margin covering the answer's members around it
/// (`{"result":"applied","operation_id":...,"object":...}`): an approve over
/// the client's write cap would apply and then be unreadable. Checked at the
/// request, before anything is written. A create's lists are its plan's; an
/// update's approve needs the grant at the requested revision, so the lists
/// it answers are those measured.
pub(crate) fn check_grant_answer_size(grant: &RenderedGrant<'_>) -> Result<(), RegistryError> {
    check_answer_size(grant.encoded_len())
}

fn check_answer_size(length: usize) -> Result<(), RegistryError> {
    if length <= MAX_OPERATION_BYTES - OPERATION_ANSWER_MARGIN {
        Ok(())
    } else {
        Err(RegistryError::Invariant {
            kind: InvariantKind::Check,
            constraint: None,
        })
    }
}

/// What [`insert_pending`] stores besides the submission.
pub(crate) struct PendingRequest<'a> {
    pub(crate) kind: OperationKind,
    pub(crate) tenant_id: Option<&'a str>,
    pub(crate) expected_revision: i64,
    pub(crate) plan: JsonObject,
}

/// The pending branch of a request (section 3, request step 8): the
/// `administrative_operation.create` event through the audit head first,
/// then the operation, with its digest and an expiry of the submission's
/// `now` plus [`PENDING_OPERATION_TTL`], floored to a whole microsecond
/// (D5). Shared by every gated kind, so generic over the kind's error.
/// Before it writes anything, the size bound of [`check_operation_size`]:
/// an operation over it is the registry's check refusal and nothing is
/// written, no event and no operation.
pub(crate) async fn insert_pending<E: From<RegistryError>>(
    transaction: &mut Transaction<'_, Postgres>,
    submission: &Submission<'_>,
    requester: &Requester,
    request: PendingRequest<'_>,
) -> Result<PendingOperation, E> {
    let expires_at = submission
        .now
        .checked_add(PENDING_OPERATION_TTL)
        .map(floor_to_microsecond)
        .ok_or_else(|| encode_error("the expiry is outside the time range"))?;
    let expires_at_us = microseconds_since_epoch(expires_at)
        .ok_or_else(|| encode_error("the expiry is outside the time range"))?;
    let kind = request.kind.as_str();
    let request_digest = DigestEnvelope {
        id: submission.operation_id,
        tenant_id: request.tenant_id,
        actor_id: &requester.admin_id,
        kind,
        expected_revision: request.expected_revision,
        expires_at_us,
        plan: &request.plan,
    }
    .digest()
    .map_err(|_| encode_error("the plan has no canonical form"))?;
    let plan_text = canonical_plan(&request.plan)
        .map_err(|_| encode_error("the plan has no canonical form"))?;
    check_operation_size(&RenderedOperation {
        id: submission.operation_id,
        tenant_id: request.tenant_id,
        actor_id: &requester.admin_id,
        kind,
        request_digest: base64url::encode(request_digest.as_bytes()),
        expected_revision: request.expected_revision,
        expires_at: expires_at_us,
        plan: &plan_text,
        outcome: OUTCOME_PENDING,
        revision: 1,
    })?;
    append_audit_event(
        transaction,
        &NewAuditEvent {
            id: submission.event_id.into(),
            tenant_id: request.tenant_id.map(Into::into),
            timestamp: submission.now,
            actor: AuditActor::Operator(requester.admin_id.clone()),
            action: CREATE_ACTION.into(),
            object_id: submission.operation_id.into(),
            previous_revision: None,
            new_revision: Some(1),
            outcome: OUTCOME_SUCCESS.into(),
        },
    )
    .await?;
    insert_administrative_operation(
        transaction,
        &NewAdministrativeOperation {
            id: submission.operation_id.into(),
            tenant_id: request.tenant_id.map(Into::into),
            actor_id: requester.admin_id.clone(),
            kind: kind.into(),
            request_digest: request_digest.as_bytes().to_vec(),
            expected_revision: request.expected_revision,
            immutable_plan: request.plan,
            expires_at: Some(expires_at),
            approves_operation_id: None,
            outcome: OUTCOME_PENDING.into(),
            audit_id: submission.event_id.into(),
        },
    )
    .await?;
    Ok(PendingOperation {
        id: submission.operation_id.into(),
        kind: request.kind,
        request_digest,
        expected_revision: request.expected_revision,
        expires_at,
    })
}

/// An encode error, before or instead of a statement.
pub(crate) fn encode_error<E: From<RegistryError>>(message: &'static str) -> E {
    RegistryError::Other(sqlx::Error::Encode(message.into())).into()
}

/// Requests `widening_second_approver = widening_second_approver` at the
/// policy row's `expected_revision` for the instance `security_admin`
/// whose credential has `submission.public_identity`: applied at once under
/// `single_actor_mode`, otherwise a pending
/// `instance_security_policy_update` operation (see the module docs, "The
/// toggle"). A request for `false` without
/// `submission.acknowledge_widening` is
/// [`ApprovalError::WideningNotAcknowledged`]. Runs in a savepoint of
/// `transaction`, only under `READ COMMITTED`; the caller commits on `Ok`
/// and rolls back on `Err`.
pub async fn submit_widening_toggle(
    transaction: &mut Transaction<'_, Postgres>,
    submission: &Submission<'_>,
    expected_revision: i64,
    widening_second_approver: bool,
) -> Result<Gated<InstanceSecurityPolicy>, ApprovalError> {
    in_savepoint(transaction, async |savepoint| {
        toggle_steps(
            savepoint,
            submission,
            expected_revision,
            widening_second_approver,
        )
        .await
    })
    .await
}

async fn toggle_steps(
    transaction: &mut Transaction<'_, Postgres>,
    submission: &Submission<'_>,
    expected_revision: i64,
    widening_second_approver: bool,
) -> Result<Gated<InstanceSecurityPolicy>, ApprovalError> {
    require_read_committed::<ApprovalError>(transaction).await?;
    let request = OperatorRequest {
        public_identity: submission.public_identity,
        scope: OperatorScope::Instance,
        role: AdminRole::SecurityAdmin,
    };
    let operator = authorize_operator_locked(transaction, &request)
        .await?
        .ok_or(ApprovalError::Unauthorized)?;
    let requester = Requester {
        admin_id: operator.admin_id,
        credential_id: operator.credential_id,
    };
    // Request step 3, as the trust writes take it: after the authorization,
    // before the policy row's lock and any write. Setting false is widening
    // whatever the current value (the user's ruling, 2026-11-24).
    if !widening_second_approver {
        require_acknowledged::<ApprovalError>(submission)?;
    }
    let policy = lock_policy_at(transaction, expected_revision).await?;
    if policy.single_actor_mode {
        let (row, event) =
            apply_policy_toggle(transaction, &requester, &policy, widening_second_approver).await?;
        let event = event.stamp(
            submission.event_id,
            submission.now,
            OUTCOME_SUCCESS_SINGLE_ACTOR,
        );
        append_audit_event(transaction, &event).await?;
        return Ok(Gated::Applied(row));
    }
    let plan = TogglePlan {
        requester_credential_id: requester.credential_id.clone(),
        widening_second_approver,
    };
    let request = PendingRequest {
        kind: OperationKind::InstanceSecurityPolicyUpdate,
        tenant_id: None,
        expected_revision,
        plan: plan.to_plan(),
    };
    let pending =
        insert_pending::<ApprovalError>(transaction, submission, &requester, request).await?;
    Ok(Gated::Pending(pending))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn a_toggle_plan_is_exactly_its_two_members() {
        let plan = TogglePlan {
            requester_credential_id: "crd_1".into(),
            widening_second_approver: true,
        };
        let stored = plan.to_plan();
        assert_eq!(
            Value::Object(stored.clone()),
            json!({"requester_credential_id": "crd_1", "widening_second_approver": true})
        );
        assert_eq!(TogglePlan::from_plan(&stored), Some(plan));
        for bad in [
            json!({}),
            json!({"requester_credential_id": "crd_1"}),
            json!({"widening_second_approver": true}),
            json!({"requester_credential_id": 1, "widening_second_approver": true}),
            json!({"requester_credential_id": "crd_1", "widening_second_approver": "true"}),
            json!({"requester_credential_id": "crd_1", "widening_second_approver": true, "x": 1}),
            json!({"requester_credential_id": "crd_1", "x": true}),
        ] {
            let Value::Object(bad) = bad else {
                unreachable!()
            };
            assert_eq!(TogglePlan::from_plan(&bad), None, "{bad:?}");
        }
    }

    /// The largest bound an operation may reach at the request.
    const LIMIT: usize = MAX_OPERATION_BYTES - OPERATION_ANSWER_MARGIN;

    /// A pending operation of `plan`'s canonical text, with the longest
    /// members a request writes but the plan: 255-byte IDs, a tenant and a
    /// kind.
    fn rendered(plan: &str) -> RenderedOperation<'_> {
        const ID: &str = concat!(
            "oper_0123456789012345678901234567890123456789012345678901234567890123456789",
            "0123456789012345678901234567890123456789012345678901234567890123456789",
            "0123456789012345678901234567890123456789012345678901234567890123456789",
            "0123456789012345678901234567890123456789",
        );
        RenderedOperation {
            id: ID,
            tenant_id: Some(ID),
            actor_id: ID,
            kind: OperationKind::PrincipalBindingCreate.as_str(),
            request_digest: base64url::encode(&[0xff; 32]),
            expected_revision: i64::MAX,
            expires_at: i64::MAX,
            plan,
            outcome: OUTCOME_PENDING,
            revision: 1,
        }
    }

    /// The encoded length is `serde_json`'s compact text's, byte for byte.
    #[test]
    fn the_encoded_length_is_the_compact_texts() {
        let plan = "{\"a\":\"\\\"\\\\\\u0001\u{e9}\"}";
        let operation = rendered(plan);
        assert_eq!(operation.id.len(), 255);
        let text = serde_json::to_string(&operation).unwrap();
        assert_eq!(operation.encoded_len(), text.len());
        let back: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(back["plan"], plan);
    }

    /// The bound: an operation of exactly [`LIMIT`] bytes passes, one byte
    /// more is the registry's check refusal (400 `invalid_request`).
    #[test]
    fn an_operation_over_the_bound_is_a_check_refusal() {
        let base = rendered("").encoded_len();
        let fits = "x".repeat(LIMIT - base);
        assert_eq!(rendered(&fits).encoded_len(), LIMIT);
        assert!(check_operation_size(&rendered(&fits)).is_ok());
        let over = "x".repeat(LIMIT - base + 1);
        assert!(matches!(
            check_operation_size(&rendered(&over)),
            Err(RegistryError::Invariant {
                kind: InvariantKind::Check,
                constraint: None
            })
        ));
    }

    /// The bound counts the plan's escaping inside its JSON string: a plan
    /// whose canonical text is well under the bound, but whose quotes and
    /// backslashes each take two bytes in the rendered operation, is
    /// refused.
    #[test]
    fn the_bound_counts_the_escaping() {
        let plan = JsonObject::from_iter([("a".to_owned(), Value::String("\"".repeat(300_000)))]);
        let text = canonical_plan(&plan).unwrap();
        // Each `"` of the value is `\"` in the canonical text.
        assert!(text.len() < 700_000);
        let operation = rendered(&text);
        assert!(operation.encoded_len() > 1_200_000);
        assert!(check_operation_size(&operation).is_err());
    }

    /// The margin, pinned: 2,048 bytes, at least what an answer adds to the
    /// operation as measured at the request (see [`OPERATION_ANSWER_MARGIN`]),
    /// each part measured as `serde_json` writes it.
    #[test]
    fn the_margin_covers_every_answer_of_the_operation() {
        assert_eq!(MAX_OPERATION_BYTES, 1_048_576);
        assert_eq!(OPERATION_ANSWER_MARGIN, 2_048);
        let at_request = rendered("{}");
        let operation = serde_json::to_value(&at_request).unwrap();
        let measured = at_request.encoded_len();
        // The 202.
        let accepted = json!({"result": "pending", "operation": operation});
        let accepted = serde_json::to_string(&accepted).unwrap().len() - measured;
        assert_eq!(accepted, 33);
        // A page of the one operation, `next` an ID of 255 control
        // characters, each escaped to six bytes.
        let next = "\u{1}".repeat(255);
        let page = json!({"operations": [operation], "next": next});
        let page = serde_json::to_string(&page).unwrap().len() - measured;
        assert_eq!(page, 25 + 1_532);
        // The outcome and the revision at their longest.
        let later = RenderedOperation {
            outcome: crate::operation::OUTCOME_CANCELLED,
            revision: i64::MAX,
            ..rendered("{}")
        };
        let growth = later.encoded_len() - measured;
        assert_eq!(growth, 20);
        assert!(accepted.max(page) + growth <= OPERATION_ANSWER_MARGIN);
    }

    /// The bound of the kinds whose plans their request bodies bound
    /// (every kind before the workload kinds; tasks, "Workload routes:
    /// per-PR checklist", item (1)): a byte of a body becomes at most 4 in
    /// the rendered operation (a `"` is `\"` in a text member's compact
    /// JSON, `\\\"` in the canonical text and `\\\\\\\"` rendered, against
    /// its own `\"` in the body), so a plan of the largest body (the
    /// keyset version create's 128 KiB, or a trust source update's 64 KiB of
    /// new members) stays under the bound with room, even counted twice: no
    /// plan such a body accepted before the bound is refused now.
    #[test]
    fn a_plan_of_the_largest_body_stays_under_the_bound() {
        // 128 KiB of quotes, as a JSON text member holds them.
        let member = serde_json::to_string(&"\"".repeat(64 * 1024)).unwrap();
        assert_eq!(member.len(), 128 * 1024 + 2);
        let plan = JsonObject::from_iter([("public_jwks".to_owned(), Value::String(member))]);
        let text = canonical_plan(&plan).unwrap();
        let operation = rendered(&text);
        assert!(operation.encoded_len() < 4 * 128 * 1024 + OPERATION_ANSWER_MARGIN);
        assert!(check_operation_size(&operation).is_ok());
    }
}
