//! A43 over the served routes, the assignment at the approve and at write:
//! a pending grant write naming an audience whose tenant assignment is
//! disabled after the request is never applied, a disabled assignment
//! refuses its own tenant's references, and a delegation grant names only
//! an audience its tenant is assigned (identity-registry IR-080: references
//! "refused unless an active same-tenant assignment exists"; T14.2, "at
//! write"; the workload admin routes proposal, "The second approver": "an
//! assignment disabled since the request" is 409 `not_approvable`).
//!
//! **A43 M1a (`implemented`): part of the stage's evidence,** beside
//! `security::a43`'s (whose module docs say what the stage claims),
//! `security::a43_admin`'s and [`super::a43_wire`]'s, whose stage,
//! provisioning ([`audiences`]) and
//! checks these tests reuse: the A48 grant chain stage over real mutual
//! TLS, `ten_a`'s chain on `rs_a`, `rs_b` assigned to `ten_b` (`read` only)
//! and `rs_free` assigned to no tenant, `ten_b`'s service, binding and grant
//! with no audience; every object through a served route. A refusal is the
//! wire catalogue's error, one answer for its family modulo `date`, and the
//! whole database is as before it (`security::ledger`); an applied write
//! changes exactly the tables it names.
//!
//! **The approve's outcomes.** A disabled assignment refuses the approve of
//! a pending `service_grant_audience_add` and of a pending
//! `service_grant_create` (409 `not_approvable`), writing nothing and
//! leaving the operation pending. Once the assignment is enabled again, the
//! audience add's approve stays refused, while the grant create's applies.
//!
//! **Not covered.** The race of an approve with a concurrent disable (the
//! `0010` guard's `FOR SHARE` lock: the service tests,
//! `service/tests/schema_assignment_write_guard.rs`); a resource server
//! disabled behind an enabled assignment (a dormant reference the live
//! check denies, IR-081: A31's M2 stage); a delegation grant create's
//! pending operation and its approve (only its refusal, gate on); single-actor
//! mode.

use axum::http::StatusCode;
use serde_json::{Value, json};
use skyoauth_service::{
    admin_http::{GRANT, GRANT_AUDIENCES, GRANTS, TENANT_APPROVE, TENANT_CANCEL, TENANT_OPERATION},
    persistence::registry::AuditActor,
};

use super::a22_tls_writes::{assert_ok, assert_pending_of};
use super::a43_wire::{
    ASSIGNMENT, AUDIENCE_WRITES_APPLIED, Audiences, MISSING, assert_control, assert_one_refusal,
    assignment_uri, audience_add, audience_writes, audiences,
};
use super::a48_grants_fixture::{
    APPROVER, Event, REQUESTED, SEC, Stage, TRUST_B, assert_changed, grant_body, send, stage, uri,
};
use super::ledger::ledger;
use super::tls_fixture::same_answer_modulo_date;
use crate::harness::admin_tls::Request;

/// `ten_b`'s operation `operation`'s route `route` (`{tenant}` and
/// `{operation}` filled in).
fn operation_route(route: &str, operation: &Value) -> String {
    uri(
        route,
        "ten_b",
        &[("operation", operation["id"].as_str().unwrap())],
    )
}

/// The approve of `operation` on `ten_b`'s path, echoing its digest and
/// expected revision.
fn approve(operation: &Value) -> Request {
    let body = json!({
        "request_digest": operation["request_digest"],
        "expected_revision": operation["expected_revision"],
    });
    send("POST", &operation_route(TENANT_APPROVE, operation), &body)
}

/// An event of `ten_b` by the operator `admin`.
fn event(
    admin: &str,
    action: &str,
    object: &Value,
    revisions: (Option<i64>, Option<i64>),
) -> Event {
    (
        Some("ten_b".into()),
        AuditActor::Operator(admin.into()).canonical_json(),
        action.into(),
        object.as_str().unwrap().into(),
        revisions.0,
        revisions.1,
        "success".into(),
    )
}

/// `ten_b`'s grant read.
fn grant_uri(x: &Audiences) -> String {
    uri(GRANT, "ten_b", &[("grant", &x.grant_b.0)])
}

/// `adm_trust_b`'s grant writes naming `rs_b`, with the gate on: the
/// audience add to its grant (at revision 1) and a grant create, each 202
/// with a pending operation of its kind on `ten_b` that writes only the
/// operation and its event; the grant reads as before. The two operations.
async fn pending_writes(stage: &Stage, x: &Audiences) -> [Value; 2] {
    let grant = stage.read(TRUST_B, &grant_uri(x)).await;
    let writes = audience_writes("ten_b", x.of_b(), &x.rs_b).split_off(2);
    let kinds = ["service_grant_audience_add", "service_grant_create"];
    let mut operations = Vec::new();
    for ((request, what), kind) in writes.into_iter().zip(kinds) {
        let before = ledger(&stage.pool).await;
        let answer = stage.once(TRUST_B, request).await;
        let operation = assert_pending_of(&answer, kind, Some("ten_b"), "adm_trust_b", &what);
        assert_changed(&before, &ledger(&stage.pool).await, &REQUESTED, &what);
        let read = stage
            .read(APPROVER, &operation_route(TENANT_OPERATION, &operation))
            .await;
        assert_eq!(read, operation, "{what}: the approver reads it");
        operations.push(operation);
    }
    assert_eq!(stage.read(TRUST_B, &grant_uri(x)).await, grant, "pending");
    <[Value; 2]>::try_from(operations).unwrap()
}

/// `adm_first`'s write of `ten_b`'s assignment of `rs_b` at `revision`:
/// the short disable, or the full replace with `ten_b`'s terms, enabled.
/// 200 at the next revision, writing the assignment and its event.
async fn set_assignment_b(stage: &Stage, x: &Audiences, enabled: bool, revision: i64) {
    let body = if enabled {
        json!({
            "allowed_profiles": ["wif"], "allowed_scopes": ["read"], "constraint_versions": [1],
            "status": "enabled", "expected_revision": revision,
        })
    } else {
        json!({"status": "disabled", "expected_revision": revision})
    };
    let target = assignment_uri(&x.rs_b, &x.assignment_b);
    let what = format!("adm_first's write of B's assignment, enabled {enabled}");
    let applied = (StatusCode::OK, ASSIGNMENT);
    let assignment =
        assert_control(stage, SEC, send("PATCH", &target, &body), applied, &what).await;
    let status = if enabled { "enabled" } else { "disabled" };
    assert_eq!(
        (&assignment["status"], &assignment["revision"]),
        (&json!(status), &json!(revision + 1)),
        "{what}"
    );
}

/// `adm_approver`'s approve of `operation` is 409 `not_approvable` and
/// writes nothing; the operation then reads pending at revision 1, exactly
/// as the 202 gave it.
async fn assert_not_approved(stage: &Stage, operation: &Value, what: &str) {
    let request = (approve(operation), format!("the approve of {what}"));
    assert_one_refusal(stage, &[APPROVER], &[request], "not_approvable").await;
    let read = stage
        .read(APPROVER, &operation_route(TENANT_OPERATION, operation))
        .await;
    assert_eq!(&read, operation, "{what}: still pending, unchanged");
}

/// `adm_approver`'s approve of `operation` is 200 `applied`, writing
/// exactly `tables`, the operation then `applied` at revision 2: the object.
async fn approved(stage: &Stage, operation: &Value, tables: &[&str], what: &str) -> Value {
    let before = ledger(&stage.pool).await;
    let json = assert_ok(&stage.once(APPROVER, approve(operation)).await, what);
    assert_eq!(
        (&json["result"], &json["operation_id"]),
        (&json!("applied"), &operation["id"]),
        "{what}"
    );
    assert_changed(&before, &ledger(&stage.pool).await, tables, what);
    let read = stage
        .read(APPROVER, &operation_route(TENANT_OPERATION, operation))
        .await;
    assert_eq!(
        (&read["outcome"], &read["revision"]),
        (&json!("applied"), &json!(2)),
        "{what}"
    );
    json["object"].clone()
}

/// What an approved audience add writes.
const ADD_APPROVED: [&str; 5] = [
    "administrative_operation",
    "audit_chain_head",
    "audit_event",
    "service_grant",
    "service_grant_resource_server",
];

/// What an approved grant create writes.
const CREATE_APPROVED: [&str; 6] = [
    "administrative_operation",
    "audit_chain_head",
    "audit_event",
    "service_grant",
    "service_grant_binding",
    "service_grant_resource_server",
];

/// The approve's recheck, the assignment disabled. With the gate on,
/// `ten_b`'s `trust_admin` requests the audience add of `rs_b` to its grant
/// and a grant create naming `rs_b`, both pending ([`pending_writes`]);
/// `adm_first` then disables `ten_b`'s assignment of `rs_b` over the served
/// route (200, revision 2). `adm_approver`'s approve of each is 409
/// `not_approvable` and writes nothing (every table and the audit chain
/// head as before: no grant change, no approve event, the operation not
/// consumed); each operation reads pending at revision 1 as the 202 gave
/// it, and the grant reads as before. A new audience add, grant create and
/// delegation grant create naming `rs_b` are now refused before they are
/// queued: each 409 `conflict`, the same bytes as an add naming
/// [`MISSING`], nothing written. Once `adm_first` enables the assignment
/// again (revision 3), the audience add's approve is still 409
/// `not_approvable`, nothing written (its plan pins revision 1), and its
/// requester's cancel closes it (200 `cancelled`); the grant create's
/// approve applies (200, the grant holding `rs_b`).
#[tokio::test]
async fn a43_neg_a_pending_grant_write_whose_assignment_is_disabled_is_never_applied_over_tls() {
    let stage = stage().await;
    let x = audiences(&stage).await;
    stage.gate_on().await;
    let grant = stage.read(TRUST_B, &grant_uri(&x)).await;
    let [add, create] = pending_writes(&stage, &x).await;
    set_assignment_b(&stage, &x, false, 1).await;
    assert_not_approved(&stage, &add, "the audience add").await;
    assert_not_approved(&stage, &create, "the grant create").await;
    assert_eq!(stage.read(TRUST_B, &grant_uri(&x)).await, grant);
    let target = uri(GRANT_AUDIENCES, "ten_b", &[("grant", &x.grant_b.0)]);
    let requests = [
        (
            audience_add(&target, &x.rs_b, 1, true),
            "a new add of rs_b".to_owned(),
        ),
        (
            audience_add(&target, MISSING, 1, true),
            "a new add of a missing ID".to_owned(),
        ),
        (
            send(
                "POST",
                &uri(GRANTS, "ten_b", &[]),
                &grant_body("a43-late", &x.principal_b, &[&x.grant_b.1], &[&x.rs_b]),
            ),
            "a new grant create naming rs_b".to_owned(),
        ),
        delegation(&x, &x.rs_b),
    ];
    assert_one_refusal(&stage, &[TRUST_B], &requests, "conflict").await;

    set_assignment_b(&stage, &x, true, 2).await;
    assert_not_approved(&stage, &add, "the audience add, re-enabled").await;
    let before = ledger(&stage.pool).await;
    let cancel = send("POST", &operation_route(TENANT_CANCEL, &add), &json!({}));
    let json = assert_ok(&stage.once(TRUST_B, cancel).await, "the cancel");
    assert_eq!(json, json!({"id": add["id"], "outcome": "cancelled"}));
    assert_changed(
        &before,
        &ledger(&stage.pool).await,
        &REQUESTED,
        "the cancel",
    );
    let created = approved(
        &stage,
        &create,
        &CREATE_APPROVED,
        "the grant create, re-enabled",
    )
    .await;
    assert_eq!(created["resource_server_ids"], json!([x.rs_b]), "{created}");
    stage.assert_chain_intact().await;
    stage.finish().await;
}

/// The control: the same flow with the assignment left enabled. Both
/// pending writes' approves by `adm_approver` apply: the audience add's
/// answers `ten_b`'s grant holding `rs_b` at revision 2, read back so, and
/// the grant create's the new grant holding `rs_b` at revision 1; each
/// writes exactly its tables, and the events after the requests are, per
/// operation, the approve by `adm_approver` and the requester's domain
/// event, all of `ten_b`.
#[tokio::test]
async fn a43_pos_a_pending_grant_write_whose_assignment_stays_enabled_is_applied_over_tls() {
    let stage = stage().await;
    let x = audiences(&stage).await;
    stage.gate_on().await;
    let [add, create] = pending_writes(&stage, &x).await;
    let mark = stage.mark().await;
    let grant = approved(&stage, &add, &ADD_APPROVED, "the audience add").await;
    assert_eq!(
        (&grant["resource_server_ids"], &grant["revision"]),
        (&json!([x.rs_b]), &json!(2)),
        "{grant}"
    );
    assert_eq!(stage.read(TRUST_B, &grant_uri(&x)).await, grant);
    let created = approved(&stage, &create, &CREATE_APPROVED, "the grant create").await;
    assert_eq!(
        (&created["resource_server_ids"], &created["revision"]),
        (&json!([x.rs_b]), &json!(1)),
        "{created}"
    );
    let approve_event = |operation: &Value| {
        event(
            "adm_approver",
            "administrative_operation.approve",
            &operation["id"],
            (Some(1), Some(2)),
        )
    };
    let events = [
        approve_event(&add),
        event(
            "adm_trust_b",
            "service_grant.update",
            &json!(x.grant_b.0),
            (Some(1), Some(2)),
        ),
        approve_event(&create),
        event(
            "adm_trust_b",
            "service_grant.create",
            &created["id"],
            (None, Some(1)),
        ),
    ];
    assert_eq!(stage.events_after(mark).await, events);
    stage.assert_chain_intact().await;
    stage.finish().await;
}

/// A delegation grant create of `ten_b` (target its service, which holds
/// `rs_b` once the control below adds it) naming `rs`, acknowledged.
fn delegation(x: &Audiences, rs: &str) -> (Request, String) {
    let mut body = grant_body("a43-delegation", &x.principal_b, &[&x.grant_b.1], &[rs]);
    body["mode"] = json!("delegation");
    body["target_service_id"] = json!(x.service_b);
    let request = send("POST", &uri(GRANTS, "ten_b", &[]), &body);
    (request, format!("ten_b's delegation grant naming {rs}"))
}

/// Delegation grants and a disabled assignment, the gate off. `ten_b`'s
/// delegation grant create naming `rs_a` (assigned to `ten_a` only),
/// `rs_free` or [`MISSING`] is 409 `conflict`, one answer, nothing written.
/// Once `adm_first` disables `ten_b`'s assignment of `rs_b` over the served
/// route, each of `ten_b`'s service audience add, service create, grant
/// audience add, grant create and delegation grant create naming its own
/// `rs_b` is the same 409, the same bytes as naming [`MISSING`], nothing
/// written. Controls, after `adm_first` enables the assignment again: the
/// same five requests naming `rs_b` are applied, each answering `rs_b` and
/// writing its tables (the delegation grant's target then holding `rs_b`).
#[tokio::test]
async fn a43_neg_a_disabled_assignment_or_another_tenants_audience_refuses_every_reference_over_tls()
 {
    let stage = stage().await;
    let x = audiences(&stage).await;
    let foreign: Vec<_> = [x.rs_a(), &x.rs_free, MISSING]
        .into_iter()
        .map(|rs| delegation(&x, rs))
        .collect();
    let first = assert_one_refusal(&stage, &[TRUST_B], &foreign, "conflict").await;

    set_assignment_b(&stage, &x, false, 1).await;
    let mut own = audience_writes("ten_b", x.of_b(), &x.rs_b);
    own.push(delegation(&x, &x.rs_b));
    own.push(delegation(&x, MISSING));
    let disabled = assert_one_refusal(&stage, &[TRUST_B], &own, "conflict").await;
    same_answer_modulo_date(&first, &disabled)
        .unwrap_or_else(|difference| panic!("a disabled assignment: {difference}"));

    set_assignment_b(&stage, &x, true, 2).await;
    own.truncate(5);
    let delegated = (StatusCode::CREATED, AUDIENCE_WRITES_APPLIED[3].1);
    let applied = AUDIENCE_WRITES_APPLIED.into_iter().chain([delegated]);
    for ((request, what), applied) in own.into_iter().zip(applied) {
        let object = assert_control(&stage, TRUST_B, request, applied, &what).await;
        assert_eq!(
            object["resource_server_ids"],
            json!([x.rs_b]),
            "{what}: {object}"
        );
    }
    stage.finish().await;
}
