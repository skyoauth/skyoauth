//! The grant approval's three decisions, run as ordinary Rust: each refusal,
//! the precedence between neighbouring refusals, and the written lists
//! against the reviewed ones.

use crate::approval::{
    ActivationState, ApprovalOperation, ApproveEvent, Assignment, AuditRecord, BindingRead,
    CheckedOperation, CommitIntent, ConsumeApplied, GrantCreateEvent, GrantCreatePlan, GrantMode,
    JsonEqual, ObjectKey, ObjectRead, OperationFacts, Refusal, StagedChange, Status, TenantState,
    WrittenGrant, begin_grant_create, check_actor, check_assignments, check_bindings,
    check_operation, check_principal, check_stored_objects, check_target, check_tenant,
    finish_approval,
};
use crate::opaque::{Digest, Microseconds, Opaque, PrincipalKind, ResourceServerKind, Revision};

/// What each dependency step reads, as one value for the tests; the steps
/// take it one part at a time.
struct Dependencies {
    tenant: TenantState,
    assignments: Vec<Assignment>,
    actor_is_workload: bool,
    target_service_exists: bool,
    service_principal: Option<ObjectRead<PrincipalKind>>,
    bindings: Vec<BindingRead>,
    resource_servers: Vec<ObjectRead<ResourceServerKind>>,
}

/// Every dependency step, in the service's order.
fn check_dependencies(
    checked: CheckedOperation,
    deps: Dependencies,
) -> Result<StagedChange, Refusal> {
    let step = begin_grant_create(checked)?;
    let step = check_tenant(step, deps.tenant)?;
    let step = check_assignments(step, &deps.assignments)?;
    let step = check_actor(step, deps.actor_is_workload)?;
    let step = check_target(step, deps.target_service_exists)?;
    let step = check_principal(step, deps.service_principal)?;
    let step = check_bindings(step, deps.bindings)?;
    check_stored_objects(step, &deps.resource_servers)
}

fn id<Kind>(text: &str) -> Opaque<Kind> {
    Opaque::new(text.as_bytes().to_vec())
}

fn ids<Kind>(texts: &[&str]) -> Vec<Opaque<Kind>> {
    texts.iter().map(|text| id(text)).collect()
}

fn key<Kind>(text: &str, revision: i64) -> ObjectKey<Kind> {
    ObjectKey {
        id: id(text),
        revision: Revision(revision),
    }
}

fn read<Kind>(text: &str, revision: i64) -> ObjectRead<Kind> {
    ObjectRead {
        id: id(text),
        revision: Revision(revision),
        as_planned: true,
    }
}

fn binding(text: &str, holder: &str, revision: i64) -> BindingRead {
    BindingRead {
        id: id(text),
        workload_principal_id: id(holder),
        revision: Revision(revision),
        as_planned: true,
    }
}

/// An assignment that allows the scopes of [`plan`].
fn assignment(text: &str, enabled: bool) -> Assignment {
    allowing(text, enabled, &["read", "deploy:write"])
}

fn allowing(text: &str, enabled: bool, scopes: &[&str]) -> Assignment {
    Assignment {
        resource_server_id: id(text),
        enabled,
        allowed_scopes: ids(scopes),
    }
}

fn digest(byte: u8, length: usize) -> Digest {
    Digest::new(vec![byte; length])
}

/// The operation's digest: 32 distinct bytes, so a reordered copy differs.
fn reviewed_digest() -> Digest {
    Digest::new((1..=32).collect())
}

const EXPIRES_AT: i64 = 1_000_000;

/// The locked operation's own revision.
const OPERATION_REVISION: i64 = 3;

/// A delegation grant whose lists are in reverse byte order.
fn plan() -> GrantCreatePlan {
    GrantCreatePlan {
        grant_id: id("grt_1"),
        name: id("deploy"),
        actor_principal_id: id("wl_1"),
        target_service_id: Some(id("svc_1")),
        mode: GrantMode::Delegation,
        max_ttl: 300,
        valid_until: Some(Microseconds(2_000_000)),
        status: Status::Enabled,
        activation_state: ActivationState::NotRequired,
        scopes: ids(&["read", "deploy:write"]),
        allowed_binding_ids: ids(&["bnd_2", "bnd_1"]),
        resource_server_ids: ids(&["rs_2", "rs_1"]),
        bindings: vec![key("bnd_1", 1), key("bnd_2", 3)],
        resource_servers: vec![key("rs_1", 2), key("rs_2", 1)],
        service_principal: Some(key("svc_1", 4)),
        insertable: true,
    }
}

fn facts_with(plan: GrantCreatePlan) -> OperationFacts {
    OperationFacts {
        operation_id: id("op_1"),
        revision: Revision(OPERATION_REVISION),
        tenant_id: Some(id("ten_1")),
        approver: id("adm_2"),
        requester: id("adm_1"),
        consumed: false,
        revoked: false,
        stored_digest: reviewed_digest(),
        recomputed_digest: Some(reviewed_digest()),
        echoed_digest: reviewed_digest(),
        prepared_digest: reviewed_digest(),
        expected_revision: Revision(0),
        echoed_expected_revision: Revision(0),
        expires_at: Some(Microseconds(EXPIRES_AT)),
        plan: Some(plan),
        plan_equals_prepared: true,
    }
}

fn facts() -> OperationFacts {
    facts_with(plan())
}

fn deps() -> Dependencies {
    Dependencies {
        tenant: TenantState::Enabled,
        assignments: vec![assignment("rs_1", true), assignment("rs_2", true)],
        actor_is_workload: true,
        target_service_exists: true,
        service_principal: Some(read("svc_1", 4)),
        bindings: vec![binding("bnd_1", "wl_1", 1), binding("bnd_2", "wl_1", 3)],
        resource_servers: vec![read("rs_1", 2), read("rs_2", 1)],
    }
}

/// The row the insert of [`plan`] returns.
fn row() -> WrittenGrant {
    WrittenGrant {
        id: id("grt_1"),
        tenant_id: id("ten_1"),
        name: id("deploy"),
        actor_principal_id: id("wl_1"),
        target_service_id: Some(id("svc_1")),
        mode: GrantMode::Delegation,
        max_ttl: 300,
        valid_until: Some(Microseconds(2_000_000)),
        status: Status::Enabled,
        activation_state: ActivationState::NotRequired,
        allowed_binding_ids: ids(&["bnd_1", "bnd_2"]),
        resource_server_ids: ids(&["rs_1", "rs_2"]),
        revision: Revision(1),
    }
}

fn json() -> JsonEqual {
    JsonEqual {
        scopes: true,
        default_scopes: true,
        resource_constraints: true,
    }
}

fn name(refusal: &Refusal) -> &'static str {
    match refusal {
        Refusal::SelfApproval => "SelfApproval",
        Refusal::Consumed => "Consumed",
        Refusal::Revoked => "Revoked",
        Refusal::Expired => "Expired",
        Refusal::PlanIntegrity => "PlanIntegrity",
        Refusal::EchoMismatch => "EchoMismatch",
        Refusal::TenantNotFound => "TenantNotFound",
        Refusal::TenantDisabled => "TenantDisabled",
        Refusal::AssignmentMissing => "AssignmentMissing",
        Refusal::AssignmentDisabled => "AssignmentDisabled",
        Refusal::ScopeNotAssigned => "ScopeNotAssigned",
        Refusal::ActorNotWorkload => "ActorNotWorkload",
        Refusal::TargetServiceMissing => "TargetServiceMissing",
        Refusal::BindingNotActors => "BindingNotActors",
        Refusal::StaleRevision => "StaleRevision",
        Refusal::RevisionOverflow => "RevisionOverflow",
    }
}

fn checked(facts: OperationFacts) -> Result<CheckedOperation, &'static str> {
    check_operation(facts).map_err(|refusal| name(&refusal))
}

/// The refusal of the operation `change` makes of [`facts`], or `None`.
fn operation_refusal(change: impl FnOnce(&mut OperationFacts)) -> Option<&'static str> {
    let mut facts = facts();
    change(&mut facts);
    checked(facts).err()
}

fn staged(facts: OperationFacts, deps: Dependencies) -> Result<StagedChange, &'static str> {
    let checked = checked(facts).unwrap_or_else(|refusal| panic!("operation refused: {refusal}"));
    check_dependencies(checked, deps).map_err(|refusal| name(&refusal))
}

/// The refusal of the dependencies `change` makes of [`facts`] and
/// [`deps`], or `None`.
fn create_refusal(
    change: impl FnOnce(&mut OperationFacts, &mut Dependencies),
) -> Option<&'static str> {
    let (mut facts, mut deps) = (facts(), deps());
    change(&mut facts, &mut deps);
    staged(facts, deps).err()
}

fn finished(
    plan: GrantCreatePlan,
    row: &WrittenGrant,
    json: JsonEqual,
    now: i64,
) -> Result<CommitIntent, &'static str> {
    let staged = staged(facts_with(plan), deps())
        .unwrap_or_else(|refusal| panic!("create refused: {refusal}"));
    finish_approval(staged, row, json, Microseconds(now)).map_err(|refusal| name(&refusal))
}

/// The refusal of the result `change` makes of [`row`] and [`json`] at
/// `now`, or `None`.
fn finish_refusal(
    now: i64,
    change: impl FnOnce(&mut WrittenGrant, &mut JsonEqual),
) -> Option<&'static str> {
    let (mut row, mut json) = (row(), json());
    change(&mut row, &mut json);
    finished(plan(), &row, json, now).err()
}

fn bytes<Kind>(opaque: &Opaque<Kind>) -> &[u8] {
    &opaque.bytes
}

#[test]
fn an_open_operation_with_its_digest_and_plan_is_checked_unchanged() {
    let checked = checked(facts()).unwrap_or_else(|refusal| panic!("refused: {refusal}"));
    let reviewed = checked.reviewed();
    assert_eq!(bytes(&reviewed.operation_id), b"op_1");
    assert_eq!(reviewed.revision.0, OPERATION_REVISION);
    assert_eq!(bytes(&reviewed.approver), b"adm_2");
    assert_eq!(bytes(&reviewed.requester), b"adm_1");
    assert_eq!(reviewed.digest.bytes, reviewed_digest().bytes);
    assert_eq!(reviewed.expected_revision.0, 0);
    assert_eq!(reviewed.expires_at.0, EXPIRES_AT);
    assert_eq!(bytes(&reviewed.plan.grant_id), b"grt_1");
    assert_eq!(checked.tenant_id().as_ref().map(bytes), Some(&b"ten_1"[..]));
}

type OperationChange = fn(&mut OperationFacts);

#[test]
fn each_refusal_of_the_operation() {
    let cases: [(&str, OperationChange, &str); 15] = [
        (
            "the requester approving",
            |f| f.approver = id("adm_1"),
            "SelfApproval",
        ),
        ("consumed", |f| f.consumed = true, "Consumed"),
        ("revoked", |f| f.revoked = true, "Revoked"),
        (
            "a 31-byte digest",
            |f| {
                f.stored_digest = digest(7, 31);
                f.recomputed_digest = Some(digest(7, 31));
                f.echoed_digest = digest(7, 31);
                f.prepared_digest = digest(7, 31);
            },
            "PlanIntegrity",
        ),
        (
            "a 33-byte digest",
            |f| {
                f.stored_digest = digest(7, 33);
                f.recomputed_digest = Some(digest(7, 33));
                f.echoed_digest = digest(7, 33);
                f.prepared_digest = digest(7, 33);
            },
            "PlanIntegrity",
        ),
        (
            "no canonical form",
            |f| f.recomputed_digest = None,
            "PlanIntegrity",
        ),
        (
            "another recomputed digest",
            |f| f.recomputed_digest = Some(digest(8, 32)),
            "PlanIntegrity",
        ),
        ("no expiry", |f| f.expires_at = None, "PlanIntegrity"),
        (
            "another echoed digest",
            |f| f.echoed_digest = digest(8, 32),
            "EchoMismatch",
        ),
        (
            "another echoed revision",
            |f| f.echoed_expected_revision = Revision(1),
            "EchoMismatch",
        ),
        (
            "another prepared digest",
            |f| f.prepared_digest = digest(8, 32),
            "EchoMismatch",
        ),
        ("an unparsed plan", |f| f.plan = None, "PlanIntegrity"),
        (
            "another prepared plan",
            |f| f.plan_equals_prepared = false,
            "PlanIntegrity",
        ),
        (
            "a create at revision 1",
            |f| {
                f.expected_revision = Revision(1);
                f.echoed_expected_revision = Revision(1);
            },
            "PlanIntegrity",
        ),
        (
            "a create at revision -1",
            |f| {
                f.expected_revision = Revision(-1);
                f.echoed_expected_revision = Revision(-1);
            },
            "PlanIntegrity",
        ),
    ];
    for (what, change, expected) in cases {
        assert_eq!(operation_refusal(change), Some(expected), "{what}");
    }
}

#[test]
fn the_operations_refusals_take_precedence_in_order() {
    let cases: [(&str, OperationChange, &str); 8] = [
        (
            "self-approval before everything else",
            |f| {
                f.requester = id("adm_2");
                f.consumed = true;
                f.revoked = true;
                f.stored_digest = digest(7, 3);
                f.plan = None;
            },
            "SelfApproval",
        ),
        (
            "consumed before revoked",
            |f| {
                f.consumed = true;
                f.revoked = true;
            },
            "Consumed",
        ),
        (
            "consumed before everything else",
            |f| {
                f.consumed = true;
                f.stored_digest = digest(7, 3);
                f.echoed_digest = digest(9, 32);
                f.plan = None;
            },
            "Consumed",
        ),
        (
            "revoked before the digest",
            |f| {
                f.revoked = true;
                f.recomputed_digest = Some(digest(8, 32));
            },
            "Revoked",
        ),
        (
            "the stored digest before the echo",
            |f| {
                f.recomputed_digest = Some(digest(8, 32));
                f.echoed_digest = digest(9, 32);
            },
            "PlanIntegrity",
        ),
        (
            // As the service checks today: the digest needs the expiry.
            "a missing expiry before the echo",
            |f| {
                f.expires_at = None;
                f.echoed_digest = digest(9, 32);
            },
            "PlanIntegrity",
        ),
        (
            "the echo before the plan",
            |f| {
                f.prepared_digest = digest(9, 32);
                f.plan_equals_prepared = false;
            },
            "EchoMismatch",
        ),
        (
            "the echoed revision before the create's revision",
            |f| f.expected_revision = Revision(1),
            "EchoMismatch",
        ),
    ];
    for (what, change, expected) in cases {
        assert_eq!(operation_refusal(change), Some(expected), "{what}");
    }
}

#[test]
fn present_dependencies_stage_the_reviewed_insert_in_the_tenant() {
    let staged = staged(facts(), deps()).unwrap_or_else(|refusal| panic!("refused: {refusal}"));
    assert_eq!(bytes(staged.tenant_id()), b"ten_1");
    let plan = &staged.reviewed().plan;
    assert_eq!(bytes(&plan.grant_id), b"grt_1");
    let order: Vec<&[u8]> = plan.allowed_binding_ids.iter().map(bytes).collect();
    assert_eq!(order, [&b"bnd_2"[..], b"bnd_1"]);
}

type CreateChange = fn(&mut OperationFacts, &mut Dependencies);

fn plan_of(facts: &mut OperationFacts) -> &mut GrantCreatePlan {
    facts.plan.as_mut().expect("the plan parses")
}

#[test]
fn each_refusal_of_the_dependencies() {
    let cases: [(&str, CreateChange, &str); 19] = [
        ("no tenant", |f, _| f.tenant_id = None, "PlanIntegrity"),
        (
            "not insertable",
            |f, _| plan_of(f).insertable = false,
            "PlanIntegrity",
        ),
        (
            "a missing tenant",
            |_, d| d.tenant = TenantState::Missing,
            "TenantNotFound",
        ),
        (
            "a disabled tenant",
            |_, d| d.tenant = TenantState::Disabled,
            "TenantDisabled",
        ),
        (
            "a missing assignment",
            |_, d| d.assignments.truncate(1),
            "AssignmentMissing",
        ),
        (
            "a disabled assignment",
            |_, d| d.assignments[1].enabled = false,
            "AssignmentDisabled",
        ),
        (
            "an actor that is no workload",
            |_, d| d.actor_is_workload = false,
            "ActorNotWorkload",
        ),
        (
            "a missing target service",
            |_, d| d.target_service_exists = false,
            "TargetServiceMissing",
        ),
        (
            "a missing service principal",
            |_, d| d.service_principal = None,
            "TargetServiceMissing",
        ),
        (
            "a missing binding",
            |_, d| d.bindings.truncate(1),
            "BindingNotActors",
        ),
        (
            "another actor's binding",
            |_, d| d.bindings[0].workload_principal_id = id("wl_9"),
            "BindingNotActors",
        ),
        (
            "a binding at another revision",
            |_, d| d.bindings[1].revision = Revision(4),
            "StaleRevision",
        ),
        (
            "a resource server gone",
            |_, d| d.resource_servers.truncate(1),
            "StaleRevision",
        ),
        (
            "a resource server at another revision",
            |_, d| d.resource_servers[0].revision = Revision(3),
            "StaleRevision",
        ),
        (
            "another resource server in its place",
            |_, d| d.resource_servers[0].id = id("rs_0"),
            "StaleRevision",
        ),
        (
            "a service principal at another revision",
            |_, d| d.service_principal = Some(read("svc_1", 5)),
            "StaleRevision",
        ),
        (
            "a binding with other content",
            |_, d| d.bindings[1].as_planned = false,
            "PlanIntegrity",
        ),
        (
            "a resource server with other content",
            |_, d| d.resource_servers[0].as_planned = false,
            "PlanIntegrity",
        ),
        (
            "a service principal with other content",
            |_, d| {
                if let Some(principal) = d.service_principal.as_mut() {
                    principal.as_planned = false;
                }
            },
            "PlanIntegrity",
        ),
    ];
    for (what, change, expected) in cases {
        assert_eq!(create_refusal(change), Some(expected), "{what}");
    }
}

#[test]
fn the_dependencies_refusals_take_precedence_in_order() {
    let cases: [(&str, CreateChange, &str); 11] = [
        (
            "no tenant before a missing tenant",
            |f, d| {
                f.tenant_id = None;
                d.tenant = TenantState::Missing;
            },
            "PlanIntegrity",
        ),
        (
            "an uninsertable plan before a missing tenant",
            |f, d| {
                plan_of(f).insertable = false;
                d.tenant = TenantState::Missing;
            },
            "PlanIntegrity",
        ),
        (
            "a disabled tenant before the assignments",
            |_, d| {
                d.tenant = TenantState::Disabled;
                d.assignments.clear();
            },
            "TenantDisabled",
        ),
        (
            // The plan lists rs_2 first.
            "a missing assignment first in plan order",
            |_, d| d.assignments = vec![assignment("rs_1", false)],
            "AssignmentMissing",
        ),
        (
            "a disabled assignment first in plan order",
            |_, d| d.assignments = vec![assignment("rs_2", false)],
            "AssignmentDisabled",
        ),
        (
            "the first assignment row of a resource server",
            |_, d| d.assignments.insert(0, assignment("rs_1", false)),
            "AssignmentDisabled",
        ),
        (
            "an assignment before the actor",
            |_, d| {
                d.assignments[0].enabled = false;
                d.actor_is_workload = false;
            },
            "AssignmentDisabled",
        ),
        (
            "the actor before the target",
            |_, d| {
                d.actor_is_workload = false;
                d.target_service_exists = false;
            },
            "ActorNotWorkload",
        ),
        (
            "the target before the bindings",
            |_, d| {
                d.service_principal = None;
                d.bindings.clear();
            },
            "TargetServiceMissing",
        ),
        (
            "the bindings before the stored objects",
            |_, d| {
                d.bindings[0].workload_principal_id = id("wl_9");
                d.resource_servers.clear();
            },
            "BindingNotActors",
        ),
        (
            "a moved object before other content elsewhere",
            |_, d| {
                d.bindings[0].as_planned = false;
                d.resource_servers[1].revision = Revision(2);
            },
            "StaleRevision",
        ),
    ];
    for (what, change, expected) in cases {
        assert_eq!(create_refusal(change), Some(expected), "{what}");
    }
}

#[test]
fn a_direct_grant_reads_no_target() {
    let refusal = create_refusal(|f, d| {
        let plan = plan_of(f);
        plan.target_service_id = None;
        plan.service_principal = None;
        plan.mode = GrantMode::Direct;
        d.target_service_exists = false;
        d.service_principal = Some(ObjectRead {
            as_planned: false,
            ..read("svc_9", 9)
        });
    });
    assert_eq!(refusal, None);
}

/// Synthetic input after the parse: the service's plan reader rejects a
/// principal snapshot without a target before any dependency is read
/// (`PlanIntegrity`), so the service never reaches this decision with it.
#[test]
fn a_planned_principal_without_a_target_is_a_moved_object() {
    let refusal = create_refusal(|f, _| plan_of(f).target_service_id = None);
    assert_eq!(refusal, Some("StaleRevision"));
}

#[test]
fn repeated_members_reach_the_insert() {
    let refusal = create_refusal(|f, _| {
        plan_of(f).allowed_binding_ids = ids(&["bnd_1", "bnd_2", "bnd_1"]);
    });
    assert_eq!(refusal, None);
}

/// A scope of the grant that no assignment allows is refused at the
/// assignments' step: nothing is staged, so nothing can be written.
#[test]
fn a_scope_in_no_assignment_is_refused() {
    let refusal = create_refusal(|f, _| plan_of(f).scopes = ids(&["read", "admin"]));
    assert_eq!(refusal, Some("ScopeNotAssigned"));
}

#[test]
fn a_scope_allowed_by_one_of_two_assignments_is_approved() {
    let refusal = create_refusal(|_, d| {
        d.assignments = vec![
            allowing("rs_1", true, &["read"]),
            allowing("rs_2", true, &["read", "deploy:write"]),
        ];
    });
    assert_eq!(refusal, None);
}

#[test]
fn scopes_split_across_the_assignments_are_approved() {
    let refusal = create_refusal(|_, d| {
        d.assignments = vec![
            allowing("rs_1", true, &["deploy:write"]),
            allowing("rs_2", true, &["read"]),
        ];
    });
    assert_eq!(refusal, None);
}

/// The plan was queued while `rs_2`'s assignment allowed `deploy:write`;
/// the assignment read at the approval no longer does.
#[test]
fn an_assignment_narrowed_after_queueing_is_refused() {
    let queued = || {
        vec![
            allowing("rs_1", true, &["read"]),
            allowing("rs_2", true, &["read", "deploy:write"]),
        ]
    };
    assert_eq!(create_refusal(|_, d| d.assignments = queued()), None);
    let refusal = create_refusal(|_, d| {
        d.assignments = queued();
        d.assignments[1].allowed_scopes = ids(&["read"]);
    });
    assert_eq!(refusal, Some("ScopeNotAssigned"));
}

#[test]
fn a_missing_or_disabled_assignment_before_a_scope_before_the_actor() {
    let cases: [(&str, CreateChange, &str); 3] = [
        (
            "a missing assignment before a scope",
            |f, d| {
                plan_of(f).scopes = ids(&["read", "admin"]);
                d.assignments.truncate(1);
            },
            "AssignmentMissing",
        ),
        (
            "a disabled assignment before a scope",
            |f, d| {
                plan_of(f).scopes = ids(&["read", "admin"]);
                d.assignments[1].enabled = false;
            },
            "AssignmentDisabled",
        ),
        (
            "a scope before the actor",
            |f, d| {
                plan_of(f).scopes = ids(&["read", "admin"]);
                d.actor_is_workload = false;
            },
            "ScopeNotAssigned",
        ),
    ];
    for (what, change, expected) in cases {
        assert_eq!(create_refusal(change), Some(expected), "{what}");
    }
}

#[test]
fn the_planned_row_commits_at_the_one_time_in_order() {
    let intent = finished(plan(), &row(), json(), EXPIRES_AT - 1)
        .unwrap_or_else(|refusal| panic!("refused: {refusal}"));
    assert_eq!(intent.at().0, EXPIRES_AT - 1);
    assert_eq!(bytes(intent.tenant_id()), b"ten_1");
    let reviewed = intent.reviewed();
    assert_eq!(bytes(&reviewed.operation_id), b"op_1");
    assert_eq!(bytes(&reviewed.approver), b"adm_2");
    assert_eq!(bytes(&reviewed.requester), b"adm_1");
    assert_eq!(bytes(&reviewed.plan.grant_id), b"grt_1");
    // The records in the order the core holds them.
    let records: Vec<String> = intent.steps().iter().map(record).collect();
    assert_eq!(
        records,
        [
            "approve event by adm_2 on op_1 from Some(3) to 4 at 999999".to_string(),
            format!(
                "approval operation by adm_2 approving op_1 with digest {:?} at expected \
                 revision 0",
                reviewed_digest().bytes
            ),
            "grant create event by adm_1 on grt_1 from None to 1 at 999999".to_string(),
            "consume applied of op_1 at 999999".to_string(),
        ]
    );
}

fn text<Kind>(opaque: &Opaque<Kind>) -> &str {
    std::str::from_utf8(bytes(opaque)).expect("a text ID")
}

/// A record, every field in words.
fn record(step: &AuditRecord) -> String {
    match step {
        AuditRecord::ApproveEvent {
            approve_event:
                ApproveEvent {
                    actor,
                    operation_id,
                    previous_revision,
                    new_revision,
                    at,
                },
        } => format!(
            "approve event by {} on {} from {:?} to {} at {}",
            text(actor),
            text(operation_id),
            previous_revision.as_ref().map(|revision| revision.0),
            new_revision.0,
            at.0,
        ),
        AuditRecord::ApprovalOperation {
            approval_operation:
                ApprovalOperation {
                    actor,
                    approves,
                    digest,
                    expected_revision,
                },
        } => format!(
            "approval operation by {} approving {} with digest {:?} at expected revision {}",
            text(actor),
            text(approves),
            digest.bytes,
            expected_revision.0,
        ),
        AuditRecord::GrantCreateEvent {
            grant_create_event:
                GrantCreateEvent {
                    actor,
                    grant_id,
                    previous_revision,
                    new_revision,
                    at,
                },
        } => format!(
            "grant create event by {} on {} from {:?} to {} at {}",
            text(actor),
            text(grant_id),
            previous_revision.as_ref().map(|revision| revision.0),
            new_revision.0,
            at.0,
        ),
        AuditRecord::ConsumeApplied {
            consume_applied: ConsumeApplied { operation_id, at },
        } => format!("consume applied of {} at {}", text(operation_id), at.0),
    }
}

/// The refusal at the operation revision `revision`, the row `change`
/// makes of [`row`] and the time `now`, or the approve event's new revision.
fn finish_at_revision(
    revision: i64,
    now: i64,
    change: impl FnOnce(&mut WrittenGrant),
) -> Result<i64, &'static str> {
    let mut facts = facts();
    facts.revision = Revision(revision);
    let staged =
        staged(facts, deps()).unwrap_or_else(|refusal| panic!("create refused: {refusal}"));
    let mut row = row();
    change(&mut row);
    let intent = finish_approval(staged, &row, json(), Microseconds(now))
        .map_err(|refusal| name(&refusal))?;
    match intent.steps() {
        [
            AuditRecord::ApproveEvent {
                approve_event: ApproveEvent { new_revision, .. },
            },
            ..,
        ] => Ok(new_revision.0),
        _ => panic!("the first record is no approve event"),
    }
}

#[test]
fn the_largest_operation_revision_has_no_next_one() {
    assert_eq!(
        finish_at_revision(i64::MAX - 1, EXPIRES_AT - 1, |_| {}),
        Ok(i64::MAX)
    );
    assert_eq!(
        finish_at_revision(i64::MAX, EXPIRES_AT - 1, |_| {}),
        Err("RevisionOverflow")
    );
    // The least revision the operation table allows (`revision >= 1`).
    assert_eq!(finish_at_revision(1, EXPIRES_AT - 1, |_| {}), Ok(2));
}

#[test]
fn the_revision_overflow_is_checked_last() {
    assert_eq!(
        finish_at_revision(i64::MAX, EXPIRES_AT, |_| {}),
        Err("Expired")
    );
    assert_eq!(
        finish_at_revision(i64::MAX, EXPIRES_AT - 1, |row| row.revision = Revision(2)),
        Err("PlanIntegrity")
    );
}

#[test]
fn the_sample_must_be_before_the_expiry() {
    assert_eq!(finish_refusal(EXPIRES_AT - 1, |_, _| {}), None);
    assert_eq!(finish_refusal(EXPIRES_AT, |_, _| {}), Some("Expired"));
    assert_eq!(finish_refusal(EXPIRES_AT + 1, |_, _| {}), Some("Expired"));
}

#[test]
fn a_result_mismatch_is_checked_before_the_expiry() {
    let refusal = finish_refusal(EXPIRES_AT, |row, _| row.revision = Revision(2));
    assert_eq!(refusal, Some("PlanIntegrity"));
}

#[test]
fn each_field_of_the_row_must_be_the_plans() {
    type RowChange = fn(&mut WrittenGrant, &mut JsonEqual);
    let cases: [(&str, RowChange); 23] = [
        ("grant ID", |r, _| r.id = id("grt_2")),
        ("tenant", |r, _| r.tenant_id = id("ten_2")),
        ("name", |r, _| r.name = id("deploy ")),
        ("actor", |r, _| r.actor_principal_id = id("wl_2")),
        ("no target", |r, _| r.target_service_id = None),
        ("another target", |r, _| {
            r.target_service_id = Some(id("svc_2"));
        }),
        ("mode", |r, _| r.mode = GrantMode::Impersonation),
        ("max_ttl", |r, _| r.max_ttl = 299),
        ("no valid_until", |r, _| r.valid_until = None),
        ("another valid_until", |r, _| {
            r.valid_until = Some(Microseconds(2_000_001));
        }),
        ("status", |r, _| r.status = Status::Disabled),
        ("activation", |r, _| {
            r.activation_state = ActivationState::RequiresReapproval;
        }),
        ("revision 0", |r, _| r.revision = Revision(0)),
        ("revision 2", |r, _| r.revision = Revision(2)),
        ("bindings in plan order", |r, _| {
            r.allowed_binding_ids = ids(&["bnd_2", "bnd_1"]);
        }),
        ("another binding", |r, _| {
            r.allowed_binding_ids = ids(&["bnd_1", "bnd_3"]);
        }),
        ("a binding fewer", |r, _| {
            r.allowed_binding_ids = ids(&["bnd_1"]);
        }),
        ("resource servers in plan order", |r, _| {
            r.resource_server_ids = ids(&["rs_2", "rs_1"]);
        }),
        ("another resource server", |r, _| {
            r.resource_server_ids = ids(&["rs_1", "rs_3"]);
        }),
        ("a resource server fewer", |r, _| {
            r.resource_server_ids = ids(&["rs_1"]);
        }),
        ("scopes", |_, j| j.scopes = false),
        ("default_scopes", |_, j| j.default_scopes = false),
        ("resource_constraints", |_, j| {
            j.resource_constraints = false;
        }),
    ];
    for (what, change) in cases {
        assert_eq!(
            finish_refusal(EXPIRES_AT - 1, change),
            Some("PlanIntegrity"),
            "{what}"
        );
    }
}

#[test]
fn a_written_target_must_be_planned() {
    let direct = || GrantCreatePlan {
        target_service_id: None,
        service_principal: None,
        mode: GrantMode::Direct,
        ..plan()
    };
    let no_target = || Dependencies {
        target_service_exists: false,
        service_principal: None,
        ..deps()
    };
    let refusal = |row: &WrittenGrant| {
        let change = staged(facts_with(direct()), no_target())
            .unwrap_or_else(|refusal| panic!("create refused: {refusal}"));
        finish_approval(change, row, json(), Microseconds(EXPIRES_AT - 1))
            .err()
            .map(|refusal| name(&refusal))
    };
    let untargeted = WrittenGrant {
        target_service_id: None,
        mode: GrantMode::Direct,
        ..row()
    };
    assert_eq!(refusal(&untargeted), None);
    let targeted = WrittenGrant {
        target_service_id: Some(id("svc_1")),
        ..untargeted
    };
    assert_eq!(refusal(&targeted), Some("PlanIntegrity"));
}

/// Each step refuses on what it read alone, so the service locks nothing
/// after a refusing step: here the target's existence, before its
/// principal.
#[test]
fn a_missing_target_is_refused_before_its_principal_is_read() {
    let checked = checked(facts()).unwrap_or_else(|refusal| panic!("refused: {refusal}"));
    let refusal = begin_grant_create(checked)
        .and_then(|step| check_tenant(step, TenantState::Enabled))
        .and_then(|step| check_assignments(step, &deps().assignments))
        .and_then(|step| check_actor(step, true))
        .and_then(|step| check_target(step, false))
        .err();
    assert_eq!(refusal.as_ref().map(name), Some("TargetServiceMissing"));
}

/// `list` sorted byte-wise without repeats, as the plan carries its objects.
fn distinct_sorted<'a>(list: &[&'a str]) -> Vec<&'a str> {
    let mut list = list.to_vec();
    list.sort_unstable_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    list.dedup();
    list
}

/// The refusal of a row with the `written` lists for a plan with the
/// `planned` ones (bindings, resource servers), whose dependencies are all
/// present, or `None`.
fn lists_finish(planned: (&[&str], &[&str]), written: (&[&str], &[&str])) -> Option<&'static str> {
    let (bindings, servers) = (distinct_sorted(planned.0), distinct_sorted(planned.1));
    // No scopes, which a plan without resource servers could not have.
    let plan = GrantCreatePlan {
        scopes: Vec::new(),
        allowed_binding_ids: ids(planned.0),
        resource_server_ids: ids(planned.1),
        bindings: bindings.iter().map(|text| key(text, 1)).collect(),
        resource_servers: servers.iter().map(|text| key(text, 1)).collect(),
        ..plan()
    };
    let deps = Dependencies {
        assignments: servers.iter().map(|text| assignment(text, true)).collect(),
        bindings: bindings
            .iter()
            .map(|text| binding(text, "wl_1", 1))
            .collect(),
        resource_servers: servers.iter().map(|text| read(text, 1)).collect(),
        ..deps()
    };
    let row = WrittenGrant {
        allowed_binding_ids: ids(written.0),
        resource_server_ids: ids(written.1),
        ..row()
    };
    let staged = staged(facts_with(plan), deps)
        .unwrap_or_else(|refusal| panic!("create refused: {refusal}"));
    finish_approval(staged, &row, json(), Microseconds(EXPIRES_AT - 1))
        .err()
        .map(|refusal| name(&refusal))
}

#[test]
fn the_written_lists_are_the_sorted_copies_of_the_reviewed_ones() {
    let sorted: (&[&str], &[&str]) = (&["bnd_1", "bnd_2"], &["rs_1", "rs_2"]);
    // Both lists reversed, and both in order.
    assert_eq!(
        lists_finish((&["bnd_2", "bnd_1"], &["rs_2", "rs_1"]), sorted),
        None
    );
    assert_eq!(lists_finish(sorted, sorted), None);
    assert_eq!(
        lists_finish(
            (&["bnd_2", "bnd_1"], &["rs_1", "rs_2"]),
            (&["bnd_1", "bnd_3"], &["rs_1", "rs_2"])
        ),
        Some("PlanIntegrity")
    );
    assert_eq!(
        lists_finish(sorted, (&["bnd_1", "bnd_2"], &["rs_2", "rs_1"])),
        Some("PlanIntegrity")
    );
}

#[test]
fn repeated_members_are_kept_not_removed() {
    let planned: (&[&str], &[&str]) = (&["bnd_2", "bnd_1", "bnd_2"], &["rs_2", "rs_1"]);
    let servers: &[&str] = &["rs_1", "rs_2"];
    assert_eq!(
        lists_finish(planned, (&["bnd_1", "bnd_2", "bnd_2"], servers)),
        None
    );
    for written in [
        &["bnd_1", "bnd_2"][..],
        &["bnd_1", "bnd_1", "bnd_2"],
        &["bnd_2", "bnd_1", "bnd_2"],
        &["bnd_1", "bnd_2", "bnd_2", "bnd_2"],
    ] {
        assert_eq!(
            lists_finish(planned, (written, servers)),
            Some("PlanIntegrity"),
            "{written:?}"
        );
    }
}

#[test]
fn byte_order_is_not_text_order() {
    // "B" (0x42) sorts before "a" (0x61) byte-wise, and a prefix first.
    let planned: (&[&str], &[&str]) = (&["a", "B", "ab"], &["rs_1"]);
    let servers: &[&str] = &["rs_1"];
    assert_eq!(lists_finish(planned, (&["B", "a", "ab"], servers)), None);
    assert_eq!(
        lists_finish(planned, (&["a", "ab", "B"], servers)),
        Some("PlanIntegrity")
    );
}

/// Whether `written` is `planned` sorted byte-wise, repeats kept: the
/// check's specification, computed with the standard library's sort.
fn is_sorted_copy(written: &[&str], planned: &[&str]) -> bool {
    let mut sorted = planned.to_vec();
    sorted.sort_unstable_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    written == sorted.as_slice()
}

/// The refusal of a row whose bindings are `written` for a plan whose
/// bindings are `planned`, with one resource server, or `None`; checked
/// against [`is_sorted_copy`], and the same with the lists as the resource
/// servers.
fn bindings_finish(planned: &[&str], written: &[&str]) -> Option<&'static str> {
    let server: &[&str] = &["rs_1"];
    let binding: &[&str] = &["bnd_1"];
    let refusal = lists_finish((planned, server), (written, server));
    let expected = (!is_sorted_copy(written, planned)).then_some("PlanIntegrity");
    assert_eq!(refusal, expected, "bindings {written:?} for {planned:?}");
    let servers = lists_finish((binding, planned), (binding, written));
    assert_eq!(
        servers, expected,
        "resource servers {written:?} for {planned:?}"
    );
    refusal
}

#[test]
fn empty_lists_are_each_others_sorted_copy_only() {
    assert_eq!(bindings_finish(&[], &[]), None);
    assert_eq!(bindings_finish(&[], &["a"]), Some("PlanIntegrity"));
    assert_eq!(bindings_finish(&["a"], &[]), Some("PlanIntegrity"));
    assert_eq!(bindings_finish(&[""], &[""]), None);
    assert_eq!(bindings_finish(&[""], &[]), Some("PlanIntegrity"));
    assert_eq!(bindings_finish(&["", ""], &[""]), Some("PlanIntegrity"));
}

#[test]
fn an_unsorted_written_list_is_refused() {
    assert_eq!(bindings_finish(&["c", "a", "b"], &["a", "b", "c"]), None);
    for written in [
        &["a", "c", "b"][..],
        &["b", "a", "c"],
        &["c", "b", "a"],
        &["c", "a", "b"],
    ] {
        assert_eq!(
            bindings_finish(&["c", "a", "b"], written),
            Some("PlanIntegrity"),
            "{written:?}"
        );
    }
}

#[test]
fn repeats_are_kept_each_as_many_times() {
    assert_eq!(bindings_finish(&["a", "a", "a"], &["a", "a", "a"]), None);
    assert_eq!(
        bindings_finish(&["b", "a", "b", "a"], &["a", "a", "b", "b"]),
        None
    );
    // As many strings, but other counts.
    for written in [
        &["a", "b", "b", "b"][..],
        &["a", "a", "a", "b"],
        &["a", "a", "b", "c"],
    ] {
        assert_eq!(
            bindings_finish(&["b", "a", "b", "a"], written),
            Some("PlanIntegrity"),
            "{written:?}"
        );
    }
    assert_eq!(
        bindings_finish(&["a", "a", "b"], &["a", "b", "b"]),
        Some("PlanIntegrity")
    );
}

#[test]
fn lists_of_other_lengths_are_refused() {
    let planned: &[&str] = &["b", "a", "c"];
    for written in [
        &["a", "b"][..],
        &["b", "c"],
        &["a", "b", "c", "c"],
        &["a", "a", "b", "c"],
        &["a", "b", "c", "d"],
    ] {
        assert_eq!(
            bindings_finish(planned, written),
            Some("PlanIntegrity"),
            "{written:?}"
        );
    }
}

#[test]
fn a_prefix_sorts_first() {
    assert_eq!(bindings_finish(&["ab", "a"], &["a", "ab"]), None);
    assert_eq!(
        bindings_finish(&["ab", "a"], &["ab", "a"]),
        Some("PlanIntegrity")
    );
    assert_eq!(
        bindings_finish(&["ab", "a"], &["a", "a"]),
        Some("PlanIntegrity")
    );
    assert_eq!(
        bindings_finish(&["ab", "a"], &["ab", "ab"]),
        Some("PlanIntegrity")
    );
    assert_eq!(
        bindings_finish(&["abc", "ab", "a", ""], &["", "a", "ab", "abc"]),
        None
    );
    assert_eq!(
        bindings_finish(&["abc", "ab", "a", ""], &["", "a", "abc", "ab"]),
        Some("PlanIntegrity")
    );
}

#[test]
fn strings_with_long_shared_prefixes_compare_to_their_last_byte() {
    let long = |last: char| format!("{}{last}", "x".repeat(254));
    let (a, b, c) = (long('a'), long('b'), long('c'));
    let prefix = "x".repeat(254);
    let planned = [c.as_str(), a.as_str(), b.as_str(), prefix.as_str()];
    assert_eq!(bindings_finish(&planned, &[&prefix, &a, &b, &c]), None);
    assert_eq!(
        bindings_finish(&planned, &[&prefix, &a, &c, &b]),
        Some("PlanIntegrity")
    );
    assert_eq!(
        bindings_finish(&planned, &[&a, &b, &c, &prefix]),
        Some("PlanIntegrity")
    );
    assert_eq!(
        bindings_finish(&planned, &[&prefix, &a, &b, &b]),
        Some("PlanIntegrity")
    );
}

/// A deterministic shuffle of `list` (xorshift, seeded with `seed`).
fn shuffled<T>(mut list: Vec<T>, seed: u64) -> Vec<T> {
    let mut state = seed | 1;
    for i in (1..list.len()).rev() {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let j = usize::try_from(state % (i as u64 + 1)).expect("an index");
        list.swap(i, j);
    }
    list
}

/// Lists of several sizes, odd ones included, with repeats and IDs that
/// share long prefixes: their sorted copy is accepted, and each change of
/// it is refused.
#[test]
fn lists_of_several_sizes_against_their_changed_copies() {
    for size in [1, 2, 3, 4, 5, 7, 8, 9, 16, 17, 31, 32, 33, 64, 100, 127] {
        let distinct = size / 2 + 1;
        let ids: Vec<String> = (0..size)
            .map(|n| format!("bnd_{:0>251}", (n * 7) % distinct))
            .collect();
        let planned: Vec<&str> = shuffled(ids.iter().map(String::as_str).collect(), size as u64);
        let mut sorted = planned.clone();
        sorted.sort_unstable();
        assert_eq!(bindings_finish(&planned, &sorted), None, "size {size}");
        let mut changed: Vec<Vec<&str>> = vec![
            planned.iter().rev().copied().collect(),
            sorted[1..].to_vec(),
            sorted[..size - 1].to_vec(),
            [&sorted[..], &sorted[size - 1..]].concat(),
            [&sorted[..1], &sorted[..]].concat(),
        ];
        if let Some(at) = (1..size).find(|&at| sorted[at - 1] != sorted[at]) {
            let mut swapped = sorted.clone();
            swapped.swap(at - 1, at);
            changed.push(swapped);
            let mut repeated = sorted.clone();
            repeated[at] = sorted[at - 1];
            changed.push(repeated);
        }
        let other = format!("bnd_{:0>250}x", 0);
        let mut replaced = sorted.clone();
        replaced[size / 2] = &other;
        replaced.sort_unstable();
        changed.push(replaced);
        for written in &changed {
            // The reversed plan is accepted where it is the sorted copy.
            bindings_finish(&planned, written);
        }
        // Every other change differs from the sorted copy.
        for written in &changed[1..] {
            assert_eq!(
                bindings_finish(&planned, written),
                Some("PlanIntegrity"),
                "size {size}: {written:?}"
            );
        }
    }
}

/// The refusal of [`check_assignments`] for a plan with the resource
/// servers `servers` and the assignment rows `rows`, or `None`; checked
/// against the specification's reading, the first row of each ID in row
/// order and the first failing resource server in plan order. The plan has
/// no scopes: the rows are found, not their scopes.
fn assignments_refusal(servers: &[&str], rows: &[(&str, bool)]) -> Option<&'static str> {
    let plan = GrantCreatePlan {
        scopes: Vec::new(),
        resource_server_ids: ids(servers),
        ..plan()
    };
    let checked = checked(facts_with(plan)).unwrap_or_else(|refusal| panic!("refused: {refusal}"));
    let assignments: Vec<Assignment> = rows
        .iter()
        .map(|(text, enabled)| assignment(text, *enabled))
        .collect();
    let refusal = begin_grant_create(checked)
        .and_then(|step| check_tenant(step, TenantState::Enabled))
        .and_then(|step| check_assignments(step, &assignments))
        .err()
        .map(|refusal| name(&refusal));
    let expected =
        servers.iter().find_map(
            |server| match rows.iter().find(|(text, _)| text == server) {
                None => Some("AssignmentMissing"),
                Some((_, false)) => Some("AssignmentDisabled"),
                Some((_, true)) => None,
            },
        );
    assert_eq!(refusal, expected, "servers {servers:?}, rows {rows:?}");
    refusal
}

/// The refusal of [`check_bindings`] for a plan that allows the bindings
/// `allowed`, of the actor `wl_1`, and the binding rows `rows` (ID,
/// principal), or `None`; checked against the specification's reading, the
/// first row of each ID in row order.
fn bindings_refusal(allowed: &[&str], rows: &[(&str, &str)]) -> Option<&'static str> {
    let plan = GrantCreatePlan {
        allowed_binding_ids: ids(allowed),
        ..plan()
    };
    let checked = checked(facts_with(plan)).unwrap_or_else(|refusal| panic!("refused: {refusal}"));
    let expected = allowed.iter().all(|allowed| {
        rows.iter()
            .find(|(text, _)| text == allowed)
            .is_some_and(|(_, holder)| *holder == "wl_1")
    });
    let described = format!("allowed {allowed:?}, rows {rows:?}");
    let rows: Vec<BindingRead> = rows
        .iter()
        .map(|(text, holder)| binding(text, holder, 1))
        .collect();
    let refusal = begin_grant_create(checked)
        .and_then(|step| check_tenant(step, TenantState::Enabled))
        .and_then(|step| check_assignments(step, &deps().assignments))
        .and_then(|step| check_actor(step, true))
        .and_then(|step| check_target(step, true))
        .and_then(|step| check_principal(step, Some(read("svc_1", 4))))
        .and_then(|step| check_bindings(step, rows))
        .err()
        .map(|refusal| name(&refusal));
    assert_eq!(
        refusal,
        (!expected).then_some("BindingNotActors"),
        "{described}"
    );
    refusal
}

#[test]
fn the_first_assignment_row_of_a_repeated_id_decides() {
    assert_eq!(
        assignments_refusal(&["rs_1"], &[("rs_1", true), ("rs_1", false)]),
        None
    );
    assert_eq!(
        assignments_refusal(&["rs_1"], &[("rs_1", false), ("rs_1", true)]),
        Some("AssignmentDisabled")
    );
    // Among other rows, before and after them, and repeated more than twice.
    let others = [("rs_0", true), ("rs_2", true), ("rs_3", true)];
    for (first, then) in [(true, false), (false, true)] {
        for at in 0..=others.len() {
            for copies in 1..4 {
                let mut rows = others.to_vec();
                let later = std::iter::repeat_n(("rs_1", then), copies);
                rows.splice(at..at, std::iter::once(("rs_1", first)).chain(later));
                let expected = (!first).then_some("AssignmentDisabled");
                assert_eq!(assignments_refusal(&["rs_1", "rs_2"], &rows), expected);
                assert_eq!(assignments_refusal(&["rs_2", "rs_1"], &rows), expected);
            }
        }
    }
}

#[test]
fn the_first_binding_row_of_a_repeated_id_decides() {
    assert_eq!(
        bindings_refusal(&["bnd_1"], &[("bnd_1", "wl_1"), ("bnd_1", "wl_9")]),
        None
    );
    assert_eq!(
        bindings_refusal(&["bnd_1"], &[("bnd_1", "wl_9"), ("bnd_1", "wl_1")]),
        Some("BindingNotActors")
    );
    let others = [("bnd_0", "wl_1"), ("bnd_2", "wl_1"), ("bnd_3", "wl_1")];
    for (first, then) in [("wl_1", "wl_9"), ("wl_9", "wl_1")] {
        for at in 0..=others.len() {
            for copies in 1..4 {
                let mut rows = others.to_vec();
                let later = std::iter::repeat_n(("bnd_1", then), copies);
                rows.splice(at..at, std::iter::once(("bnd_1", first)).chain(later));
                let expected = (first != "wl_1").then_some("BindingNotActors");
                assert_eq!(bindings_refusal(&["bnd_1", "bnd_2"], &rows), expected);
                assert_eq!(bindings_refusal(&["bnd_2", "bnd_1"], &rows), expected);
            }
        }
    }
}

#[test]
fn rows_in_any_order_are_found() {
    let texts = ["c", "a", "ab", "", "B", "b", "ba"];
    let mut rows: Vec<&str> = texts.to_vec();
    for _ in 0..rows.len() {
        rows.rotate_left(1);
        for order in [rows.clone(), rows.iter().rev().copied().collect()] {
            let assignments: Vec<(&str, bool)> = order.iter().map(|text| (*text, true)).collect();
            let bindings: Vec<(&str, &str)> = order.iter().map(|text| (*text, "wl_1")).collect();
            assert_eq!(assignments_refusal(&texts, &assignments), None);
            assert_eq!(bindings_refusal(&texts, &bindings), None);
        }
    }
}

/// A missing ID that sorts before every row, between two rows (also as a
/// prefix of one, and with one as its prefix), or after every row.
#[test]
fn a_missing_id_is_found_missing_wherever_it_sorts() {
    let present = ["b", "bb", "d"];
    let assignments: Vec<(&str, bool)> = present.iter().map(|text| (*text, true)).collect();
    let bindings: Vec<(&str, &str)> = present.iter().map(|text| (*text, "wl_1")).collect();
    for missing in ["", "a", "ba", "bc", "c", "da", "e"] {
        for plan in [
            vec![missing, "b", "bb", "d"],
            vec!["b", missing, "d"],
            vec!["d", "bb", missing],
            vec![missing],
        ] {
            assert_eq!(
                assignments_refusal(&plan, &assignments),
                Some("AssignmentMissing"),
                "{plan:?}"
            );
            assert_eq!(
                bindings_refusal(&plan, &bindings),
                Some("BindingNotActors"),
                "{plan:?}"
            );
        }
    }
    // The first, middle and last row of the sorted rows, each left out.
    for at in 0..present.len() {
        let mut rows = assignments.clone();
        rows.remove(at);
        let mut held = bindings.clone();
        held.remove(at);
        assert_eq!(
            assignments_refusal(&present, &rows),
            Some("AssignmentMissing")
        );
        assert_eq!(bindings_refusal(&present, &held), Some("BindingNotActors"));
    }
}

#[test]
fn empty_lists_of_ids_and_rows() {
    assert_eq!(assignments_refusal(&[], &[]), None);
    assert_eq!(assignments_refusal(&[], &[("rs_1", false)]), None);
    assert_eq!(
        assignments_refusal(&["rs_1"], &[]),
        Some("AssignmentMissing")
    );
    assert_eq!(assignments_refusal(&[""], &[("", true)]), None);
    assert_eq!(bindings_refusal(&[], &[]), None);
    assert_eq!(bindings_refusal(&[], &[("bnd_1", "wl_9")]), None);
    assert_eq!(bindings_refusal(&["bnd_1"], &[]), Some("BindingNotActors"));
    assert_eq!(bindings_refusal(&[""], &[("", "wl_1")]), None);
}

/// The first failing resource server in plan order decides, not the first
/// in row or byte order.
#[test]
fn the_first_failing_resource_server_in_plan_order_is_refused() {
    let rows = [
        ("rs_4", true),
        ("rs_3", false),
        ("rs_2", true),
        ("rs_1", false),
    ];
    for (plan, expected) in [
        (&["rs_2", "rs_3", "rs_5", "rs_1"][..], "AssignmentDisabled"),
        (&["rs_2", "rs_5", "rs_3", "rs_1"], "AssignmentMissing"),
        (&["rs_4", "rs_1", "rs_0", "rs_3"], "AssignmentDisabled"),
        (&["rs_4", "rs_0", "rs_1", "rs_5"], "AssignmentMissing"),
        (&["rs_9", "rs_3"], "AssignmentMissing"),
        (&["rs_3", "rs_9"], "AssignmentDisabled"),
        (&["rs_4", "rs_2", "rs_4"], ""),
    ] {
        let expected = (!expected.is_empty()).then_some(expected);
        assert_eq!(assignments_refusal(plan, &rows), expected, "{plan:?}");
    }
}

/// Every list of up to three rows over a few IDs, repeats and prefixes
/// included, against every plan of up to two IDs, one of them missing.
#[test]
fn small_lists_against_the_specification() {
    let texts = ["", "a", "ab", "b"];
    let choices: Vec<(&str, bool)> = texts
        .iter()
        .flat_map(|text| [(*text, true), (*text, false)])
        .collect();
    let mut lists: Vec<Vec<(&str, bool)>> = vec![Vec::new()];
    for length in 1..=3 {
        let shorter: Vec<Vec<(&str, bool)>> = lists
            .iter()
            .filter(|list| list.len() == length - 1)
            .cloned()
            .collect();
        for list in shorter {
            for choice in &choices {
                let mut longer = list.clone();
                longer.push(*choice);
                lists.push(longer);
            }
        }
    }
    let plan_ids = ["", "a", "ab", "b", "aa"];
    let mut plans: Vec<Vec<&str>> = vec![Vec::new()];
    for first in plan_ids {
        plans.push(vec![first]);
        for second in plan_ids {
            plans.push(vec![first, second]);
        }
    }
    for rows in &lists {
        let held: Vec<(&str, &str)> = rows
            .iter()
            .map(|(text, enabled)| (*text, if *enabled { "wl_1" } else { "wl_2" }))
            .collect();
        for plan in &plans {
            assignments_refusal(plan, rows);
            bindings_refusal(plan, &held);
        }
    }
}

/// Lists long enough for the sort to recurse many levels, shuffled, with
/// repeated IDs whose first row is not like the later ones, IDs with long
/// shared prefixes and a missing ID in each position of the plan.
#[test]
fn many_rows_against_the_specification() {
    let mut disabled_first = 0;
    for size in [9, 16, 33, 100, 257, 726] {
        let distinct = size * 3 / 4;
        let texts: Vec<String> = (0..distinct)
            .map(|n| format!("x{:0>254}", n * 7 % distinct))
            .collect();
        let mut rows: Vec<(&str, bool)> = (0..size)
            .map(|n| (texts[n % distinct].as_str(), n < distinct || n % 2 == 0))
            .collect();
        rows = shuffled(rows, size as u64);
        let plan: Vec<&str> = shuffled(texts.iter().map(String::as_str).collect(), size as u64 + 1);
        let first_enabled = |text: &str| {
            rows.iter()
                .find(|(row, _)| *row == text)
                .is_some_and(|(_, enabled)| *enabled)
        };
        let enabled: Vec<&str> = plan.iter().copied().filter(|t| first_enabled(t)).collect();
        disabled_first += plan.len() - enabled.len();
        assert_eq!(assignments_refusal(&enabled, &rows), None, "size {size}");
        // Checked against the specification's reading inside.
        assignments_refusal(&plan, &rows);
        let held: Vec<(&str, &str)> = rows
            .iter()
            .map(|(text, enabled)| (*text, if *enabled { "wl_1" } else { "wl_9" }))
            .collect();
        assert_eq!(bindings_refusal(&enabled, &held), None, "size {size}");
        bindings_refusal(&plan, &held);
        let missing = format!("x{:0>253}y", 0);
        for at in [0, enabled.len() / 2, enabled.len()] {
            let mut with_missing = enabled.clone();
            with_missing.insert(at, &missing);
            assert_eq!(
                assignments_refusal(&with_missing, &rows),
                Some("AssignmentMissing"),
                "size {size}, at {at}"
            );
            assert_eq!(
                bindings_refusal(&with_missing, &held),
                Some("BindingNotActors"),
                "size {size}, at {at}"
            );
        }
    }
    assert!(
        disabled_first > 0,
        "some repeated ID's first row is disabled"
    );
}
