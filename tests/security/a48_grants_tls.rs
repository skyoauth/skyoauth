//! A48 over the served workload routes (S10a-7 to S10a-9): the grant chain
//! of a tenant over real mutual TLS, through the service's admin listener
//! (`admin_http::AdminListener`), from the egress entry and resource server
//! to a service grant, with the gated binding and grant writes waiting for
//! a distinct instance `security_admin` (D3; identity-registry IR-052 and
//! IR-054, "Grant and binding writes"; public-api API-158, API-159 and the
//! approve row; docs/proposals/workload-admin-routes.md, the S10a-9 row of
//! its protected-path table). [`super::a48_tls`] drives only the toggle and
//! refusals on a seeded operation; this module drives the tenant kinds
//! `principal_binding_create`, `service_grant_create`,
//! `service_grant_binding_add` and `service_grant_audience_add` with real
//! plans.
//!
//! **The stage** ([`super::a48_grants_fixture`]), one fresh database per
//! test: the instance bootstrapped with `client_ed25519`'s key (`adm_first`,
//! instance `security_admin`), the tenants `ten_a` and `ten_b` and the
//! operators enrolled through the registry's test support, as every TLS
//! stage seeds them, under fixed IDs that the tests name (the served tenant
//! and operator routes generate IDs, and are not what these tests drive);
//! everything else through the served routes ([`provision`]): an egress
//! entry, a resource server and its assignment to `ten_a` by `adm_first`,
//! and by `ten_a`'s `trust_admin` `adm_trust_a` a trust source, a workload
//! principal, a service identity, its service audience removed and added again;
//! then, in each test, the gate turned on through the served toggle and
//! its approval, the bindings and the grants. Each object the chain's writes
//! answer is read back member for member on its single `GET`, and the tables
//! each of those writes changes are exactly the ones it should
//! (`security::ledger`); the toggle's are [`super::a48_tls`]'s.
//!
//! **What is asserted**, besides the wire answers: after every refusal the
//! whole ledger (every table and the audit chain's head) is as before;
//! the operation is read back over TLS by the approver; the audit events
//! (read-only SQL, as `security::a48`'s `events`) are the request's
//! `administrative_operation.create`, the approver's
//! `administrative_operation.approve` and the requester's domain event of
//! outcome `success`, each with its actor, `ten_a` and its revisions; a
//! write applied with the gate off is `success_widening`, a list removal
//! `success`.
//!
//! **Not covered.** Single-actor mode (the stage's `single_actor_mode` is
//! off, as bootstrap leaves it); the grant update, delete and disable and
//! the binding update and delete under the gate (the service tests,
//! `service/tests/admin_http_grants.rs` and `admin_http_bindings.rs`, cover
//! them in process); the expiry of a tenant operation; a plan's stored
//! object moved between the request and the approve; the built
//! `skyoauth-operator`'s `remote` families of these routes (S10b, not
//! built); a chain with no SQL from an empty installation (the tenants and
//! operators here are seeded; [`super::a48_chain`] starts from an empty
//! database but stops at the toggle).
//!
//! **A48 partial: no claim.** Registered (by the test session) on A48's
//! planned M1a stage, these count for nothing until it says otherwise.

use axum::http::StatusCode;
use serde_json::{Value, json};
use skyoauth_service::admin_http::{
    GRANT_AUDIENCE, GRANT_AUDIENCES, GRANT_BINDING, GRANT_BINDINGS, PRINCIPALS, SERVICE_AUDIENCE,
    SERVICE_AUDIENCES, SERVICES, TENANT_CANCEL, TENANT_REJECT,
};

use super::a22_tls_writes::assert_ok;
use super::a48_grants_fixture::{
    APPROVER, AUDITOR, BOTH, Provisioned, SEC, Stage, TRUST_A, TRUST_B, admin, approved_events,
    assert_applied, assert_changed, binding_body, binding_uri, bindings_uri, event, grant_body,
    grant_object, grant_uri, grants_uri, id, operation_uri, planned_id, provision, send, stage,
    tenant_approve, uri,
};
use super::ledger::ledger;
use crate::harness::admin_tls::Request;

/// The tables a binding create's approve writes: the approve operation,
/// the pending row, their events and the binding.
const BINDING_APPROVED: [&str; 4] = [
    "administrative_operation",
    "audit_chain_head",
    "audit_event",
    "principal_binding",
];

/// The tables a grant create's approve writes: the operations, the events,
/// the grant and its two lists.
const GRANT_APPROVED: [&str; 6] = [
    "administrative_operation",
    "audit_chain_head",
    "audit_event",
    "service_grant",
    "service_grant_binding",
    "service_grant_resource_server",
];

/// The binding a [`binding_body`] of `name` creates, as the routes answer
/// it at revision 1.
fn binding_object(id: &str, name: &str, chain: &Provisioned) -> Value {
    json!({
        "id": id, "tenant_id": "ten_a", "name": name, "trust_source_id": chain.source,
        "profile": "generic_production", "claim_match_policy": {"sub": format!("repo:{name}")},
        "workload_principal_id": chain.principal, "status": "enabled", "revision": 1,
    })
}

/// A page of `member` holding `objects`, the last page.
fn page(member: &str, objects: &[&Value]) -> Value {
    json!({member: objects, "next": null})
}

/// [`TRUST_A`]'s binding `name` under the gate, the first of the tenant: 202
/// pending, approved by [`APPROVER`], read back alone and as the list, with
/// its three events. The binding.
async fn approved_binding(stage: &Stage, chain: &Provisioned, name: &str) -> Value {
    let mark = stage.mark().await;
    let body = binding_body(name, &chain.source, &chain.principal);
    let request = send("POST", &bindings_uri(), &body);
    let operation = stage
        .pending(TRUST_A, request, "principal_binding_create", name)
        .await;
    assert_eq!(
        stage.read(TRUST_A, &bindings_uri()).await,
        page("bindings", &[]),
        "{name}: nothing is written while it is pending"
    );
    let binding = stage
        .approved(APPROVER, &operation, &BINDING_APPROVED, name)
        .await;
    let binding_id = planned_id(&operation, "binding_id");
    assert_eq!(binding, binding_object(&binding_id, name, chain), "{name}");
    assert_eq!(
        stage.read(TRUST_A, &binding_uri(&binding_id)).await,
        binding
    );
    assert_eq!(
        stage.read(TRUST_A, &bindings_uri()).await,
        page("bindings", &[&binding]),
        "{name}: the list"
    );
    let events = approved_events(
        "adm_trust_a",
        "adm_approver",
        &operation,
        "principal_binding.create",
        &binding_id,
        (None, Some(1)),
    );
    assert_eq!(stage.events_after(mark).await, events, "{name}: the events");
    binding
}

/// The cancel or reject `route` of `operation` on `ten_a`'s path, `{}`.
fn revoke(route: &str, operation: &Value) -> Request {
    let target = uri(
        route,
        "ten_a",
        &[("operation", operation["id"].as_str().unwrap())],
    );
    send("POST", &target, &json!({}))
}

/// The chain under the gate over TLS. [`provision`] serves the chain's
/// objects up to the bindings with the gate off; the served toggle, approved
/// by a second instance `security_admin`, turns it on. `adm_trust_a`'s
/// binding create is then 202 with a pending `principal_binding_create` of
/// `ten_a` that writes only the operation and its event (the bindings list
/// stays empty), which the approver reads exactly as the 202 gave it;
/// `adm_approver`'s approve on `ten_a`'s path answers the binding, writing
/// it, and the binding reads back alone and in the list. The grant create
/// naming that binding and the resource server is likewise 202 with a
/// pending `service_grant_create` and no grant written (the list stays
/// empty); the approve answers the grant, writing it and its two lists,
/// the operation reads `applied` at revision 2, and the single `GET` and
/// the list serve the grant member for member as the proposal's object
/// gives it. Each step's events are the request's
/// `administrative_operation.create` by `adm_trust_a`, the approve's
/// `administrative_operation.approve` by `adm_approver` on the operation
/// (revision 1 to 2), and `principal_binding.create` or
/// `service_grant.create` by `adm_trust_a` on the new object (no revision
/// to 1), outcome `success`, all of `ten_a`; the audit chain is intact.
#[tokio::test]
async fn a48_pos_a_grant_created_over_tls_waits_for_a_distinct_approver_then_reads_back_with_its_audit()
 {
    let stage = stage().await;
    let chain = provision(&stage).await;
    stage.gate_on().await;
    let binding = approved_binding(&stage, &chain, "a48-main").await;
    let binding_id = id(&binding);

    let mark = stage.mark().await;
    let body = grant_body(
        "a48-deploy",
        &chain.principal,
        &[&binding_id],
        &[&chain.server],
    );
    let operation = stage
        .pending(
            TRUST_A,
            send("POST", &grants_uri(), &body),
            "service_grant_create",
            "the grant create",
        )
        .await;
    assert_eq!(
        stage.read(TRUST_A, &grants_uri()).await,
        page("grants", &[]),
        "nothing is written while it is pending"
    );
    let grant = stage
        .approved(APPROVER, &operation, &GRANT_APPROVED, "the grant's approve")
        .await;
    let grant_id = planned_id(&operation, "grant_id");
    let expected = grant_object(&grant_id, &body, &[&binding_id], &[&chain.server], 1);
    assert_eq!(grant, expected, "the approved grant");
    assert_eq!(stage.read(TRUST_A, &grant_uri(&grant_id)).await, expected);
    assert_eq!(
        stage.read(TRUST_A, &grants_uri()).await,
        page("grants", &[&expected])
    );
    let events = approved_events(
        "adm_trust_a",
        "adm_approver",
        &operation,
        "service_grant.create",
        &grant_id,
        (None, Some(1)),
    );
    assert_eq!(stage.events_after(mark).await, events, "the grant's events");
    stage.assert_chain_intact().await;
    stage.finish().await;
}

/// With the gate off (as bootstrap leaves it), the binding and grant
/// creates over TLS are applied at once when acknowledged: 201 with the
/// object, read back member for member, one `principal_binding.create` or
/// `service_grant.create` event by `adm_trust_a` of outcome
/// `success_widening` (D23) and no operation. Without the acknowledgement
/// each is 422 `widening_not_acknowledged` and writes nothing. The binding
/// and the grant are returned.
async fn applied_with_the_gate_off(stage: &Stage, chain: &Provisioned) -> (Value, Value, Value) {
    let mut objects = Vec::new();
    let mut bindings = Vec::new();
    for name in ["a48-first", "a48-second"] {
        let mut body = binding_body(name, &chain.source, &chain.principal);
        let mut unacknowledged = body.clone();
        unacknowledged
            .as_object_mut()
            .unwrap()
            .remove("acknowledge_widening");
        stage
            .assert_refused(
                TRUST_A,
                send("POST", &bindings_uri(), &unacknowledged),
                "widening_not_acknowledged",
                "an unacknowledged binding create",
            )
            .await;
        let mark = stage.mark().await;
        body["acknowledge_widening"] = json!(true);
        let request = send("POST", &bindings_uri(), &body);
        let tables = ["audit_chain_head", "audit_event", "principal_binding"];
        let binding = stage
            .created(TRUST_A, request, &bindings_uri(), &tables, name)
            .await;
        let binding_id = id(&binding);
        assert_eq!(binding, binding_object(&binding_id, name, chain), "{name}");
        let create = "principal_binding.create";
        let events = [event(
            "adm_trust_a",
            create,
            &binding_id,
            (None, Some(1)),
            "success_widening",
        )];
        assert_eq!(stage.events_after(mark).await, events, "{name}");
        bindings.push(binding_id);
        objects.push(binding);
    }
    let body = grant_body("a48-direct", &chain.principal, &[&bindings[0]], &[]);
    let mut unacknowledged = body.clone();
    unacknowledged
        .as_object_mut()
        .unwrap()
        .remove("acknowledge_widening");
    stage
        .assert_refused(
            TRUST_A,
            send("POST", &grants_uri(), &unacknowledged),
            "widening_not_acknowledged",
            "an unacknowledged grant create",
        )
        .await;
    let mark = stage.mark().await;
    let request = send("POST", &grants_uri(), &body);
    let tables = [
        "audit_chain_head",
        "audit_event",
        "service_grant",
        "service_grant_binding",
    ];
    let grant = stage
        .created(TRUST_A, request, &grants_uri(), &tables, "the grant")
        .await;
    let grant_id = id(&grant);
    assert_eq!(
        grant,
        grant_object(&grant_id, &body, &[&bindings[0]], &[], 1)
    );
    let create = "service_grant.create";
    let events = [event(
        "adm_trust_a",
        create,
        &grant_id,
        (None, Some(1)),
        "success_widening",
    )];
    assert_eq!(stage.events_after(mark).await, events, "the grant");
    let second = objects.pop().unwrap();
    (objects.pop().unwrap(), second, grant)
}

/// The grant's list sets over TLS. With the gate off, two bindings and a
/// grant holding the first are applied at once (see
/// [`applied_with_the_gate_off`], whose unacknowledged creates are 422 and
/// write nothing). With the gate on, adding the second binding is 202 with
/// a pending `service_grant_binding_add` and adding the resource server 202
/// with a pending `service_grant_audience_add` (R1), each writing only its
/// operation and leaving the grant as it was; each approve by
/// `adm_approver` answers the grant at its next revision, and the grant
/// reads back so; their events are the three of an approved request, the
/// domain event `service_grant.update`. Removing the first binding and the
/// audience applies at once, 200 with the grant at its next revision and
/// one `service_grant.update` of outcome `success`, no operation. Removing
/// the last binding is 409 `conflict` (the `0004` trigger at the commit)
/// and writes nothing; the grant still holds it.
#[tokio::test]
async fn a48_pos_grant_list_additions_over_tls_wait_for_a_distinct_approver_and_removals_apply_at_once()
 {
    let stage = stage().await;
    let chain = provision(&stage).await;
    let (first, second, grant) = applied_with_the_gate_off(&stage, &chain).await;
    let (first, second, grant_id) = (id(&first), id(&second), id(&grant));
    stage.gate_on().await;
    let grant_read = grant_uri(&grant_id);
    let mut body = grant_body("a48-direct", &chain.principal, &[], &[]);
    body.as_object_mut().unwrap().remove("acknowledge_widening");
    let object = |bindings: &[&str], audiences: &[&str], revision| {
        grant_object(&grant_id, &body, bindings, audiences, revision)
    };
    let list_tables = |list: &'static str| {
        vec![
            "administrative_operation",
            "audit_chain_head",
            "audit_event",
            "service_grant",
            list,
        ]
    };

    let additions = [
        (
            GRANT_BINDINGS,
            json!({"binding_id": second, "expected_revision": 1, "acknowledge_widening": true}),
            "service_grant_binding_add",
            "service_grant_binding",
            object(&[&first, &second], &[], 2),
        ),
        (
            GRANT_AUDIENCES,
            json!({
                "resource_server_id": chain.server, "expected_revision": 2,
                "acknowledge_widening": true,
            }),
            "service_grant_audience_add",
            "service_grant_resource_server",
            object(&[&first, &second], &[&chain.server], 3),
        ),
    ];
    let mut stored = grant.clone();
    for (route, request_body, kind, list, expected) in additions {
        let mark = stage.mark().await;
        let target = uri(route, "ten_a", &[("grant", &grant_id)]);
        let operation = stage
            .pending(TRUST_A, send("POST", &target, &request_body), kind, kind)
            .await;
        assert_eq!(
            operation["expected_revision"], request_body["expected_revision"],
            "{kind}"
        );
        assert_eq!(
            stage.read(TRUST_A, &grant_read).await,
            stored,
            "{kind}: pending"
        );
        let applied = stage
            .approved(APPROVER, &operation, &list_tables(list), kind)
            .await;
        assert_eq!(applied, expected, "{kind}");
        assert_eq!(stage.read(TRUST_A, &grant_read).await, expected, "{kind}");
        let revision = request_body["expected_revision"].as_i64().unwrap();
        let events = approved_events(
            "adm_trust_a",
            "adm_approver",
            &operation,
            "service_grant.update",
            &grant_id,
            (Some(revision), Some(revision + 1)),
        );
        assert_eq!(stage.events_after(mark).await, events, "{kind}: the events");
        stored = expected;
    }

    let removals = [
        (
            uri(
                GRANT_BINDING,
                "ten_a",
                &[("grant", &grant_id), ("binding", &first)],
            ),
            "service_grant_binding",
            object(&[&second], &[&chain.server], 4),
        ),
        (
            uri(
                GRANT_AUDIENCE,
                "ten_a",
                &[("grant", &grant_id), ("rs", &chain.server)],
            ),
            "service_grant_resource_server",
            object(&[&second], &[], 5),
        ),
    ];
    for (revision, (target, list, expected)) in (3..).zip(removals) {
        let mark = stage.mark().await;
        let request = send("DELETE", &target, &json!({"expected_revision": revision}));
        let tables = ["audit_chain_head", "audit_event", "service_grant", list];
        let applied = stage
            .applied(
                TRUST_A,
                request,
                StatusCode::OK,
                &grant_read,
                &tables,
                &target,
            )
            .await;
        assert_eq!(applied, expected, "{target}");
        let update = "service_grant.update";
        let events = [event(
            "adm_trust_a",
            update,
            &grant_id,
            (Some(revision), Some(revision + 1)),
            "success",
        )];
        assert_eq!(stage.events_after(mark).await, events, "{target}");
    }

    let last = uri(
        GRANT_BINDING,
        "ten_a",
        &[("grant", &grant_id), ("binding", &second)],
    );
    stage
        .assert_refused(
            TRUST_A,
            send("DELETE", &last, &json!({"expected_revision": 5})),
            "conflict",
            "the last binding's removal",
        )
        .await;
    assert_eq!(
        stage.read(TRUST_A, &grant_read).await,
        object(&[&second], &[], 5),
        "the grant keeps its last binding"
    );
    stage.assert_chain_intact().await;
    stage.finish().await;
}

/// A pending grant create is applied by a distinct instance
/// `security_admin` only. `adm_both` (`ten_a`'s `trust_admin` and an
/// instance `security_admin`) requests a grant create, 202 pending; its own
/// approve, echoing the operation exactly, is 403 `forbidden` (its role
/// passes, so the refusal is self-approval), and so are the approves of
/// `adm_trust_a` (no `security_admin`), the instance `auditor` and `ten_b`'s
/// `trust_admin`: each writes nothing, the operation reads back exactly as
/// the 202 gave it and the grants list stays empty. A create that its
/// requester cancels, or that `adm_approver` rejects (200, with the
/// operation's `outcome`), is then 409 `not_approvable` to a distinct
/// instance `security_admin`'s approve and writes nothing. Control:
/// `adm_approver` approves `adm_both`'s create, 200 `applied`, and the
/// grant reads back, with the events of `adm_both`'s request, the approve
/// and `adm_both`'s `service_grant.create`. Control of `adm_both`'s second
/// role: it approves `adm_trust_a`'s grant create, 200 `applied`, and the
/// approve's event names it.
#[tokio::test]
async fn a48_neg_a_pending_grant_create_over_tls_is_never_applied_by_its_requester_or_a_role_less_approver()
 {
    let stage = stage().await;
    let chain = provision(&stage).await;
    stage.gate_on().await;
    let binding = approved_binding(&stage, &chain, "a48-main").await;
    let binding_id = id(&binding);
    let create = |name: &str| {
        let body = grant_body(name, &chain.principal, &[&binding_id], &[&chain.server]);
        (send("POST", &grants_uri(), &body), body)
    };

    let mark = stage.mark().await;
    let (request, body) = create("a48-both");
    let operation = stage
        .pending(BOTH, request, "service_grant_create", "adm_both's create")
        .await;
    let mut revocations = Vec::new();
    for approver in [BOTH, TRUST_A, AUDITOR, TRUST_B] {
        let what = format!("{}'s approve of adm_both's create", admin(approver));
        stage
            .assert_refused(approver, tenant_approve(&operation), "forbidden", &what)
            .await;
        assert_eq!(
            stage.read(APPROVER, &operation_uri(&operation)).await,
            operation,
            "{what}: still pending"
        );
        assert_eq!(
            stage.read(TRUST_A, &grants_uri()).await,
            page("grants", &[])
        );
    }

    for (route, by, outcome) in [
        (TENANT_CANCEL, TRUST_A, "cancelled"),
        (TENANT_REJECT, APPROVER, "rejected"),
    ] {
        let (request, _) = create(&format!("a48-{outcome}"));
        let revoked = stage
            .pending(TRUST_A, request, "service_grant_create", outcome)
            .await;
        let answer = stage.once(by, revoke(route, &revoked)).await;
        let json = assert_ok(&answer, outcome);
        assert_eq!(
            json,
            json!({"id": revoked["id"], "outcome": outcome}),
            "{outcome}"
        );
        for approver in [APPROVER, SEC] {
            let what = format!("{}'s approve of a {outcome} create", admin(approver));
            stage
                .assert_refused(approver, tenant_approve(&revoked), "not_approvable", &what)
                .await;
        }
        let read = stage.read(APPROVER, &operation_uri(&revoked)).await;
        assert_eq!(read["outcome"], outcome, "{read}");
        assert_eq!(
            stage.read(TRUST_A, &grants_uri()).await,
            page("grants", &[])
        );
        let op = id(&revoked);
        let verb = if outcome == "cancelled" {
            "cancel"
        } else {
            "reject"
        };
        revocations.extend([
            event(
                "adm_trust_a",
                "administrative_operation.create",
                &op,
                (None, Some(1)),
                "success",
            ),
            event(
                admin(by),
                &format!("administrative_operation.{verb}"),
                &op,
                (Some(1), Some(2)),
                "success",
            ),
        ]);
    }

    let grant = stage
        .approved(APPROVER, &operation, &GRANT_APPROVED, "the control")
        .await;
    let grant_id = id(&grant);
    let expected = grant_object(&grant_id, &body, &[&binding_id], &[&chain.server], 1);
    assert_eq!(grant, expected, "the control");
    assert_eq!(stage.read(TRUST_A, &grant_uri(&grant_id)).await, expected);
    let [requested, approve, created] = approved_events(
        "adm_both",
        "adm_approver",
        &operation,
        "service_grant.create",
        &grant_id,
        (None, Some(1)),
    );
    let mut events = vec![requested];
    events.extend(revocations);
    events.extend([approve, created]);
    assert_eq!(stage.events_after(mark).await, events, "the events");

    let mark = stage.mark().await;
    let (request, body) = create("a48-peer");
    let peer = stage
        .pending(TRUST_A, request, "service_grant_create", "a peer's create")
        .await;
    let grant = stage
        .approved(BOTH, &peer, &GRANT_APPROVED, "adm_both's approve of it")
        .await;
    let grant_id = planned_id(&peer, "grant_id");
    let expected = grant_object(&grant_id, &body, &[&binding_id], &[&chain.server], 1);
    assert_eq!(grant, expected, "adm_both's approve of a peer's grant");
    let events = approved_events(
        "adm_trust_a",
        "adm_both",
        &peer,
        "service_grant.create",
        &grant_id,
        (None, Some(1)),
    );
    assert_eq!(stage.events_after(mark).await, events, "adm_both approves");
    stage.assert_chain_intact().await;
    stage.finish().await;
}

/// What a step's control answers: applied with its status, writing the
/// tables named, or pending as an operation of the kind named.
type Control<'a> = Result<(StatusCode, Vec<&'a str>), &'a str>;

/// Each step of the chain over TLS without its role. After [`provision`],
/// the gate on and a binding approved, each of these steps on `ten_a`'s path (a
/// workload principal create, a service create, the service's audience
/// removed and added, a binding create and a grant create) is 403
/// `forbidden` to the instance `auditor`, to the instance `security_admin`
/// `adm_first` (no tenant role) and to `ten_b`'s `trust_admin`, and writes
/// nothing. Control, step by step: `adm_trust_a`'s same request is
/// applied (201, or 200 for the audience writes) or, for the gated binding
/// and grant creates, 202 pending, writing only its operation. The chain's
/// other writes (egress entry, resource server, assignment, trust source)
/// have no role-refusal case here.
#[tokio::test]
async fn a48_neg_each_step_of_the_grant_chain_over_tls_without_its_role_is_refused() {
    let stage = stage().await;
    let chain = provision(&stage).await;
    stage.gate_on().await;
    let binding = approved_binding(&stage, &chain, "a48-main").await;
    let binding_id = id(&binding);
    let service = [("service", chain.service.as_str())];
    let audience = [
        ("service", chain.service.as_str()),
        ("rs", chain.server.as_str()),
    ];

    let event_tables = ["audit_chain_head", "audit_event"];
    let audience_tables = ["service_identity", "service_identity_resource_server"];
    let steps: [(Request, Control); 6] = [
        (
            send(
                "POST",
                &uri(PRINCIPALS, "ten_a", &[]),
                &json!({"name": "a48-other", "status": "enabled"}),
            ),
            Ok((
                StatusCode::CREATED,
                [&event_tables[..], &["principal"]].concat(),
            )),
        ),
        (
            send(
                "POST",
                &uri(SERVICES, "ten_a", &[]),
                &json!({
                    "name": "a48-other-api", "max_scopes": ["read"],
                    "max_resource_constraints": {}, "resource_server_ids": [],
                    "status": "enabled",
                }),
            ),
            Ok((
                StatusCode::CREATED,
                [&event_tables[..], &["principal", "service_identity"]].concat(),
            )),
        ),
        (
            send(
                "DELETE",
                &uri(SERVICE_AUDIENCE, "ten_a", &audience),
                &json!({"expected_revision": 3}),
            ),
            Ok((
                StatusCode::OK,
                [&event_tables[..], &audience_tables[..]].concat(),
            )),
        ),
        (
            send(
                "POST",
                &uri(SERVICE_AUDIENCES, "ten_a", &service),
                &json!({"resource_server_id": chain.server, "expected_revision": 4}),
            ),
            Ok((
                StatusCode::OK,
                [&event_tables[..], &audience_tables[..]].concat(),
            )),
        ),
        (
            send(
                "POST",
                &bindings_uri(),
                &binding_body("a48-other", &chain.source, &chain.principal),
            ),
            Err("principal_binding_create"),
        ),
        (
            send(
                "POST",
                &grants_uri(),
                &grant_body(
                    "a48-other",
                    &chain.principal,
                    &[&binding_id],
                    &[&chain.server],
                ),
            ),
            Err("service_grant_create"),
        ),
    ];
    for (step, (request, control)) in steps.into_iter().enumerate() {
        for leaf in [AUDITOR, SEC, TRUST_B] {
            let what = format!("step {step} by {}", admin(leaf));
            stage
                .assert_refused(leaf, request.clone(), "forbidden", &what)
                .await;
        }
        let what = format!("step {step} by adm_trust_a");
        match control {
            Ok((status, tables)) => {
                let before = ledger(&stage.pool).await;
                let answer = stage.once(TRUST_A, request).await;
                assert_applied(&answer, status, &what);
                assert_changed(&before, &ledger(&stage.pool).await, &tables, &what);
            }
            Err(kind) => {
                stage.pending(TRUST_A, request, kind, &what).await;
            }
        }
    }
    stage.finish().await;
}
