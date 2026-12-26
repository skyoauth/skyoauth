//! A53 over the served grant routes (S10a-9): the dormant impersonation
//! grant created, read back and refused every activation through the
//! service's admin listener over real mutual TLS (tasks §8 row A53: "a
//! disabled/reapproval record round-trips normally; enabled unsupported
//! input rejects; upgrade/PATCH/import cannot activate"; T10.11, T12.10;
//! `admin_http`, "Service grants"). [`super::a53`] drives the same storage
//! rules on the registry API; here the request, the route, the D3 gate and
//! the answer are the served ones.
//!
//! **A53 partial: A53's M1a stage stays planned.** These tests are
//! registered on that stage, so they are no evidence for it: the reporter
//! lists their results as not counted. They run on the A48 grant stage
//! ([`super::a48_grants_fixture`]: a bootstrapped instance, `ten_a`'s
//! `trust_admin` `adm_trust_a`, a distinct instance `security_admin`
//! `adm_approver`, the chain's objects provisioned through the served
//! routes with the gate off), one fresh database per test, plus two
//! principal bindings of the chain's workload principal, applied with the
//! gate off ([`bindings`]). The record is the impersonation grant of that
//! principal over the chain's service identity, `disabled` and
//! `requires_reapproval` ([`dormant_body`]).
//!
//! **Controls.** Every refusal is paired with the same request on a delegation
//! grant of the same actor, target, bindings and audiences (its "twin",
//! [`twin_body`]), created with a body that differs only in `mode` and in the
//! `activation_state` its mode needs (`not_required`; the `0004` check refuses
//! `requires_reapproval` for any other mode): the same kind of request on the
//! twin, at the twin's revision and state (with the gate off the twin's
//! earlier writes change both, so the two bodies are not identical), is
//! applied with the gate off and pending with it on (or applied at once, for a
//! disable-only replace), so a refusal cannot come from the body's shape, the
//! path, the role, the revision or the acknowledgement. After every refusal
//! the whole ledger (every table, the audit chain's head; `security::ledger`)
//! is as before: no grant, list row, operation or event is written, with the
//! gate on as off. So no operation that would activate the record is ever
//! stored, and there is none for an approver to approve: the approve's refusal
//! is not reachable through these routes.
//!
//! **What "approved" is read as.** The row has no approval member; the
//! tests read an "approved" record as one whose reapproval marker is
//! cleared (`activation_state` `not_required`), as [`super::a53`] does, and
//! name the cases by the values they send.
//!
//! **Not covered here.** The restart of the built server
//! (`security::a53_server_start`, Linux only); export and import, and
//! startup with an active unsupported record seeded by the restore fixture
//! (no code: no export, import or startup check of the record exists); the
//! M1b forward migration; the short disable, the delete and the list
//! removals of the record (refused by the same guard, `admin_http`,
//! "Service grants", but none of them activates it); single-actor mode.

use axum::http::StatusCode;
use serde_json::{Value, json};
use skyoauth_service::admin_http::{GRANT_AUDIENCES, GRANT_BINDINGS};

use super::a48_grants_fixture::{
    Provisioned, Stage, TRUST_A, binding_body, bindings_uri, event, grant_body, grant_uri,
    grants_uri, id, provision, send, stage, uri,
};
use crate::harness::admin_tls::Request;

/// The tables a dormant create or a twin's applied create writes when it
/// lists no audience: the grant, its binding rows and its event.
const CREATED: [&str; 4] = [
    "audit_chain_head",
    "audit_event",
    "service_grant",
    "service_grant_binding",
];

/// The impersonation creates the `0004` checks refuse (`status`,
/// `activation_state`): enabled with its reapproval marker kept, disabled
/// with it cleared, and both.
const ACTIVE_CREATES: [(&str, &str); 3] = [
    ("enabled", "requires_reapproval"),
    ("disabled", "not_required"),
    ("enabled", "not_required"),
];

// ---------------------------------------------------------------------------
// The record and its twin

/// Two principal bindings of the chain's workload principal, `a53-first`
/// and `a53-second`, each created by [`TRUST_A`] with the gate off
/// (acknowledged: 201, read back): their IDs.
pub(super) async fn bindings(stage: &Stage, chain: &Provisioned) -> [String; 2] {
    let tables = ["audit_chain_head", "audit_event", "principal_binding"];
    let mut ids = Vec::new();
    for name in ["a53-first", "a53-second"] {
        let body = binding_body(name, &chain.source, &chain.principal);
        let request = send("POST", &bindings_uri(), &body);
        let binding = stage
            .created(TRUST_A, request, &bindings_uri(), &tables, name)
            .await;
        ids.push(id(&binding));
    }
    ids.try_into().unwrap()
}

/// A grant create body of `ten_a`: `name`, of the chain's workload
/// principal over its service identity, in `mode` with `status` and
/// `activation_state`, with `bindings` and `audiences`, the other members
/// those of [`grant_body`], acknowledged.
fn create_body(
    name: &str,
    (mode, status, activation_state): (&str, &str, &str),
    chain: &Provisioned,
    bindings: &[&str],
    audiences: &[&str],
) -> Value {
    let mut body = grant_body(name, &chain.principal, bindings, audiences);
    body["target_service_id"] = json!(chain.service);
    body["mode"] = json!(mode);
    body["status"] = json!(status);
    body["activation_state"] = json!(activation_state);
    body
}

/// The dormant record's create body: [`create_body`] in mode
/// `impersonation`, `disabled`, `requires_reapproval`, with no
/// `acknowledge_widening` (a dormant create needs none).
pub(super) fn dormant_body(
    name: &str,
    chain: &Provisioned,
    bindings: &[&str],
    audiences: &[&str],
) -> Value {
    let modes = ("impersonation", "disabled", "requires_reapproval");
    let mut body = create_body(name, modes, chain, bindings, audiences);
    body.as_object_mut().unwrap().remove("acknowledge_widening");
    body
}

/// The twin of an impersonation create `body`: the same members in mode
/// `delegation` with `not_required`, the one activation state that mode
/// takes, acknowledged.
pub(super) fn twin_body(body: &Value) -> Value {
    let mut twin = body.clone();
    twin["mode"] = json!("delegation");
    twin["activation_state"] = json!("not_required");
    twin["acknowledge_widening"] = json!(true);
    twin
}

/// The grant a create of `body` answers: its members but the
/// acknowledgement, `id`, `ten_a`, at `revision`, the two lists sorted
/// byte-wise.
pub(super) fn answered(id: &str, body: &Value, revision: i64) -> Value {
    let mut object = body.clone();
    let members = object.as_object_mut().unwrap();
    members.remove("acknowledge_widening");
    for list in ["allowed_binding_ids", "resource_server_ids"] {
        let mut sorted: Vec<String> = serde_json::from_value(members[list].clone()).unwrap();
        sorted.sort_unstable();
        members.insert(list.into(), json!(sorted));
    }
    members.insert("id".into(), json!(id));
    members.insert("tenant_id".into(), json!("ten_a"));
    members.insert("revision".into(), json!(revision));
    object
}

/// The tables a create of `body` writes: [`CREATED`] and, when it lists an
/// audience, its audience rows.
fn create_tables(body: &Value) -> Vec<&'static str> {
    let mut tables = CREATED.to_vec();
    if !body["resource_server_ids"].as_array().unwrap().is_empty() {
        tables.push("service_grant_resource_server");
    }
    tables
}

/// [`TRUST_A`]'s create of `body` applied at once: 201 with the grant at
/// revision 1, member for member as `body` gives it, which its single `GET`
/// serves; it writes exactly [`create_tables`] and one
/// `service_grant.create` event by `adm_trust_a` on the new grant of
/// `outcome`, no operation. The grant.
pub(super) async fn created(stage: &Stage, body: &Value, outcome: &str, what: &str) -> Value {
    let mark = stage.mark().await;
    let request = send("POST", &grants_uri(), body);
    let tables = create_tables(body);
    let grant = stage
        .created(TRUST_A, request, &grants_uri(), &tables, what)
        .await;
    let grant_id = id(&grant);
    assert_eq!(grant, answered(&grant_id, body, 1), "{what}");
    let create = "service_grant.create";
    let events = [event(
        "adm_trust_a",
        create,
        &grant_id,
        (None, Some(1)),
        outcome,
    )];
    assert_eq!(stage.events_after(mark).await, events, "{what}: the event");
    grant
}

/// The dormant create of `body`: applied at once whatever the gate, outcome
/// `success` (D3: not `success_widening`, not pending). See [`created`].
pub(super) async fn created_dormant(stage: &Stage, body: &Value, what: &str) -> Value {
    created(stage, body, "success", what).await
}

/// `grants` as the list's last page, sorted by ID byte-wise as the list
/// orders them.
pub(super) fn page(grants: &[&Value]) -> Value {
    let mut grants = grants.to_vec();
    grants.sort_by_key(|grant| id(grant));
    json!({"grants": grants, "next": null})
}

// ---------------------------------------------------------------------------
// The activation attempts

/// A write that would activate the record, or widen it towards activation.
#[derive(Clone, Copy, Debug)]
pub(super) enum Attempt {
    /// The full replace with this `status` and `activation_state` (on a
    /// grant of another mode, `not_required`), every other mutable member
    /// as stored, at the stored revision, acknowledged.
    Replace(&'static str, &'static str),
    /// The addition of the second binding, acknowledged.
    AddBinding,
    /// The addition of the chain's resource server, acknowledged.
    AddAudience,
}

/// The attempts, in the order the tests send them.
const ATTEMPTS: [Attempt; 5] = [
    Attempt::Replace("enabled", "requires_reapproval"),
    Attempt::Replace("enabled", "not_required"),
    Attempt::Replace("disabled", "not_required"),
    Attempt::AddBinding,
    Attempt::AddAudience,
];

/// The full replace of `grant` (as a read answers it) with `status` and
/// `activation_state`, its other mutable members as stored, at its
/// revision, acknowledged.
pub(super) fn replace(grant: &Value, status: &str, activation_state: &str) -> Request {
    let body = json!({
        "name": grant["name"],
        "scopes": grant["scopes"],
        "default_scopes": grant["default_scopes"],
        "resource_constraints": grant["resource_constraints"],
        "max_ttl": grant["max_ttl"],
        "valid_until": grant["valid_until"],
        "status": status,
        "activation_state": activation_state,
        "expected_revision": grant["revision"],
        "acknowledge_widening": true,
    });
    send("PATCH", &grant_uri(&id(grant)), &body)
}

impl Attempt {
    /// The attempt's request on `grant`, at its revision; `second` is the
    /// binding an addition adds and `server` the audience.
    fn request(self, grant: &Value, second: &str, server: &str) -> Request {
        let path = |route| uri(route, "ten_a", &[("grant", &id(grant))]);
        let revision = &grant["revision"];
        match self {
            Attempt::Replace(status, activation_state) => {
                let activation_state = if grant["mode"] == "impersonation" {
                    activation_state
                } else {
                    "not_required"
                };
                replace(grant, status, activation_state)
            }
            Attempt::AddBinding => send(
                "POST",
                &path(GRANT_BINDINGS),
                &json!({
                    "binding_id": second, "expected_revision": revision,
                    "acknowledge_widening": true,
                }),
            ),
            Attempt::AddAudience => send(
                "POST",
                &path(GRANT_AUDIENCES),
                &json!({
                    "resource_server_id": server, "expected_revision": revision,
                    "acknowledge_widening": true,
                }),
            ),
        }
    }

    /// `twin` as the attempt applied to it answers it, at its next revision.
    fn applied_to(self, twin: &Value, second: &str, server: &str) -> Value {
        let mut after = twin.clone();
        match self {
            Attempt::Replace(status, _) => after["status"] = json!(status),
            Attempt::AddBinding => push_sorted(&mut after["allowed_binding_ids"], second),
            Attempt::AddAudience => push_sorted(&mut after["resource_server_ids"], server),
        }
        after["revision"] = json!(twin["revision"].as_i64().unwrap() + 1);
        after
    }

    /// The tables the attempt writes when applied: the grant, its event
    /// and, for an addition, the list's rows.
    fn tables(self) -> Vec<&'static str> {
        let mut tables = vec!["audit_chain_head", "audit_event", "service_grant"];
        match self {
            Attempt::Replace(..) => {}
            Attempt::AddBinding => tables.push("service_grant_binding"),
            Attempt::AddAudience => tables.push("service_grant_resource_server"),
        }
        tables
    }

    /// The kind of the operation the attempt queues when gated.
    fn kind(self) -> &'static str {
        match self {
            Attempt::Replace(..) => "service_grant_update",
            Attempt::AddBinding => "service_grant_binding_add",
            Attempt::AddAudience => "service_grant_audience_add",
        }
    }
}

/// `list`, a JSON array of IDs, with `member` added, sorted byte-wise.
fn push_sorted(list: &mut Value, member: &str) {
    let mut members: Vec<String> = serde_json::from_value(list.take()).unwrap();
    members.push(member.to_owned());
    members.sort_unstable();
    *list = json!(members);
}

/// Each of [`ATTEMPTS`] on the stored record `dormant` is 409 `conflict`
/// (the `0009` guard on the stored impersonation grant, before the gate)
/// and writes nothing, the record reading back as created; each one's
/// control, the same attempt on `twin`, then applies with the gate off (200
/// at its next revision, read back) or, with it on, is 202 pending, writing
/// only its operation and leaving the twin as it was, but for a
/// disable-only replace, applied at once either way. The twin as it ends.
pub(super) async fn refuse_each_attempt(
    stage: &Stage,
    dormant: &Value,
    mut twin: Value,
    (second, server): (&str, &str),
    gate_on: bool,
) -> Value {
    let round = if gate_on { "gate on" } else { "gate off" };
    for attempt in ATTEMPTS {
        let what = format!("{round}: {attempt:?} of the dormant grant");
        let request = attempt.request(dormant, second, server);
        stage
            .assert_refused(TRUST_A, request, "conflict", &what)
            .await;
        assert_eq!(
            stage.read(TRUST_A, &grant_uri(&id(dormant))).await,
            *dormant,
            "{what}: the record reads back unchanged"
        );

        let what = format!("{round}: {attempt:?} of the twin, the control");
        let request = attempt.request(&twin, second, server);
        let disable_only = matches!(attempt, Attempt::Replace("disabled", _));
        if gate_on && !disable_only {
            let operation = stage.pending(TRUST_A, request, attempt.kind(), &what).await;
            assert_eq!(operation["expected_revision"], twin["revision"], "{what}");
            assert_eq!(
                stage.read(TRUST_A, &grant_uri(&id(&twin))).await,
                twin,
                "{what}: pending, the twin as it was"
            );
        } else {
            let expected = attempt.applied_to(&twin, second, server);
            let applied = stage
                .applied(
                    TRUST_A,
                    request,
                    StatusCode::OK,
                    &grant_uri(&id(&twin)),
                    &attempt.tables(),
                    &what,
                )
                .await;
            assert_eq!(applied, expected, "{what}");
            twin = applied;
        }
    }
    twin
}

// ---------------------------------------------------------------------------
// The tests

/// The dormant record round-trips over TLS. With the gate off, `adm_trust_a`'s
/// create of an impersonation grant `disabled` and `requires_reapproval`,
/// with both bindings and the chain's resource server and no
/// `acknowledge_widening`, is 201 with the grant at revision 1 member for
/// member as sent (the lists sorted), writing the grant, its two lists and
/// one `service_grant.create` event of outcome `success` (D3: applied
/// directly, not `success_widening`), no operation; its single `GET` serves
/// it as answered. With the gate turned on through the served toggle and
/// its approval, a second dormant create (one binding, no audience) is
/// still 201 at once with outcome `success`, writing no operation. The list
/// then serves both, and the first reads back unchanged after the toggle
/// and the second create; the audit chain is intact.
#[tokio::test]
async fn a53_pos_a_dormant_impersonation_grant_created_over_tls_reads_back_unchanged_gate_off_and_on()
 {
    let stage = stage().await;
    let chain = provision(&stage).await;
    let [first, second] = bindings(&stage, &chain).await;

    let body = dormant_body(
        "a53-dormant-off",
        &chain,
        &[&second, &first],
        &[&chain.server],
    );
    let off = created_dormant(&stage, &body, "the dormant create, gate off").await;
    assert_eq!(
        (&off["mode"], &off["status"], &off["activation_state"]),
        (
            &json!("impersonation"),
            &json!("disabled"),
            &json!("requires_reapproval")
        )
    );
    stage.gate_on().await;
    let body = dormant_body("a53-dormant-on", &chain, &[&first], &[]);
    let on = created_dormant(&stage, &body, "the dormant create, gate on").await;

    assert_eq!(stage.read(TRUST_A, &grants_uri()).await, page(&[&off, &on]));
    for grant in [&off, &on] {
        assert_eq!(stage.read(TRUST_A, &grant_uri(&id(grant))).await, *grant);
    }
    stage.assert_chain_intact().await;
    stage.finish().await;
}

/// An enabled or reapproval-cleared impersonation create over TLS is
/// refused and writes nothing, with the gate off and on. Each of the three
/// creates (`enabled` with `requires_reapproval`, `disabled` with
/// `not_required`, `enabled` with `not_required`), acknowledged, naming the
/// chain's actor, target, a binding and the resource server, is 400
/// `invalid_request` (the `0004` checks, applied to the values before the
/// gate) and leaves every table and the audit chain's head as they were: no
/// grant, and, with the gate on, no operation queued for an approver.
/// Control, each: its twin, the same create in mode `delegation` with
/// `not_required` under the same name, is 201 applied with the gate off
/// (outcome `success_widening`, read back) and 202 with a pending
/// `service_grant_create` of `ten_a` with it on. The grants list then holds
/// the three applied twins and no impersonation grant.
#[tokio::test]
async fn a53_neg_an_enabled_or_reapproval_cleared_impersonation_create_over_tls_is_refused_writing_nothing()
 {
    let stage = stage().await;
    let chain = provision(&stage).await;
    let [first, _] = bindings(&stage, &chain).await;
    let mut applied = Vec::new();
    for gate_on in [false, true] {
        let round = if gate_on { "gate on" } else { "gate off" };
        if gate_on {
            stage.gate_on().await;
        }
        for (n, (status, activation_state)) in ACTIVE_CREATES.into_iter().enumerate() {
            let name = format!("a53-{}-{n}", if gate_on { "on" } else { "off" });
            let modes = ("impersonation", status, activation_state);
            let body = create_body(&name, modes, &chain, &[&first], &[&chain.server]);
            let what = format!("{round}: an impersonation create {status}, {activation_state}");
            let request = send("POST", &grants_uri(), &body);
            stage
                .assert_refused(TRUST_A, request, "invalid_request", &what)
                .await;

            let twin = twin_body(&body);
            assert_eq!(twin["status"], status);
            let what = format!("{what}: the control");
            if gate_on {
                let request = send("POST", &grants_uri(), &twin);
                stage
                    .pending(TRUST_A, request, "service_grant_create", &what)
                    .await;
            } else {
                applied.push(created(&stage, &twin, "success_widening", &what).await);
            }
        }
    }
    assert_eq!(applied.len(), 3);
    let applied: Vec<&Value> = applied.iter().collect();
    assert_eq!(stage.read(TRUST_A, &grants_uri()).await, page(&applied));
    stage.assert_chain_intact().await;
    stage.finish().await;
}

/// No served write activates the stored dormant record, with the gate off
/// and on. The record (one binding, no audience) and two disabled twins
/// (delegation grants of the same actor, target and binding) are created
/// with the gate off. Then, gate off and again after the gate is turned on,
/// each of these writes of the record at its revision, acknowledged, is 409
/// `conflict` (the guard that freezes a stored impersonation grant, checked
/// before the gate) and writes nothing, the record reading back as created:
/// the full replace that enables it keeping `requires_reapproval`, the one
/// that enables it and clears the marker (`not_required`), the one that
/// only clears the marker, the addition of the second binding and the
/// addition of the resource server. Control, each, the same write of a
/// twin (`not_required` for its mode): with the gate off, applied (200,
/// the twin enabled at revision 2, updated at 3, disabled at 4, given the
/// binding at 5 and the audience at 6, each read back); with the gate on,
/// on the other twin, 202 with a pending `service_grant_update`,
/// `service_grant_binding_add` or `service_grant_audience_add` at the
/// twin's revision, the twin unchanged, but for the marker-only replace,
/// disable-only on a disabled twin, which applies at once (200). The audit
/// chain is intact.
#[tokio::test]
async fn a53_neg_an_activating_patch_or_list_addition_of_a_dormant_grant_over_tls_is_refused_writing_nothing()
 {
    let stage = stage().await;
    let chain = provision(&stage).await;
    let [first, second] = bindings(&stage, &chain).await;
    let body = dormant_body("a53-dormant", &chain, &[&first], &[]);
    let dormant = created_dormant(&stage, &body, "the dormant create").await;
    let mut twins = Vec::new();
    for name in ["a53-twin-off", "a53-twin-on"] {
        let mut twin = twin_body(&body);
        twin["name"] = json!(name);
        twins.push(created(&stage, &twin, "success_widening", name).await);
    }
    let [twin_off, twin_on]: [Value; 2] = twins.try_into().unwrap();
    let lists = (second.as_str(), chain.server.as_str());

    let ended = refuse_each_attempt(&stage, &dormant, twin_off.clone(), lists, false).await;
    assert_eq!(
        (&ended["status"], &ended["revision"]),
        (&json!("disabled"), &json!(6))
    );
    assert_eq!(ended["resource_server_ids"], json!([chain.server]));
    stage.gate_on().await;
    refuse_each_attempt(&stage, &dormant, twin_on, lists, true).await;
    assert_eq!(
        stage.read(TRUST_A, &grant_uri(&id(&dormant))).await,
        dormant
    );
    stage.assert_chain_intact().await;
    stage.finish().await;
}
